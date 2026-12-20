import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto'
const key=Buffer.from(process.env.DESK_ENCRYPTION_KEY||'','hex')
function seal(scope,obj){
 if(key.length!==32)throw Error('Key unavailable')
 const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv)
 c.setAAD(Buffer.from(scope))
 const body=Buffer.concat([c.update(JSON.stringify(obj)),c.final()])
 return Buffer.concat([iv,c.getAuthTag(),body]).toString('base64url')
}
function unseal(scope,value){
 const buf=Buffer.from(value,'base64url'),c=createDecipheriv('aes-256-gcm',key,buf.subarray(0,12))
 c.setAAD(Buffer.from(scope));c.setAuthTag(buf.subarray(12,28))
 return JSON.parse(Buffer.concat([c.update(buf.subarray(28)),c.final()]).toString())
}
let pool,init
async function database(){
 if(!pool){
 const {Pool}=await import('pg')
 const url=new URL(process.env.DATABASE_URL)
 for(const param of ['sslmode','ssl','sslcert','sslkey','sslrootcert'])url.searchParams.delete(param)
 pool??=new Pool({connectionString:url.href,ssl:{rejectUnauthorized:true},max:3,connectionTimeoutMillis:10000,idleTimeoutMillis:15000,query_timeout:12000})
 pool.on('error',()=>console.warn('Database disconnected'))
 }
 init??=pool.query('CREATE TABLE IF NOT EXISTS swingdesk_v1 (account text PRIMARY KEY, version integer NOT NULL, payload text NOT NULL, updated timestamptz DEFAULT now())').catch(e=>{init=null;throw e})
 await init
 return pool
}
const cloudReady=!!process.env.DATABASE_URL&&key.length===32
if(cloudReady)database().then(()=>console.log('Portfolio database ready')).catch(()=>console.warn('Portfolio database unavailable'))
async function cloud({op,id,version,data,label}){
 if(!cloudReady)return {error:'Set DATABASE_URL in Render to enable encrypted backups.'}
 if(!/^(desk3|portfolio\.[a-f0-9-]{36})$/.test(id))return {error:'Invalid account'}
 const pg=await database()
 if(op==='list'){
 const list=await pg.query('SELECT account, version, updated FROM swingdesk_v1 ORDER BY updated DESC')
 return {items:list.rows}
 }
 if(op==='read'){
 const {rows:[row]}=await pg.query('SELECT * FROM swingdesk_v1 WHERE account=$1',[id])
 return row?{...unseal('backup:'+id,row.payload),version:row.version,updated:row.updated}:{version:0}
 }
 if(op!=='save'||!Number.isSafeInteger(version)||version<0||typeof label!=='string'||label.length>40||!Array.isArray(data?.pos))return {error:'Invalid backup'}
 const payload=seal('backup:'+id,{data,label})
 const sql=version===0?'INSERT INTO swingdesk_v1(account,payload,version) VALUES($1,$2,1) ON CONFLICT DO NOTHING':'UPDATE swingdesk_v1 SET payload=$2,version=version+1,updated=now() WHERE account=$1 AND version=$3'
 const {rows:[row]}=await pg.query(sql+' RETURNING version,updated',version?[id,payload,version]:[id,payload])
 return row||{conflict:true,error:'Another copy changed. Review the cloud copy before saving again.'}
}
import {createServer} from 'node:http'
import {timingSafeEqual,createHash} from 'node:crypto'
import app from './app.mjs'

const password=process.env.SWINGDESK_PASSWORD
if(!password || password.length<16) throw new Error('Set SWINGDESK_PASSWORD to a strong password of at least 16 characters.')
const digest=x=>createHash('sha256').update(x).digest()
const expected=digest(password)
const sessions=new Map(),attempts=new Map(),life=12*60*60*1000
const authCookie='__Host-swingdesk'
const cookie=(name,value,seconds)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+seconds
const clearBroker=[cookie('__Host-swingkite','',0),cookie('__Host-kstart','',0)]
setInterval(()=>{
 const now=Date.now()
 for(const [id,until] of sessions)if(until<=now)sessions.delete(id)
 for(const [ip,a] of attempts)if(a.until<=now)attempts.delete(ip)
},60000).unref()
const loginPage=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · SwingDesk</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px system-ui,sans-serif;background:#090c11;color:#f2f4fa;min-height:100svh;display:grid;place-items:center;padding:20px;--card:#11151d;--line:#2b3343;--muted:#aab5c6;--accent:#aaa7ff;--field:#0b0f16;color-scheme:dark}
body.light{background:#f3f5fa;color:#151a2b;--card:white;--field:white;--muted:#536178;--accent:#5346bd;--line:#d4dbe6;color-scheme:light}
main{width:min(100%,398px);padding:clamp(22px,5vw,36px);border:1px solid var(--line);border-radius:20px;background:var(--card);box-shadow:0 18px 65px #0001}
header{display:flex;align-items:center;gap:11px;font-size:21px;font-weight:750;letter-spacing:-.7px}svg{color:var(--accent)}
h1{font-size:26px;letter-spacing:-.8px;margin:32px 0 6px}p,small{color:var(--muted);margin:0;line-height:1.5}label{display:block;margin:20px 0 7px;font-weight:550;font-size:14px}
input,button{width:100%;border-radius:9px;font:inherit;padding:12px 13px;border:1px solid var(--line);color:inherit;background:var(--field)}button{background:#6859db;color:white;border:0;cursor:pointer;margin:20px 0 14px;font-weight:650}button:disabled{opacity:.65}input:focus-visible,button:focus-visible{outline:2px solid var(--accent)}#error{color:#fc6878;margin-top:12px}.light #error{color:#b3203d}#error:empty{display:none}
</style><body><main>
<header><svg width="33" height="33" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="9" fill="currentColor" opacity=".13"/><path d="M6 22l7-9 5 5 8-10m-7 0h7v7" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>SwingDesk</header>
<h1>Sign in</h1><p>Access your private trading dashboard.</p>
<form method="post" action="/login">
<label for="user">Username</label><input id="user" name="username" autocomplete="username" value="swingdesk" required>
<label for="pass">Password</label><input id="pass" type="password" name="password" autocomplete="current-password" required autofocus>
<p role="alert" id="error"></p><button>Sign in</button></form>
<small>Use your SwingDesk password. Zerodha sign-in is separate.</small></main>
<script>
try{document.body.classList.toggle('light',localStorage.getItem('desk.theme')==='light')}catch{}
const form=document.querySelector('form'),button=document.querySelector('button'),error=document.querySelector('#error')
form.onsubmit=async e=>{
 e.preventDefault();button.disabled=true;error.textContent=''
 try{
 const res=await fetch('/login',{method:'POST',headers:{'X-Swingdesk':'1'},body:new URLSearchParams(new FormData(form))})
 if(res.status===204){location.replace('/');return}
 error.textContent=res.status===429?'Too many attempts. Try again in a few minutes.':'Incorrect username or password.'
 form.elements.password.value='';form.elements.password.focus()
 }catch{error.textContent='Unable to connect. Try again.'}
 button.disabled=false
}
</script></body></html>`
async function authenticate(req,res,id){
 const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',').at(-1).trim()
 const now=Date.now()
 let a=attempts.get(ip)
 if(!a||a.until<=now)a={count:0,until:now+300000}
 if(++a.count>10){res.writeHead(429,{'Retry-After':Math.ceil((a.until-now)/1000)});return res.end()}
 attempts.set(ip,a)
 const chunks=[]
 let size=0
 for await(const chunk of req){size+=chunk.length;if(size>8192){res.writeHead(413);return res.end()}chunks.push(chunk)}
 const body=new URLSearchParams(Buffer.concat(chunks).toString())
 if(!timingSafeEqual(expected,digest(body.get('password')||''))||body.get('username')!=='swingdesk'){res.writeHead(401);return res.end()}
 attempts.delete(ip);sessions.delete(id)
 const token=randomBytes(32).toString('base64url')
 sessions.set(token,Date.now()+life)
 res.writeHead(204,{'Set-Cookie':[cookie(authCookie,token,life/1000),...clearBroker]});res.end()
}
createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('X-Frame-Options','DENY')
  res.setHeader('Referrer-Policy','no-referrer')
  try{
    const post=req.method==='POST'&&['/login','/logout','/cloud','/kite/sync','/kite/disconnect'].includes(req.url)&&req.headers['x-swingdesk']==='1'&&req.headers['sec-fetch-site']!=='cross-site'
    if(!post&&!['GET','HEAD'].includes(req.method)){res.writeHead(405);return res.end()}
    if(req.url==='/healthz'){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok')}
    const id=req.headers.cookie?.split(';').map(v=>v.trim()).find(v=>v.startsWith(authCookie+'='))?.slice(authCookie.length+1)
    const expires=sessions.get(id)||0
    if(post&&req.url==='/login')return await authenticate(req,res,id)
    if(post&&req.url==='/logout'){
      sessions.delete(id)
      res.writeHead(204,{'Set-Cookie':[cookie(authCookie,'',0),...clearBroker]})
      return res.end()
    }
    if(expires<=Date.now()){
      if(!post&&['/','/login'].includes(req.url.split('?')[0])){
        res.writeHead(200,{'Content-Type':'text/html;charset=utf-8','Content-Security-Policy':"default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"})
        return res.end(loginPage)
      }
      if(!post&&req.url.startsWith('/kite/return')){res.writeHead(303,{Location:'/login'});return res.end()}
      res.writeHead(401,{'Content-Type':'application/json'})
      return res.end(JSON.stringify({error:'Sign in to SwingDesk'}))
    }
    if(req.url==='/session'){
      res.writeHead(200,{'Content-Type':'application/json'})
      return res.end(JSON.stringify({remaining:expires-Date.now()}))
    }
    if(req.url==='/login'){res.writeHead(303,{Location:'/'});return res.end()}
    if(post&&req.url==='/cloud'){
      let size=0,chunks=[]
      for await(const part of req){size+=part.length;if(size>5*1024*1024){res.writeHead(413);return res.end()}chunks.push(part)}
      res.setHeader('Content-Type','application/json')
      try{return res.end(JSON.stringify(await cloud(JSON.parse(Buffer.concat(chunks).toString()))))}
      catch{return res.end(JSON.stringify({error:'Backup unavailable. Check the database connection and encryption key.'}))}
    }
    const headers={'x-swingdesk-auth':'owner',cookie:req.headers.cookie||''}
    const request=new Request('https://swingdesk.local'+req.url,{headers,method:req.method})
    const response=await app.fetch(request,{seal,unseal,cloudReady,sessionReady:key.length===32,KITE_API_KEY:process.env.KITE_API_KEY,KITE_API_SECRET:process.env.KITE_API_SECRET})
    res.writeHead(response.status,Object.fromEntries(response.headers))
    res.end(req.method==='HEAD'?undefined:Buffer.from(await response.arrayBuffer()))
  }catch{
    if(!res.headersSent)res.writeHead(502)
    res.end('Data temporarily unavailable')
  }
}).listen(Number(process.env.PORT||10000),'0.0.0.0')
