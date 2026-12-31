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
 init??=initialize().catch(e=>{init=null;throw e})
 await init
 return pool
}
const cloudReady=!!process.env.DATABASE_URL&&key.length===32
function startDB(){if(cloudReady)database().then(()=>console.log('Portfolio database ready')).catch(()=>console.warn('Portfolio database unavailable'))}
async function cloud({op,id,version,data,label},uid){
 if(!cloudReady)return {error:'Set DATABASE_URL in Render to enable encrypted backups.'}
 if(typeof id!=='string'||!/^(desk3|portfolio\.[a-f0-9-]{36})$/.test(id))return {error:'Invalid account'}
 const pg=await database()
 const prefix=uid===owner?'':uid+':'
 id=prefix+id
 if(op==='list'){
 const list=await pg.query(`SELECT account, version, updated FROM swingdesk_v1
 WHERE CASE WHEN $1::text='' THEN position(':' in account)=0 ELSE starts_with(account,$1) END
 ORDER BY updated DESC`,[prefix])
 return {items:list.rows.map(r=>({...r,account:r.account.slice(prefix.length)}))}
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

import {scrypt,randomUUID} from 'node:crypto'
import {promisify} from 'node:util'
const derive=promisify(scrypt)
const digest=x=>createHash('sha256').update(x).digest('hex')
const owner='00000000-0000-4000-8000-000000000001'
const attempts=new Map(),life=12*60*60*1000
const authCookie='__Host-swingdesk'
const cookie=(name,value,seconds)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+seconds
const clearBroker=[cookie('__Host-swingkite','',0),cookie('__Host-kstart','',0)]
const clearSession=[cookie(authCookie,'',0),...clearBroker]
const token=()=>randomBytes(32).toString('base64url')
const validPass=p=>typeof p==='string'&&[...p].length>=15&&p.length<=256
const secretHash=async(p,salt=randomBytes(16).toString('hex'))=>{
 const hash=await derive(p,salt,64,{N:32768,r:8,p:3,maxmem:64*1024*1024})
 return salt+'.'+hash.toString('hex')
}
async function matches(p,stored){
 const candidate=await secretHash(p,stored?.split('.')[0])
 return !!stored&&timingSafeEqual(Buffer.from(candidate),Buffer.from(stored))
}
async function initialize(){
 await pool.query(`CREATE TABLE IF NOT EXISTS swingdesk_v1(account text PRIMARY KEY,version integer NOT NULL,payload text NOT NULL,updated timestamptz DEFAULT now());
 CREATE TABLE IF NOT EXISTS desk_users(id uuid PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL,recovery_hash text, epoch integer NOT NULL DEFAULT 0, created timestamptz DEFAULT now());
 CREATE TABLE IF NOT EXISTS desk_sessions(token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES desk_users(id), epoch integer NOT NULL,expires timestamptz NOT NULL);
 CREATE INDEX IF NOT EXISTS desk_sessions_user ON desk_sessions(user_id)`)
 const check=await pool.query('SELECT id FROM desk_users WHERE id=$1',[owner])
 if(!check.rowCount){
 const p=process.env.SWINGDESK_PASSWORD
 if(!p||p.length<16)throw Error('Owner initialization required')
 await pool.query('INSERT INTO desk_users(id,username,password_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',[owner,'bala',await secretHash(p)])
 if(!(await pool.query('SELECT id FROM desk_users WHERE id=$1',[owner])).rowCount)throw Error('Owner initialization failed')
 }
 console.log('Neon authentication ready')
}
setInterval(()=>{
 for(const [ip,a] of attempts)if(a.until<=Date.now())attempts.delete(ip)
},60000).unref()
const send=(res,status,obj,cookies)=>{
 if(cookies)res.setHeader('Set-Cookie',cookies)
 res.writeHead(status,{'Content-Type':'application/json'})
 res.end(obj?JSON.stringify(obj):undefined)
}
const failure=(res,status,error)=>send(res,status,{error})
let pending=0
async function credentials(req,res,id,session){
 const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',').at(-1).trim()
 const rate=ip+':'+req.url,now=Date.now()
 let a=attempts.get(rate)
 if(!a||a.until<=now)a={count:0,until:now+300000}
 if(++a.count>10||pending>=3)return failure(res,429,'Too many requests. Try again in a few minutes.')
 attempts.set(rate,a)
 pending++
 try{
 let bytes=0,chunks=[]
 for await(const chunk of req){bytes+=chunk.length;if(bytes>8192)return failure(res,413,'Input too long.');chunks.push(chunk)}
 const body=new URLSearchParams(Buffer.concat(chunks).toString())
 const username=session?.username||(body.get('username')||'').trim().toLowerCase()
 const password=body.get('password')||'',newPass=body.get('newPassword')||''
 const pg=await database()
 const recovery=token()
 if(req.url==='/register'){
 if(!/^[a-z0-9][a-z0-9_.-]{2,31}$/.test(username)||['swingdesk','bala'].includes(username))return failure(res,400,'Choose another username of 3–32 letters, numbers, dots, dashes or underscores.')
 if(!validPass(password))return failure(res,400,'Use 15–256 characters.')
 const result=await pg.query('INSERT INTO desk_users(id,username,password_hash,recovery_hash) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',[randomUUID(),username,await secretHash(password),digest(recovery)])
 return result.rowCount?send(res,201,{recovery}):failure(res,409,'Username unavailable.')
 }
 if(req.url==='/reset'){
 if(!validPass(newPass))return failure(res,400,'Use 15–256 characters.')
 const result=await pg.query('UPDATE desk_users SET password_hash=$1,recovery_hash=$2,epoch=epoch+1 WHERE username=$3 AND recovery_hash=$4',[await secretHash(newPass),digest(recovery),username,digest((body.get('code')||'').trim())])
 return result.rowCount?send(res,200,{recovery},clearSession):failure(res,400,'Username or recovery code is incorrect.')
 }
 const {rows:[user]}=await pg.query('SELECT id,password_hash,epoch FROM desk_users WHERE username=$1',[username])
 if(!await matches(password,user?.password_hash))return failure(res,401,'Incorrect username or password.')
 if(req.url==='/login'){
 const value=token()
 const result=await pg.query("INSERT INTO desk_sessions(token_hash,user_id,epoch,expires) SELECT $1,id,epoch,now()+interval '12 hours' FROM desk_users WHERE id=$2 AND epoch=$3",[digest(value),user.id,user.epoch])
 if(!result.rowCount)return failure(res,401,'Sign in again.')
 await pg.query('DELETE FROM desk_sessions WHERE token_hash=$1 OR (user_id=$2 AND (expires<=now() OR epoch<>$3))',[digest(id),user.id,user.epoch])
 attempts.delete(rate)
 return send(res,204,null,[cookie(authCookie,value,life/1000),...clearBroker])
 }
 if(!session||user.id!==session.id||user.epoch!==session.epoch)return failure(res,401,'Sign in again.')
 if(req.url==='/recovery'){
 const result=await pg.query('UPDATE desk_users SET recovery_hash=$1 WHERE id=$2 AND epoch=$3',[digest(recovery),user.id,user.epoch])
 return result.rowCount?send(res,200,{recovery}):failure(res,401,'Sign in again.')
 }
 if(!validPass(newPass)||newPass===password)return failure(res,400,'Choose a different password of 15–256 characters.')
 const result=await pg.query('UPDATE desk_users SET password_hash=$1,recovery_hash=$2,epoch=epoch+1 WHERE id=$3 AND epoch=$4',[await secretHash(newPass),digest(recovery),user.id,user.epoch])
 return result.rowCount?send(res,200,{recovery},clearSession):failure(res,401,'Sign in again.')
 }finally{pending--}
}
async function readSession(id){
 if(!/^[A-Za-z0-9_-]{43}$/.test(id))return
 const pg=await database()
 const {rows:[session]}=await pg.query('SELECT u.id,u.username,u.epoch,u.recovery_hash IS NOT NULL AS recovery,s.expires FROM desk_sessions s JOIN desk_users u ON s.user_id=u.id AND u.epoch=s.epoch WHERE s.token_hash=$1 AND s.expires>now()',[digest(id)])
 return session
}
const loginPage=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · HedgeDesk</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px system-ui,sans-serif;background:#090c11;color:#f2f4fa;min-height:100svh;display:grid;place-items:center;padding:20px;--card:#11151d;--line:#2b3343;--muted:#aab5c6;--accent:#aaa7ff;--field:#0b0f16;color-scheme:dark}
body.light{background:#f3f5fa;color:#151a2b;--card:white;--field:white;--muted:#536178;--accent:#5346bd;--line:#d4dbe6;color-scheme:light}
main{width:min(100%,398px);padding:clamp(22px,5vw,36px);border:1px solid var(--line);border-radius:20px;background:var(--card);box-shadow:0 18px 65px #0001}
header{display:flex;align-items:center;gap:11px;font-size:21px;font-weight:750;letter-spacing:-.7px}svg{color:var(--accent)}
h1{font-size:26px;letter-spacing:-.8px;margin:32px 0 6px}p,small{color:var(--muted);margin:0;line-height:1.5}label{display:block;margin:20px 0 7px;font-weight:550;font-size:14px}
input,button{width:100%;border-radius:9px;font:inherit;padding:12px 13px;border:1px solid var(--line);color:inherit;background:var(--field)}button{background:#6859db;color:white;border:0;cursor:pointer;margin:20px 0 14px;font-weight:650}button:disabled{opacity:.65}input:focus-visible,button:focus-visible{outline:2px solid var(--accent)}#error{color:#fc6878;margin-top:12px}.light #error{color:#b3203d}#error:empty{display:none}
nav{display:flex;justify-content:space-between;gap:10px}nav button{color:var(--accent);background:none;padding:2px 0;width:auto;margin:0 0 15px;font-size:14px}#key{font:13px monospace}button:focus-visible{outline-offset:3px}
body{background:#09151a;color:#edf5f4;--card:#122127;--line:#2b4048;--muted:#a4b8bf;--field:#0c181e;--accent:#c5f66b;isolation:isolate}
body:before,body:after{content:'';position:fixed;pointer-events:none;width:87vw;height:70vh;z-index:-1;transform:rotate(-36deg);background:repeating-radial-gradient(ellipse at center,transparent 0 12px,#80d8ac 13px,transparent 14px);mask-image:radial-gradient(ellipse at center,black 20%,transparent 70%);opacity:.23}
body:before{right:47%;top:35%}body:after{left:47%;bottom:35%}
main{width:min(100%,416px);border-radius:23px;box-shadow:0 25px 70px #03080c52}
body.light{--accent:#166246;background:#eef5f2;color:#122127;--line:#d7e5e1}
form button,#continue{color:#102319;background:#c5f66b;font-weight:700}
form button:hover,#continue:hover{background:#d6ff91}
input:focus-visible{outline-offset:1px}
header{font-size:22px}nav{margin:7px 0 10px;flex-wrap:wrap}
</style><body><main>
<header><svg width="34" height="34" viewBox="0 0 34 34" fill="none" aria-hidden="true"><rect width="34" height="34" rx="10" fill="#c5f66b"/><path d="M17 5 6 9v7q0 8 11 14 11-6 11-14V9ZM15 11v5h4v-5h3v13h-3v-5h-4v5h-3V11Z" fill="#13201c"/></svg>HedgeDesk</header>
<h1 id="heading">Sign in</h1><p id="intro">Access your private trading dashboard.</p>
<form method="post" action="/login">
<label for="user">Username</label><input id="user" name="username" autocomplete="username" maxlength="32" required autofocus>
<div id="codeRow" hidden><label for="code">Recovery code</label><input id="code" name="code" autocomplete="off" spellcheck="false"></div>
<label for="pass" id="passLabel">Password</label><input id="pass" type="password" name="password" autocomplete="current-password" required>
<div id="againRow" hidden><label for="again">Confirm password</label><input id="again" type="password" autocomplete="new-password"></div>
<p role="alert" id="error"></p><button id="submit">Sign in</button></form>
<section id="result" hidden><label for="key">One-time recovery code</label><input id="key" readonly onclick="this.select()" autocomplete="off"><button id="continue">I saved it · Sign in</button></section>
<nav><button id="signup">Create account</button><button id="forgot">Forgot password?</button><button id="back" hidden>Back to sign in</button></nav>
<small id="help">Use your HedgeDesk password. Zerodha sign-in is separate.</small></main>
<script>
const el=id=>document.getElementById(id)
let mode='login'
function show(next){
 mode=next
 const login=next==='login',reset=next==='reset',done=next==='done'
 el('heading').textContent={login:'Sign in',register:'Create account',reset:'Reset password',done:'Save your recovery code'}[mode]
 el('intro').textContent={login:'Access your private trading dashboard.',register:'Pick a unique username and a password with at least 15 characters.',reset:'Enter your saved recovery code and a new password of at least 15 characters.',done:'Store this code in a password manager. It replaces any older code and will only be shown once.'}[mode]
 el('codeRow').hidden=!reset;el('code').required=reset
 el('passLabel').textContent=reset?'New password':'Password'
 el('pass').autocomplete=login?'current-password':'new-password'
 el('pass').minLength=login?1:15
 el('againRow').hidden=login;el('again').required=!login
 el('pass').value=el('again').value=el('code').value=el('error').textContent=''
 el('submit').textContent=el('heading').textContent
 el('back').hidden=login||done;el('signup').hidden=el('forgot').hidden=!login
 el('help').hidden=!login;el('result').hidden=!done
 document.querySelector('form').hidden=done
 if(!done)el('key').value=''
}
el('signup').onclick=()=>show('register')
el('forgot').onclick=()=>show('reset')
el('back').onclick=el('continue').onclick=()=>show('login')
document.querySelector('form').onsubmit=async e=>{
 e.preventDefault()
 const current=mode,pass=el('pass').value
 if(current!=='login'&&pass!==el('again').value){el('error').textContent='Passwords do not match.';return}
 const body=new URLSearchParams({username:el('user').value})
 if(current==='reset'){body.set('code',el('code').value);body.set('newPassword',pass)}else body.set('password',pass)
 document.querySelectorAll('button').forEach(b=>b.disabled=true)
 try{
 const res=await fetch('/'+current,{method:'POST',headers:{'X-Swingdesk':'1'},body})
 if(res.status===204){try{localStorage.setItem('desk.logout',String(Date.now()))}catch{}location.replace('/');return}
 const data=await res.json()
 if(data.recovery){show('done');el('key').value=data.recovery;return}
 el('error').textContent=data.error||'Please try again.'
 }catch{el('error').textContent='Connection unavailable. Please retry.'}
 finally{document.querySelectorAll('button').forEach(b=>b.disabled=false)}
}
</script></body></html>`
startDB()
import {networkInterfaces} from 'node:os'
import {isIP} from 'node:net'
// Personal connections are scoped to the authenticated session and portfolio.
// Only encrypted short-lived credentials live in process memory.
const brokerSessions=new Map()
setInterval(()=>{for(const [k,v] of brokerSessions)if(v.until<=Date.now())brokerSessions.delete(k)},60000).unref()
function forgetConnections(id){
 const prefix=digest(id)+':'
 for(const k of brokerSessions.keys())if(k.startsWith(prefix))brokerSessions.delete(k)
}
const portfolioId=s=>typeof s==='string'&&/^(desk3|portfolio\.[a-f0-9-]{36})$/.test(s)
const brokerTypes=['angel','groww','zerodha']
async function brokerGet(url,headers){
 const response=await fetch(url,{headers:{Accept:'application/json',...headers},redirect:'error',signal:AbortSignal.timeout(10000)})
 if(!response.ok)throw Error('broker')
 return response.json()
}
async function holdingRows({kind,apiKey,access}){
 const bearer={Authorization:'Bearer '+access}
 let list,stock,quotes={}
 if(kind==='groww'){
 const headers={...bearer,'X-API-VERSION':'1.0'}
 const out=await brokerGet('https://api.groww.in/v1/holdings/user',headers)
 if(out.status!=='SUCCESS'||!Array.isArray(out.payload?.holdings))throw Error('broker')
 list=out.payload.holdings
 const symbols=[...new Set(list.map(r=>r.trading_symbol).filter(s=>typeof s==='string'&&/^[A-Z0-9&-]{1,24}$/.test(s)))]
 for(let i=0;i<symbols.length;i+=50){
 const q=new URLSearchParams({segment:'CASH',exchange_symbols:symbols.slice(i,i+50).map(s=>'NSE_'+s).join(',')})
 const batch=await brokerGet('https://api.groww.in/v1/live-data/ltp?'+q,headers)
 if(batch.status!=='SUCCESS'||!batch.payload)throw Error('quotes')
 Object.assign(quotes,batch.payload)
 }
 stock=r=>[r.trading_symbol,+r.quantity,+r.average_price,+quotes['NSE_'+r.trading_symbol],0]
 }else if(kind==='angel'){
 let nic
 try{nic=Object.values(networkInterfaces()).flat().find(n=>n.family==='IPv4'&&!n.internal)}catch{}
 const headers={...bearer,'X-PrivateKey':apiKey,'X-UserType':'USER','X-SourceID':'WEB','Content-Type':'application/json'}
 if(nic){headers['X-ClientLocalIP']=nic.address;headers['X-MACAddress']=nic.mac}
 if(isIP(process.env.ANGEL_EGRESS_IP||''))headers['X-ClientPublicIP']=process.env.ANGEL_EGRESS_IP
 const out=await brokerGet('https://apiconnect.angelone.in/rest/secure/angelbroking/portfolio/v1/getHolding',headers)
 if(out.status!==true&&out.status!=='true')throw Error('broker')
 list=out.data
 stock=r=>[String(r.tradingsymbol||'').replace(/-EQ$/,''),+r.quantity,+r.averageprice,+r.ltp,+r.close||0]
 }else if(kind==='zerodha'){
 const out=await brokerGet('https://api.kite.trade/portfolio/holdings',{'X-Kite-Version':'3',Authorization:'token '+apiKey+':'+access})
 list=out.data
 stock=r=>[r.tradingsymbol,+r.quantity,+r.average_price,+r.last_price,+r.close_price||0]
 }
 if(!Array.isArray(list))throw Error('broker')
 const rows=[],seen=new Set()
 for(const r of list){
 if(kind!=='groww'&&r.exchange!=='NSE')continue
 const row=stock(r),[s,q,a,v]=row
 if(typeof s!=='string'||!/^[A-Z0-9&-]{1,24}$/.test(s)||!Number.isSafeInteger(q)||q<=0||!(a>0&&v>0)||!row.slice(1).every(Number.isFinite))continue
 if(seen.has(s))throw Error('duplicate')
 seen.add(s);rows.push(row)
 }
 return {rows,ignored:list.length-rows.length}
}
async function personalBroker(req,res,id,uid){
 const prefix=digest(id)+':'+uid+':',scope=prefix+'angel-login'
 const back=ok=>{res.writeHead(303,{Location:ok?'/#angel-review':'/#angel-error'});res.end()}
 if(req.url.split('?')[0]==='/angel/return'){
 const params=new URL(req.url,'https://localhost').searchParams,nonce=brokerSessions.get(scope)
 if(!nonce||nonce.until<=Date.now()||nonce.state!==params.get('state'))return back(false)
 brokerSessions.delete(scope)
 const access=params.get('auth_token')
 if(!access||!/^[\w.-]{10,8192}$/.test(access))return back(false)
 const k=prefix+nonce.account+':angel'
 brokerSessions.set(k+':preview',{sealed:seal(k,{kind:'angel',apiKey:nonce.apiKey,access}),until:Date.now()+600000})
 return back(true)
 }
 let raw='',body
 try{
 for await(const part of req){raw+=part;if(raw.length>12000)throw Error()}
 body=JSON.parse(raw)
 }catch{return failure(res,400,'Invalid request')}
 const {op,account,kind}=body||{}
 if(!portfolioId(account)||!brokerTypes.includes(kind))return failure(res,400,'Invalid portfolio or broker')
 const k=prefix+account+':'+kind
 const valid=entry=>entry&&entry.until>Date.now()
 const session=brokerSessions.get(k)
 if(op==='status')return send(res,200,{connected:!!valid(session),until:session?.until,hosted:!!process.env.ANGEL_API_KEY})
 if(op==='disconnect'){
 brokerSessions.delete(k);brokerSessions.delete(k+':preview')
 if(kind==='angel')brokerSessions.delete(scope)
 return send(res,200,{ok:true})
 }
 if(op==='angel-login'&&kind==='angel'){
 const apiKey=process.env.ANGEL_API_KEY||body.apiKey
 if(typeof apiKey!=='string'||!/^[-\w]{3,128}$/.test(apiKey))return send(res,200,{error:'Enter the registered SmartAPI app key.'})
 const state=token()
 brokerSessions.set(scope,{state,account,apiKey,until:Date.now()+600000})
 const origin=process.env.RENDER_EXTERNAL_URL||'https://swingdesk-nr4g.onrender.com'
 return send(res,200,{url:'https://smartapi.angelone.in/publisher-login?'+new URLSearchParams({api_key:apiKey,redirect_url:origin+'/angel/return',state})})
 }
 if(op==='confirm'){
 const preview=brokerSessions.get(k+':preview')
 if(!valid(preview)||!body.review||preview.review!==body.review)return send(res,200,{error:'Preview expired. Reconnect and review again.'})
 brokerSessions.delete(k+':preview')
 const now=Date.now(),cutoff=Date.parse(new Date(now+19800000).toISOString().slice(0,10)+'T06:00:00+05:30')
 const until=Math.min(now+life,cutoff>now?cutoff:cutoff+86400000)
 brokerSessions.set(k,{sealed:preview.sealed,until,user:randomUUID()})
 return send(res,200,{user:brokerSessions.get(k).user,until})
 }
 try{
 let credentials
 if(op==='preview'){
 const {apiKey,access}=body
 if(typeof access!=='string'||!/^[-A-Za-z0-9._~+/=]{8,8192}$/.test(access)||kind!=='groww'&&(typeof apiKey!=='string'||!/^[-\w]{3,128}$/.test(apiKey)))return send(res,200,{error:'Check the API key and access token format.'})
 credentials={kind,apiKey:kind==='groww'?'':apiKey,access}
 }else if(op==='sync'||op==='returned'&&kind==='angel'){
 const entry=op==='sync'?session:brokerSessions.get(k+':preview')
 if(!valid(entry))return send(res,200,{expired:true})
 credentials=unseal(k,entry.sealed)
 }else return failure(res,400,'Invalid operation')
 const result=await holdingRows(credentials)
 if(!result.rows.length)return send(res,200,{error:'No eligible NSE holdings with quantity, cost and price. Check broker access or import a file.'})
 if(op==='sync')return send(res,200,{...result,user:session.user,account})
 const review=token()
 brokerSessions.set(k+':preview',{sealed:seal(k,credentials),until:Date.now()+300000,review})
 return send(res,200,{...result,account,review})
 }catch{return send(res,200,{error:'Broker data unavailable. Check token expiry, API permissions and quote access. Holdings unchanged.'})}
}

const depthCache=new Map()
async function kiteDepth(req,id,uid,{kind,account,s,exp,strikes,lot}){
 const unavailable={message:'Connect Zerodha with market data access in this portfolio.'}
 if(!portfolioId(account)||!['kite','zerodha'].includes(kind)||!Array.isArray(strikes)||strikes.length>12||!strikes.every(x=>x>0&&Number.isFinite(x))||typeof s!=='string'||!/^[-A-Z0-9&.]{1,40}$/.test(s))return unavailable
 let session
 if(kind==='kite'){
 const c=req.headers.cookie?.split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-swingkite='))
 if(!c)return unavailable
 const k=unseal(uid+':kite',c.split('=')[1])
 if(k.account!==account||!(k.expires>Date.now())||k.key!==process.env.KITE_API_KEY)return unavailable
 session={apiKey:k.key,access:k.access}
 }else{
 const scope=digest(id)+':'+uid+':'+account+':zerodha',v=brokerSessions.get(scope)
 if(!v||v.until<=Date.now())return unavailable
 session=unseal(scope,v.sealed)
 }
 const headers={'X-Kite-Version':'3',Authorization:'token '+session.apiKey+':'+session.access}
 const read=async path=>{
 const r=await fetch('https://api.kite.trade/'+path,{headers,redirect:'error',signal:AbortSignal.timeout(9500)})
 if(!r.ok)throw Error()
 return r
 }
 const exchange=s.startsWith('MCX-')?'MCX':'NFO',name=s.replace(/^MCX-/,'')
 const today=new Date(Date.now()+19800000).toISOString().slice(0,10)
 let cached=depthCache.get(exchange)
 if(cached?.day!==today){
 const csv=await(await read('instruments/'+exchange)).text()
 const symbols=new Map()
 for(const line of csv.split(/\r?\n/)){
 const [,,symbol,root,,expiry,strike,,size,type,,ex]=line.replaceAll('"','').split(',')
 if(ex!==exchange||!['CE','PE'].includes(type))continue
 const key=[root,expiry,+strike,+size,type].join('|')
 symbols.set(key,symbols.has(key)?null:ex+':'+symbol)
 }
 cached={day:today,symbols};depthCache.set(exchange,cached)
 }
 const lookup=new Map(),params=new URLSearchParams()
 for(const strike of strikes)for(const type of ['CE','PE']){
 const key=cached.symbols.get([name,exp,strike,lot,type].join('|'))
 if(key){lookup.set(key,strike+type);params.append('i',key)}
 }
 if(!lookup.size)return {message:'No exact Kite symbol, lot and expiry match.'}
 const {data}=await(await read('quote?'+params)).json(),quotes={}
 for(const [key,k] of lookup){
 const row=data?.[key],buy=row?.depth?.buy?.[0],sell=row?.depth?.sell?.[0]
 const ts=Date.parse(String(row?.timestamp).replace(' ','T')+'+05:30')
 if(ts&&buy?.quantity>0&&sell?.quantity>0)quotes[k]={ts,bid:buy.price,ask:sell.price,buy:buy.quantity,sell:sell.quantity}
 }
 return {quotes,message:Object.keys(quotes).length?'':'No two-sided quotes available.'}
}
const workerText=`self.addEventListener('push',e=>e.waitUntil(self.registration.showNotification('HedgeDesk',{body:'Review your saved risk alerts in HedgeDesk.',tag:'desk-review',data:'/'})))
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.openWindow('/'))})`
let pushInit
async function pushDB(){
 const pg=await database()
 pushInit??=(async()=>{
 await pg.query('CREATE TABLE IF NOT EXISTS desk_push_keys (id int PRIMARY KEY, encrypted text NOT NULL); CREATE TABLE IF NOT EXISTS desk_push (sid text PRIMARY KEY REFERENCES desk_sessions(token_hash) ON DELETE CASCADE, endpoint_hash text UNIQUE, encrypted text NOT NULL, sent text, checked timestamptz)')
 const push=(await import('web-push')).default
 await pg.query('INSERT INTO desk_push_keys VALUES(1,$1) ON CONFLICT DO NOTHING',[seal('push-keys',push.generateVAPIDKeys())])
 const keys=unseal('push-keys',(await pg.query('SELECT encrypted FROM desk_push_keys WHERE id=1')).rows[0].encrypted)
 push.setVapidDetails('https://swingdesk-nr4g.onrender.com/',keys.publicKey,keys.privateKey)
 return {pg,push,key:keys.publicKey}
 })().catch(e=>{pushInit=null;throw e})
 return pushInit
}
function pushValid(sub){
 try{
 const u=new URL(sub.endpoint)
 return u.protocol==='https:'&&!u.port&&!u.username&&!u.password&&/^(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|([a-z0-9-]+\.)?push\.apple\.com|[a-z0-9-]+\.notify\.windows\.com)$/.test(u.hostname)&&u.pathname.length>5&&typeof sub.keys.auth==='string'&&typeof sub.keys.p256dh==='string'
 }catch{return false}
}
async function backgroundConfig(id,body){
 const {pg,push,key}=await pushDB(),sid=digest(id)
 if(body.op==='off'){await pg.query('DELETE FROM desk_push WHERE sid=$1',[sid]);return {off:true}}
 if(body.op==='status'){
 const row=(await pg.query('SELECT encrypted,checked,sent FROM desk_push WHERE sid=$1',[sid])).rows[0]
 const saved=row&&unseal(sid,row.encrypted),sent=JSON.parse(row?.sent||'{}')
 const hits=(sent.hits||[]).map(k=>{
 if(k.startsWith('e'))return 'Expiry '+k.slice(1)
 const r=saved.rules[+k.slice(1)]
 return r.s+(r.dir>0?' ≥ ':' ≤ ')+r.v
 })
 return {key,active:!!row,account:saved?.account,checked:row?.checked,day:sent.day,hits}
 }
 const {account,sub,rules,expiries}=body
 if(body.op!=='save'||!portfolioId(account)||!pushValid(sub)||!Array.isArray(rules)||!Array.isArray(expiries)||rules.length>60||expiries.length>60||!rules.every(r=>/^[A-Z0-9&.-]{1,30}$/.test(r.s)&&[1,-1].includes(r.dir)&&Number.isFinite(r.v)&&r.v>0)||!expiries.every(e=>/^\d{4}-\d\d-\d\d$/.test(e)))return {error:'Invalid subscription or more than 60 thresholds or expiries.'}
 const encrypted=seal(sid,{account,sub,rules,expiries})
 await pg.query('DELETE FROM desk_push WHERE endpoint_hash=$1 AND sid<>$2',[digest(sub.endpoint),sid])
 await pg.query('INSERT INTO desk_push (sid,endpoint_hash,encrypted) VALUES($1,$2,$3) ON CONFLICT (sid) DO UPDATE SET endpoint_hash=$2,encrypted=$3,sent=NULL,checked=NULL',[sid,digest(sub.endpoint),encrypted])
 return {active:true}
}
function pushSignals(data,quotes,now){
 const day=new Date(now+19800000).toISOString().slice(0,10)
 const hits=data.rules.flatMap(({s,v,dir},i)=>{
 const q=quotes[s]
 return q?.price>0&&q.ts<=now+5000&&now-q.ts<180000&&(q.price-v)*dir>=0?['r'+i]:[]
 })
 for(const e of data.expiries)if(e>=day&&Date.parse(e)-Date.parse(day)<=3*864e5)hits.push('e'+e)
 return {day,hits}
}
let lastRun=0,pushBusy=false
async function checkBackground(){
 const now=Date.now(),local=new Date(now+19800000),m=local.getUTCHours()*60+local.getUTCMinutes()
 if(!cloudReady||pushBusy||now-lastRun<115000||local.getUTCDay()%6===0||m<555||m>935)return
 lastRun=now;pushBusy=true
 try{
 const {pg,push}=await pushDB()
 const {rows}=await pg.query('SELECT p.* FROM desk_push p JOIN desk_sessions s ON p.sid=s.token_hash JOIN desk_users u ON s.user_id=u.id WHERE s.epoch=u.epoch AND s.expires>now()')
 for(const row of rows)try{
 const data=unseal(row.sid,row.encrypted),symbols=[...new Set(data.rules.map(r=>r.s))],quotes={}
 for(let i=0;i<symbols.length;i+=15){
 const request=new Request('https://swingdesk.local/kite/prices?q='+encodeURIComponent(symbols.slice(i,i+15).join(',')),{headers:{'x-swingdesk-auth':'background'}})
 const result=await app.fetch(request,{})
 Object.assign(quotes,(await result.json()).quotes)
 }
 const {day,hits}=pushSignals(data,quotes,Date.now()),old=JSON.parse(row.sent||'{}')
 const sent=new Set(old.day===day?old.hits:[]),fresh=hits.filter(x=>!sent.has(x))
 if(fresh.length){
 await push.sendNotification(data.sub,JSON.stringify({review:true}),{TTL:300,timeout:8000})
 fresh.forEach(x=>sent.add(x))
 }
 await pg.query('UPDATE desk_push SET checked=now(),sent=$2 WHERE sid=$1 AND encrypted=$3',[row.sid,JSON.stringify({day,hits:[...sent]}),row.encrypted])
 }catch(e){if([404,410].includes(e.statusCode))await pg.query('DELETE FROM desk_push WHERE sid=$1 AND encrypted=$2',[row.sid,row.encrypted])}
 }finally{pushBusy=false}
}
setInterval(()=>checkBackground().catch(()=>{}),120000).unref()

createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('X-Frame-Options','DENY')
  res.setHeader('Referrer-Policy','no-referrer')
  try{
    if(req.method==='GET'&&req.url==='/desk-worker.js'){res.writeHead(200,{'Content-Type':'text/javascript'});return res.end(workerText)}
    if(req.method==='POST'&&req.url==='/scheduled-review'){await checkBackground();res.writeHead(204);return res.end()}
    const post=req.method==='POST'&&['/depth','/background','/login','/logout','/register','/reset','/recovery','/change','/logout-all','/cloud','/broker','/kite/sync','/kite/disconnect'].includes(req.url)&&req.headers['x-swingdesk']==='1'&&req.headers['sec-fetch-site']!=='cross-site'
    if(!post&&!['GET','HEAD'].includes(req.method)){res.writeHead(405);return res.end()}
    if(req.url==='/healthz'){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok')}
    if(req.url==='/login'&&post&&!cloudReady)return failure(res,503,'Database configuration required.')
    const id=req.headers.cookie?.split(';').map(v=>v.trim()).find(v=>v.startsWith(authCookie+'='))?.slice(authCookie.length+1)||''
    if(post&&['/login','/register','/reset'].includes(req.url))return await credentials(req,res,id)
    if(post&&req.url==='/logout'){
      forgetConnections(id)
      if(id)await (await database()).query('DELETE FROM desk_sessions WHERE token_hash=$1',[digest(id)])
      return send(res,204,null,clearSession)
    }
    const session=await readSession(id)
    if(!session){
      if(!post&&['/','/login'].includes(req.url.split('?')[0])){
        res.writeHead(200,{'Content-Type':'text/html;charset=utf-8','Content-Security-Policy':"default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"})
        return res.end(loginPage)
      }
      if(!post&&(req.url.startsWith('/kite/return')||req.url.startsWith('/angel/return'))){res.writeHead(303,{Location:'/login'});return res.end()}
      return failure(res,401,'Sign in to HedgeDesk')
    }
    const uid=session.id
    if(post&&req.headers['x-desk-user']!==uid)return failure(res,409,'Account changed. Reload this tab.')
    if(post&&['/depth','/background'].includes(req.url)){
      let chunks=[],bytes=0
      for await(const b of req){bytes+=b.length;if(bytes>16384)return failure(res,413,'Too large');chunks.push(b)}
      const body=JSON.parse(Buffer.concat(chunks).toString())
      if(req.url==='/depth')return send(res,200,await kiteDepth(req,id,uid,body).catch(()=>({message:'Depth unavailable. Verify your Kite session and quote access.'})))
      return send(res,200,await backgroundConfig(id,body))
    }
    if(req.url==='/session')return send(res,200,{remaining:session.expires.getTime()-Date.now(),uid})
    if((post&&req.url==='/broker')||(!post&&req.method==='GET'&&req.url.split('?')[0]==='/angel/return'))return await personalBroker(req,res,id,uid)
    if(post&&req.url==='/logout-all'){
      forgetConnections(id)
      await (await database()).query('UPDATE desk_users SET epoch=epoch+1 WHERE id=$1 AND epoch=$2',[uid,session.epoch])
      return send(res,200,{ok:true},clearSession)
    }
    if(post&&['/change','/recovery'].includes(req.url))return await credentials(req,res,id,session)
    if(req.url==='/login'){res.writeHead(303,{Location:'/'});return res.end()}
    if(post&&req.url==='/cloud'){
      let size=0,chunks=[]
      for await(const part of req){size+=part.length;if(size>5*1024*1024){res.writeHead(413);return res.end()}chunks.push(part)}
      res.setHeader('Content-Type','application/json')
      try{return res.end(JSON.stringify(await cloud(JSON.parse(Buffer.concat(chunks).toString()),uid)))}
      catch{return res.end(JSON.stringify({error:'Backup unavailable. Check the database connection and encryption key.'}))}
    }
    const headers={'x-swingdesk-auth':uid,cookie:req.headers.cookie||''}
    const request=new Request('https://swingdesk.local'+req.url,{headers,method:req.method})
    const response=await app.fetch(request,{seal:(scope,x)=>seal(uid+':'+scope,x),unseal:(scope,x)=>unseal(uid+':'+scope,x),cloudReady,sessionReady:key.length===32,KITE_API_KEY:process.env.KITE_API_KEY,KITE_API_SECRET:process.env.KITE_API_SECRET})
    res.writeHead(response.status,Object.fromEntries(response.headers))
    if(req.method==='HEAD')return res.end()
    if(response.headers.get('Content-Type')?.includes('text/html')){
      const account={uid,username:session.username,owner:uid===owner,recovery:session.recovery}
      return res.end((await response.text()).replace('<html lang=en>',()=>'<html lang=en><script>window.deskUser='+JSON.stringify(account).replaceAll('<','\\u003c')+'</script>'))
    }
    res.end(Buffer.from(await response.arrayBuffer()))
  }catch{
    if(!res.headersSent&&req.method==='POST')return failure(res,503,'Service temporarily unavailable. Try again.')
    if(!res.headersSent)res.writeHead(502)
    res.end('Data temporarily unavailable')
  }
}).listen(Number(process.env.PORT||10000),'0.0.0.0')
