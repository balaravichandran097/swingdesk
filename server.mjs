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
const expected=digest('Basic '+Buffer.from('swingdesk:'+password).toString('base64'))
createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('X-Content-Type-Options','nosniff')
  res.setHeader('X-Frame-Options','DENY')
  res.setHeader('Referrer-Policy','no-referrer')
  try{
    const post=req.method==='POST'&&['/cloud','/kite/sync','/kite/disconnect'].includes(req.url)&&req.headers['x-swingdesk']==='1'&&req.headers['sec-fetch-site']!=='cross-site'
    if(!post&&!['GET','HEAD'].includes(req.method)){res.writeHead(405);return res.end()}
    if(req.url==='/healthz'){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok')}
    if(!timingSafeEqual(expected,digest(req.headers.authorization||''))){
      res.writeHead(401,{'WWW-Authenticate':'Basic realm="Swingdesk", charset="UTF-8"'})
      return res.end('Sign in to Swingdesk')
    }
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
