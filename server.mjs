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
    if(!['GET','HEAD'].includes(req.method)){res.writeHead(405);return res.end()}
    if(req.url==='/healthz'){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok')}
    if(!timingSafeEqual(expected,digest(req.headers.authorization||''))){
      res.writeHead(401,{'WWW-Authenticate':'Basic realm="Swingdesk", charset="UTF-8"'})
      return res.end('Sign in to Swingdesk')
    }
    const headers={'x-swingdesk-auth':'owner',cookie:req.headers.cookie||''}
    const request=new Request('https://swingdesk.local'+req.url,{headers})
    const response=await app.fetch(request,{KITE_API_KEY:process.env.KITE_API_KEY,KITE_API_SECRET:process.env.KITE_API_SECRET})
    res.writeHead(response.status,Object.fromEntries(response.headers))
    res.end(req.method==='HEAD'?undefined:Buffer.from(await response.arrayBuffer()))
  }catch{
    if(!res.headersSent)res.writeHead(502)
    res.end('Data temporarily unavailable')
  }
}).listen(Number(process.env.PORT||10000),'0.0.0.0')
