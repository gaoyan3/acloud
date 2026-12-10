// Loopback-only second-product gateway for review. Not a production OIDC server or cluster API.
import {createServer} from 'node:http';
import {createReadStream} from 'node:fs';
import {stat} from 'node:fs/promises';
import {createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import {resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';

function reviewOrigin(input,label){
  const u=new URL(input);
  if(u.protocol!=='http:'||!u.port||
    !(u.hostname==='127.0.0.1'||u.hostname==='127.0.0.2'||u.hostname==='localhost'||u.hostname.endsWith('.localhost'))
    ||u.origin!==input)throw Error(label+' must be a bare loopback HTTP origin for this local review');
  return u;
}
const publicOrigin=reviewOrigin(process.env.ACLOUD_KUBE_ORIGIN??'http://kube.localhost:8092','ACLOUD_KUBE_ORIGIN');
const iamOrigin=reviewOrigin(process.env.ACLOUD_IAM_ORIGIN??'http://iam.localhost:8090','ACLOUD_IAM_ORIGIN');
const authority=reviewOrigin(process.env.ACLOUD_IAM_BACKEND??'http://127.0.0.1:8091','ACLOUD_IAM_BACKEND');
if(publicOrigin.hostname===iamOrigin.hostname)throw Error('Use distinct hostnames to verify separate product cookies');
const secret=process.env.ACLOUD_CONSOLE_BRIDGE_TOKEN;
if(!secret||!/^[A-Za-z0-9_-]{32,128}$/.test(secret))throw Error('Review bridge token required');
const staticRoot=process.env.ACLOUD_KUBE_STATIC_ROOT??fileURLToPath(new URL('../../web/acloud-kubernetes/dist/',import.meta.url));
await stat(resolve(staticRoot,'index.html'));
const registry=[
  {id:'engineering-monitoring',name:'监控集群',scope:'a/engineering/monitoring',provider:'自建',region:'华东',version:'1.32',status:'ready',nodes:3},
  {id:'engineering-network',name:'网络联调集群',scope:'a/engineering/network',provider:'自建',region:'华北',version:'1.32',status:'ready',nodes:4},
  {id:'customer-monitoring',name:'客户交付集群',scope:'a/customer/monitoring',provider:'自建',region:'华南',version:'1.31',status:'maintenance',nodes:2},
].map(item=>({...item,arn:'arn:acloud:kubernetes:::cluster/'+item.id}));
const headers={
  'cache-control':'no-store',
  'referrer-policy':'no-referrer',
  'x-content-type-options':'nosniff',
  'x-frame-options':'DENY',
  'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
};
const sessions=new Map(), flows=new Map();
const stateCookie='acloud_kube_flow', sessionCookie='acloud_kube_session';
const rand=()=>randomBytes(32).toString('base64url');
const opaque=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{32,80}$/.test(v);
const digest=v=>createHash('sha256').update(v).digest('hex');
function cookie(name,v,age){
  return name+'='+v+'; Path=/; Max-Age='+age+'; HttpOnly; SameSite=Lax';
}
function oneCookie(req,key){
  const found=(req.headers.cookie??'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(key+'='));
  if(found.length!==1)return null;
  const value=found[0].slice(key.length+1);
  return opaque(value)?value:null;
}
function send(res,status,value,extra={}){
  res.writeHead(status,{...headers,...extra,...(value===null?{}:{'content-type':'application/json; charset=utf-8'})});
  res.end(value===null?undefined:JSON.stringify(value));
}
function redirect(res,destination,extra={}){
  send(res,303,null,{location:destination,...extra});
}
function prune(map){
  const now=Date.now();for(const [id,v] of map)if(v.until<=now)map.delete(id);
}
function returnPath(input){
  if(input===null||input==='')return '/';
  if(input.length>2048||!input.startsWith('/')||input.startsWith('//')||/[\\\r\n]/.test(input))return null;
  const safe=new URL(input,publicOrigin);
  if(safe.origin!==publicOrigin.origin||safe.pathname!=='/'||safe.hash)return null;
  if(Array.from(safe.searchParams.keys()).some(k=>k!=='scope'&&k!=='role'))return null;
  if(safe.searchParams.getAll('scope').length>1||safe.searchParams.getAll('role').length>1)return null;
  return safe.pathname+safe.search;
}
async function bridge(path,body){
  const upstream=await fetch(authority.origin+path,{method:'POST',redirect:'error',signal:AbortSignal.timeout(4000),
    headers:{'content-type':'application/json','authorization':'Bearer '+secret},body:JSON.stringify(body)});
  const data=await upstream.json().catch(()=>null);
  return {status:upstream.status,data};
}
function sameOrigin(req){
  return req.headers.origin===publicOrigin.origin && req.headers.host===publicOrigin.host;
}

const mimes={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.svg':'image/svg+xml','.woff2':'font/woff2'};
createServer(async(req,res)=>{
  try {
    if(req.headers.host!==publicOrigin.host)return send(res,421,{error:'错误的产品访问域名'});
    const url=new URL(req.url,publicOrigin);
    if(url.origin!==publicOrigin.origin)return send(res,400,{error:'无效请求'});
    prune(sessions);prune(flows);
    if(req.method==='GET'&&url.pathname==='/api/health')return send(res,200,{status:'ok'});
    if(req.method==='GET'&&url.pathname==='/auth/login'){
      const landing=returnPath(url.searchParams.get('return_to'));
      if(landing===null||url.searchParams.getAll('return_to').length>1)return send(res,400,{error:'无效的返回地址'});
      if(flows.size>=1024)return send(res,503,{error:'登录暂不可用'});
      const state=rand();
      flows.set(digest(state),{landing,until:Date.now()+120000});
      const target=new URL('/api/scoped/console/authorize',iamOrigin);
      target.searchParams.set('state',state);
      return redirect(res,target.href,{'set-cookie':cookie(stateCookie,state,120)});
    }
    if(req.method==='GET'&&url.pathname==='/auth/callback'){
      const state=url.searchParams.get('state'),code=url.searchParams.get('code'),from=oneCookie(req,stateCookie);
      if(url.searchParams.getAll('state').length!==1||url.searchParams.getAll('code').length!==1||!opaque(state)||!opaque(code)||!from||
        state.length!==from.length||!timingSafeEqual(Buffer.from(state),Buffer.from(from)))return send(res,403,{error:'登录状态不匹配'});
      const key=digest(state),flow=flows.get(key);
      if(!flow)return send(res,403,{error:'登录请求已使用或过期'});
      flows.delete(key);
      if(sessions.size>=2048)return send(res,503,{error:'登录暂不可用'});
      const exchanged=await bridge('/internal/console/exchange',{code,state});
      if(exchanged.status!==200||!opaque(exchanged.data?.grant))return send(res,403,{error:'无法确认 IAM 登录，请从控制台重新进入'});
      const id=rand();
      sessions.set(digest(id),{grant:exchanged.data.grant,until:Date.now()+8*3600000});
      return redirect(res,flow.landing,{'set-cookie':[cookie(stateCookie,'',0),cookie(sessionCookie,id,28800)]});
    }
    if(req.method==='POST'&&url.pathname==='/api/logout'){
      if(!sameOrigin(req))return send(res,403,{error:'request origin is not allowed'});
      const value=oneCookie(req,sessionCookie);
      if(value)sessions.delete(digest(value));
      return send(res,204,null,{'set-cookie':cookie(sessionCookie,'',0)});
    }
    if(req.method==='GET'&&(url.pathname==='/api/session'||url.pathname==='/api/kubernetes/clusters')){
      const value=oneCookie(req,sessionCookie),key=value&&digest(value),session=key&&sessions.get(key);
      const profile=session?await bridge('/internal/console/session',{grant:session.grant}):null;
      const isSession=url.pathname==='/api/session';
      if(!profile||profile.status===401||profile.status===403||profile.status===404){
        if(key)sessions.delete(key);
        return isSession?send(res,200,{authenticated:false}):send(res,401,{error:'请先登录 ACloud'});
      }
      if(profile.status!==200||!profile.data?.authenticated)return send(res,503,{error:'身份服务暂不可用'});
      const info={...profile.data,products:{iam:iamOrigin.origin,kubernetes:publicOrigin.origin}};
      if(isSession)return send(res,200,info);
      const scope=url.searchParams.get('scope'),role=url.searchParams.get('role');
      if(!scope||url.searchParams.getAll('scope').length!==1||url.searchParams.getAll('role').length>1||
        Array.from(url.searchParams.keys()).some(k=>k!=='scope'&&k!=='role'))return send(res,400,{error:'无效的工作区'});
      const selected=info.scopes.find(x=>x.id===scope&&(x.access||(x.kind==='account'&&info.scopes.some(p=>p.kind==='project'&&p.parent===scope&&p.access))));
      if(!selected||!['account','project'].includes(selected.kind))return send(res,403,{error:'没有访问此账号或项目的权限'});
      const account=selected.kind==='account'?selected.id:selected.parent;
      if(role&&!(info.roles_by_account?.[account]??[]).some(x=>x.id===role))return send(res,403,{error:'此角色不在当前账号或已被撤销'});
      const accessible=new Set(info.scopes.filter(x=>x.access&&x.parent===account).map(x=>x.id));
      const candidates=registry.filter(item=>(selected.access&&item.scope===scope)||(selected.kind==='account'&&accessible.has(item.scope)));
      if(!candidates.length)return send(res,200,{items:[],source:'fixture'});
      const result=await bridge('/internal/console/check',{grant:session.grant,resources:candidates.map(x=>x.arn),
        ...(role?{active_role:{account,role}}:{})});
      if(result.status!==200||!Array.isArray(result.data?.checks))return send(res,
        result.status===401?401:result.status===403?403:503,{error:'无法确认集群访问权限'});
      const allowed=new Set(result.data.checks.filter(x=>x.decision==='allow').map(x=>x.resource));
      return send(res,200,{items:candidates.filter(x=>allowed.has(x.arn)).map(({arn,...card})=>card),source:'fixture'});
    }
    if(url.pathname.startsWith('/api/')||url.pathname.startsWith('/auth/'))return send(res,404,{error:'路径不存在'});
    if(req.method!=='GET'&&req.method!=='HEAD')return send(res,405,{error:'方法不支持'});
    const path=url.pathname==='/'?'index.html':url.pathname.startsWith('/assets/')?url.pathname.slice(1):null;
    if(!path)return send(res,404,{error:'页面不存在'});
    const file=resolve(staticRoot,path),root=resolve(staticRoot);
    const suffix=file.slice(file.lastIndexOf('.'));
    if(!file.startsWith(root+sep)||!mimes[suffix])return send(res,404,{error:'文件不存在'});
    const entry=await stat(file).catch(()=>null);
    if(!entry?.isFile())return send(res,404,{error:'文件不存在'});
    res.writeHead(200,{...headers,'content-type':mimes[suffix],'content-length':entry.size,
      ...(path==='index.html'?{}:{'cache-control':'public, max-age=31536000, immutable'})});
    if(req.method==='HEAD')return res.end();
    createReadStream(file).on('error',()=>res.destroy()).pipe(res);
  }catch(e){if(!res.headersSent)send(res,503,{error:'控制台服务暂不可用'});else res.destroy();}
}).listen(Number(publicOrigin.port),'127.0.0.1',()=>console.log('Kubernetes review console '+publicOrigin.origin));
