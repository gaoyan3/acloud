import { createServer as httpServer, request as httpRequest } from 'node:http';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createAccessLogger } from '../packages/http-access.mjs';

const startup = (phase, status) => console.error(JSON.stringify({event:'startup', service:'acloud-home-web', phase, status}));
startup('config','begin');
const configError = message => { startup('config','failed'); throw new Error(message); };
function parseOrigin(value, field) {
  try { return new URL(value); } catch { configError(field + ' must be a valid HTTP origin'); }
}
const host = process.env.PORTAL_WEB_HOST || '127.0.0.1';
const port = Number(process.env.PORTAL_WEB_PORT || 8090);
const cookieDomain = process.env.PORTAL_COOKIE_DOMAIN || '';
if (cookieDomain && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(cookieDomain))
  configError('PORTAL_COOKIE_DOMAIN must be a DNS domain');
const cookieHosts = new Set([cookieDomain,'iam.'+cookieDomain,'kubernetes.'+cookieDomain,'account.'+cookieDomain,'dns.'+cookieDomain]);
function shareCookie(cookies, authority) {
  const hostname = authority.toLowerCase().replace(/:\d+$/, '');
  if (!cookieDomain || !cookies || !cookieHosts.has(hostname)) return cookies;
  return cookies.map(value => value.startsWith('acloud_scope_review=') && !/(?:^|;)\s*domain=/i.test(value)
    ? value+'; Domain='+cookieDomain : value);
}
const origin = parseOrigin(process.env.PORTAL_BACKEND_URL || 'http://127.0.0.1:8091','PORTAL_BACKEND_URL');
if (origin.protocol !== 'http:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash)
  configError('PORTAL_BACKEND_URL must be an HTTP origin without credentials, path, query or fragment');
if (!Number.isInteger(port) || port < 1 || port > 65535) configError('Invalid PORTAL_WEB_PORT');
function productOrigin(key) {
  if (!process.env[key]) return null;
  const url = parseOrigin(process.env[key], key);
  if (url.protocol !== 'http:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
    configError(key+' must be a bare HTTP origin');
  return url;
}
const iamOrigin = productOrigin('PORTAL_IAM_ORIGIN');
const kubeOrigin = productOrigin('PORTAL_KUBE_ORIGIN');
const kubeApi = productOrigin('PORTAL_KUBE_BACKEND_URL');
const accountOrigin = productOrigin('PORTAL_ACCOUNT_ORIGIN');
const accountApi = productOrigin('PORTAL_ACCOUNT_BACKEND_URL');
const dnsApi = productOrigin('PORTAL_DNS_BACKEND_URL');
const dnsOrigin = productOrigin('PORTAL_DNS_ORIGIN');
const root = fileURLToPath(new URL('dist/', import.meta.url));
startup('assets','begin');
const iamRoot=process.env.PORTAL_IAM_DIST ? path.resolve(process.env.PORTAL_IAM_DIST) : null;
const kubeRoot=process.env.PORTAL_KUBE_DIST ? path.resolve(process.env.PORTAL_KUBE_DIST) : null;
try {
  for (const directory of [root, iamRoot, kubeRoot].filter(Boolean)) {
    if (!(await stat(path.join(directory, 'index.html'))).isFile()) throw Error('Not a file');
  }
} catch {
  startup('assets','failed');
  throw Error('Console index.html unavailable');
}
const headers = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
};
const mime = new Map([['.js', 'text/javascript; charset=utf-8'], ['.css', 'text/css; charset=utf-8'], ['.svg', 'image/svg+xml'], ['.png', 'image/png']]);

function proxy(req, res) {
  const hosts = req.headersDistinct.host;
  if (hosts?.length !== 1) {
    res.writeHead(400, headers).end();
    return;
  }
  // Preserve the browser-facing Host while dialing only the configured backend.
  const pathname=req.url.split('?')[0];
  if (pathname.startsWith('/api/scoped/kubernetes/')||pathname.startsWith('/api/scoped/dns/')||pathname.startsWith('/api/scoped/account-admin/')){
    res.writeHead(404,headers).end();
    return;
  }
  const accounts=pathname.startsWith('/api/account/');
  const dns=pathname.startsWith('/api/dns/');
  const authority=hosts[0].toLowerCase().replace(/:\d+$/,'');
  if(accounts&&(!accountApi || cookieDomain&&cookieHosts.has(authority)&&authority!=='account.'+cookieDomain)){
    res.writeHead(404,headers).end();return;
  }
  if(dns&&(!dnsApi || cookieDomain&&authority!=='dns.'+cookieDomain)){res.writeHead(404,headers).end();return;}
  const kubernetes=pathname.startsWith('/api/kubernetes/');
  if(kubernetes&&!kubeApi){res.writeHead(503,headers).end();return;}
  const targetOrigin=dns?dnsApi:accounts?accountApi:kubernetes?kubeApi:origin;
  const forwarded = { host: hosts[0] };
  for (const key of ['cookie', 'origin', 'content-type', 'content-length', 'accept', 'sec-fetch-site', 'x-acloud-intent']) {
    if (req.headers[key] !== undefined) forwarded[key] = req.headers[key];
  }
  // Representation selection is not a trust signal. Forward only the one
  // negotiated value, and only on the expected verb/path combinations.
  if (((pathname==='/api/session'&&req.method==='GET')||(pathname==='/api/login'&&req.method==='POST'))
      && req.headersDistinct['x-acloud-session-view']?.length===1
      && req.headersDistinct['x-acloud-session-view'][0]==='home-v1')
    forwarded['x-acloud-session-view']='home-v1';
  const target = httpRequest(targetOrigin, { method: req.method, path: req.url, headers: forwarded, timeout: 35_000 }, (upstream) => {
    const selected = {};
    for (const key of ['content-type', 'set-cookie', 'retry-after']) {
      if (upstream.headers[key] !== undefined) selected[key] = upstream.headers[key];
    }
    if (selected['set-cookie']) selected['set-cookie'] = shareCookie(selected['set-cookie'], hosts[0]);
    // The local authority owns the exact registered product callback. Do not
    // relay Location on other API paths or on non-redirect responses.
    if (req.method==='GET' && req.url.split('?')[0]==='/api/scoped/console/authorize'
      && [302,303].includes(upstream.statusCode) && typeof upstream.headers.location==='string') {
      selected.location=upstream.headers.location;
    }
    res.writeHead(upstream.statusCode, { ...headers, 'Cache-Control': 'no-store', ...selected });
    upstream.on('error', () => res.destroy());
    upstream.pipe(res);
  });
  const fail = () => {
    if (res.headersSent) { res.destroy(); return; }
    if (res.destroyed) return;
    const unknown = req.method === 'POST' && ['/api/scoped/changes','/api/account/changes'].includes(req.url) || (targetOrigin===kubeApi||targetOrigin===dnsApi)&&['POST','PATCH','DELETE'].includes(req.method);
    res.writeHead(502, { ...headers, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(unknown
      ? { error: '页面后端连接中断，提交结果未知。请刷新后确认是否已保存。', outcome_unknown: true }
      : { error: '页面后端暂时无法连接。' }));
  };
  target.on('error', fail);
  target.on('timeout', () => target.destroy(new Error('upstream timeout')));
  req.on('aborted', () => target.destroy());
  res.on('close', () => { if (!res.writableFinished) target.destroy(); });
  req.pipe(target);
}

function proxyProduct(req, res, upstreamOrigin, prefix, pathname=req.url.split('?')[0]) {
  const relative = pathname.slice(prefix.length);
  const html = relative === '' || relative === 'index.html';
  if (!html && !/^assets\/[\w-]+\.(js|css|svg|png)$/.test(relative))
    return res.writeHead(404, headers).end();
  // Forward only the vetted static path. Never pass cookies or browser headers.
  const request = httpRequest(upstreamOrigin, { method:req.method, path:pathname, timeout:5000 }, upstream => {
    if (upstream.statusCode !== 200) {
      upstream.resume();
      return res.writeHead(upstream.statusCode === 404 ? 404 : 502, { ...headers, 'Cache-Control':'no-store' }).end();
    }
    res.writeHead(200, { ...headers, 'Content-Type':html?'text/html; charset=utf-8':mime.get(path.extname(pathname)),
      'Cache-Control':html?'no-cache':'public, max-age=31536000, immutable' });
    upstream.on('error', () => res.destroy());
    upstream.pipe(res);
  });
  request.on('error', () => {
    if (res.headersSent) res.destroy();
    else if (!res.destroyed) res.writeHead(502, { ...headers, 'Cache-Control':'no-store' }).end();
  });
  request.on('timeout', () => request.destroy(new Error('product timeout')));
  res.on('close', () => { if (!res.writableFinished) request.destroy(); });
  request.end();
}

const access=createAccessLogger('acloud-home-web');
const server = httpServer(async (req, res) => {
  access(req,res);
  if (req.url.startsWith('/api/')) { proxy(req, res); return; }
  if (!['GET', 'HEAD'].includes(req.method)) {
    res.writeHead(405, { ...headers, Allow: 'GET, HEAD' }).end(); return;
  }
  let pathname=req.url.split('?')[0];
  let dist=root;
  if(pathname==='/iam'||pathname==='/kubernetes'||pathname==='/account'||pathname==='/dns'){
    res.writeHead(308,{...headers,Location:pathname+'/'+(req.url.includes('?')?req.url.slice(req.url.indexOf('?')):'')}).end();
    return;
  }
  // Keep the optional same-origin development mount refreshable too.
  if (/^\/iam\/(projects(?:\/(?:new|edit|detail\/(?:groups|roles|policies)))?|users(?:\/(?:permissions|actions))?|groups(?:\/actions)?|policies(?:\/actions)?|roles(?:\/actions)?|grants(?:\/actions)?|entitlements|checks)\/?$/.test(pathname))pathname='/iam/';
  if(pathname.startsWith('/iam/')){
    if(iamOrigin)return proxyProduct(req,res,iamOrigin,'/iam/',pathname);
    if(!iamRoot){res.writeHead(404,headers).end();return;}
    dist=iamRoot; pathname=pathname.slice('/iam'.length);
  }
  if(/^\/account\/(?:admins|users(?:\/detail\/(?:accounts|roles|groups))?|accounts\/detail\/(?:users|projects|groups|roles|policies))\/?$/.test(pathname))pathname='/account/';
  if(pathname.startsWith('/dns/')){
    if(!dnsOrigin){res.writeHead(404,headers).end();return;}
    return proxyProduct(req,res,dnsOrigin,'/dns/',pathname);
  }
  if(pathname.startsWith('/account/')){
    if(!accountOrigin){res.writeHead(404,headers).end();return;}
    return proxyProduct(req,res,accountOrigin,'/account/',pathname);
  }
  if (/^\/kubernetes\/(nodes|pods)\/?$/.test(pathname))pathname='/kubernetes/';
  if(pathname.startsWith('/kubernetes/')){
    if(kubeOrigin)return proxyProduct(req,res,kubeOrigin,'/kubernetes/');
    if(!kubeRoot){res.writeHead(404,headers).end();return;}
    dist=kubeRoot; pathname=pathname.slice('/kubernetes'.length);
  }
  const html=pathname==='/'||pathname==='/index.html';
  const type=html?'text/html; charset=utf-8':mime.get(path.extname(pathname));
  if(!html&&(!type||!/^\/assets\/[\w-]+\.(js|css|svg|png)$/.test(pathname))){
    res.writeHead(404,headers).end();return;
  }
  const filename=path.join(dist,html?'index.html':pathname.slice(1));
  try {
    const info = await stat(filename);
    if (!info.isFile()) throw new Error('not a file');
    res.writeHead(200, { ...headers, 'Content-Length': info.size, 'Content-Type': type,
      'Cache-Control': html ? 'no-cache' : 'public, max-age=31536000, immutable' });
    if (req.method === 'HEAD') { res.end(); return; }
    createReadStream(filename).on('error', () => res.destroy()).pipe(res);
  } catch {
    if (!res.headersSent) res.writeHead(404, headers).end();
    else res.destroy();
  }
});
server.requestTimeout = 45_000;
server.headersTimeout = 10_000;
startup('listener','begin');
server.once('error', err => { startup('listener','failed'); throw err; });
server.listen(port, host, () => startup('listener','listening'));
