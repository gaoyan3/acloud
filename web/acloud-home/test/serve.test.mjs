import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer, request } from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
function listen(s) { return new Promise((resolve) => s.listen(0, '127.0.0.1', () => resolve(s.address().port))); }
test('built frontend serves static assets and performs same-origin API proxy', { timeout: 7000 }, async (t) => {
  let observed;
  const upstream = createServer(async (req,res) => {
    const body = [];
    for await (const part of req) body.push(part);
    observed = { body:Buffer.concat(body).toString(), path:req.url, method:req.method, headers:req.headers };
    res.writeHead(409, {
      'Content-Type':'application/json',
      'Set-Cookie':['test-session=opaque; HttpOnly; Path=/api','acloud_scope_review=opaque; HttpOnly; SameSite=Strict; Path=/api'],
      Location:'https://elsewhere.invalid',
    });
    res.end('{"error":"conflict"}');
  });
  const upstreamPort = await listen(upstream);
  t.after(() => upstream.close());
  let staticObserved;
  const product = createServer((req,res) => {
    staticObserved = { path:req.url, cookie:req.headers.cookie };
    const prefix = req.url.startsWith('/iam/') ? '/iam/' : '/kubernetes/';
    res.end(req.url.endsWith('.js') ? 'export {};' : '<script src="'+prefix+'assets/example.js"></script>');
  });
  const productPort = await listen(product);
  t.after(() => product.close());
  const portReservation = createServer();
  const port = await listen(portReservation);
  await new Promise((r) => portReservation.close(r));
  const child = spawn(process.execPath, ['serve.mjs'], {
    cwd: fileURLToPath(new URL('../', import.meta.url)),
    env: { ...process.env, PORTAL_WEB_PORT:String(port), PORTAL_WEB_HOST:'127.0.0.1', PORTAL_COOKIE_DOMAIN:'acloud.example.test', PORTAL_IAM_ORIGIN:`http://127.0.0.1:${productPort}`, PORTAL_KUBE_ORIGIN:`http://127.0.0.1:${productPort}`, PORTAL_BACKEND_URL:`http://127.0.0.1:${upstreamPort}` },
    stdio: ['ignore','pipe','pipe'],
  });
  t.after(() => child.kill());
  const wait = async () => {
    for (let i=0;i<50;i++) {
      try { return await fetch(`http://127.0.0.1:${port}/`); }
      catch { await new Promise((r) => setTimeout(r, 30)); }
    }
    throw new Error('built web service did not start; run npm run build first');
  };
  const home = await wait();
  const homeBody = await home.text();
  assert.match(homeBody, /ACloud 控制台/);
  assert.match(home.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const bundle = homeBody.match(/src="([^"]+\.js)"/)[1];
  const host = `http://127.0.0.1:${port}`;
  assert.match(await (await fetch(host + bundle)).text(), /ACloud/);
  const raw = '{"condition":90071992547409931001}';
  const api = await fetch(host + '/api/scoped/changes', {
    method:'POST', body:raw,
    headers:{ 'Content-Type':'application/json', Origin:host, Cookie:'test-session=opaque', Authorization:'should-not-forward', 'X-ACloud-Session-View':'home-v1' },
  });
  assert.equal(api.status, 409);
  assert.equal(api.headers.get('location'), null);
  assert.equal(api.headers.get('cache-control'), 'no-store');
  assert.match(api.headers.get('set-cookie'), /HttpOnly/);
  assert.equal(observed.path, '/api/scoped/changes');
  assert.equal(observed.body, raw);
  assert.equal(observed.headers.origin, host);
  assert.equal(observed.headers.cookie, 'test-session=opaque');
  assert.equal(observed.headers.authorization, undefined);
  assert.equal(observed.headers['x-acloud-session-view'],undefined);
  const homeView={'X-ACloud-Session-View':'home-v1'};
  await fetch(host+'/api/session',{headers:homeView});
  assert.equal(observed.headers['x-acloud-session-view'],'home-v1');
  await fetch(host+'/api/login',{method:'POST',headers:homeView,body:'{}'});
  assert.equal(observed.headers['x-acloud-session-view'],'home-v1');
  await fetch(host+'/api/session',{headers:{'X-ACloud-Session-View':'unknown'}});
  assert.equal(observed.headers['x-acloud-session-view'],undefined);
  const cookiesFor = hostHeader => new Promise((resolve,reject)=>{
    const req=request(host+'/api/session',{headers:{Host:hostHeader}},res=>{
      res.resume();
      resolve(res.headers['set-cookie']);
    });
    req.on('error',reject);
    req.end();
  });
  const productCookies=await cookiesFor('iam.acloud.example.test:8090');
  assert.doesNotMatch(productCookies[0],/Domain=/);
  assert.match(productCookies[1],/; Domain=acloud\.example\.test$/);
  assert.doesNotMatch((await cookiesFor('acloud.example.test.invalid'))[1],/Domain=/);
  const beforeKubernetes = observed;
  assert.equal((await fetch(host + '/api/kubernetes/clusters')).status, 503);
  assert.equal(observed, beforeKubernetes, 'Kubernetes requests must never fall back to IAM');
  assert.equal((await fetch(host + '/package.json')).status, 404);
  for (const product of ['/iam/', '/kubernetes/']) {
    const response = await fetch(host + product, { headers:{Cookie:'test-session=opaque'} });
    assert.deepEqual(staticObserved,{path:product,cookie:undefined});
    assert.equal(response.status, 200);
    const entry = (await response.text()).match(/src="([^"]+\.js)"/)?.[1];
    assert.ok(entry?.startsWith(product+'assets/'));
    assert.equal((await fetch(host+entry)).status, 200);
    assert.equal((await fetch(host+product+'unknown.js')).status,404);
    assert.equal((await fetch(host+product,{method:'POST'})).status,405);
  }
});

