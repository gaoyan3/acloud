import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {requestRoute,createAccessLogger} from '../../packages/http-access.mjs';

test('request logging uses a fixed label without identity, queries or secrets',()=>{
  assert.equal(requestRoute('/api/scoped/catalog/a/very-private?code=TOKEN'),'/api/scoped/catalog/:scope');
  assert.equal(requestRoute('/api/dns/zones/private.domain/record/123'),'/api/dns/zones/:resource');
  assert.equal(requestRoute('/api/scoped/console/authorize?private=1'),'/api/scoped/console/authorize');
  assert.equal(requestRoute('/api/path-with-private-value'),'/api/:other');
  assert.equal(requestRoute('/api/scoped/entitlements-page?query=PRIVATE'),'/api/scoped/entitlements-page');
  assert.equal(requestRoute('/api/scoped/entitlements'),'/api/:other');
  assert.equal(requestRoute('/missing/private'), '/:other');
});
test('logs completion or client abort once and skips normal probes/assets',()=>{
  const sink=new EventEmitter();
  const logs=[];sink.write=s=>{logs.push(JSON.parse(s));return true;};
  const middleware=createAccessLogger('test',sink);
  const emit=(req,event,status)=>{
    const r=new EventEmitter();
    r.statusCode=status;r.writableFinished=event==='finish';
    middleware(req,r);r.emit(event);r.emit('close');
  };
  emit({url:'/api/health?password=hidden',method:'GET'},'finish',200);
  emit({url:'/iam/assets/part.js',method:'GET'},'finish',200);
  emit({url:'/iam/assets/broken.js',method:'GET'},'finish',404);
  emit({url:'/api/login?secret=HIDDEN',method:'POST',headers:{authorization:'HIDDEN'}},'finish',403);
  emit({url:'/api/dns/zones/PRIVATE',method:'DELETE'},'close',200);
  assert.deepEqual(logs.map(x=>[x.method,x.route,x.status]),[['GET','/assets/:file',404],['POST','/api/login',403],['DELETE','/api/dns/zones/:resource',499]]);
  assert.ok(logs.every(x=>Number.isSafeInteger(x.duration_us)&&x.duration_us>=0));
  assert.doesNotMatch(JSON.stringify(logs),/HIDDEN|PRIVATE|authorization|secret/);
});
test('access logger stops writing on backpressure and resumes after drain',()=>{
  const sink=new EventEmitter(),logs=[];sink.write=s=>{logs.push(JSON.parse(s));return logs.length>1;};
  const middleware=createAccessLogger('test',sink);
  const hit=()=>{const r=new EventEmitter();r.statusCode=200;middleware({url:'/api/session',method:'GET'},r);r.emit('finish');};
  hit();hit();hit();assert.equal(logs.length,1);
  sink.emit('drain');hit();assert.equal(logs[1].dropped_before,2);
});
