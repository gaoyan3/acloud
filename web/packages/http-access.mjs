const methods=new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE']);
const fixedRoutes=new Set([
  '/', '/iam/', '/account/', '/kubernetes/', '/dns/',
  '/iam/projects','/iam/users','/iam/groups','/iam/policies','/iam/roles','/iam/grants','/iam/entitlements','/iam/checks',
  '/api/login','/api/logout','/api/session','/api/scoped/scopes','/api/scoped/changes','/api/scoped/console/authorize',
  '/api/account/profile','/api/account/changes','/api/dns/zones','/api/kubernetes/clusters',
  '/api/scoped/role-policy-preview','/api/scoped/grant-options','/api/scoped/entitlements','/api/scoped/permissions',
]);

export function requestRoute(url=''){
  const path=url.split('?',1)[0];
  if(path==='/api/health'||path==='/health'||path==='/ready'||path==='/healthz')return null;
  if(/^\/(?:iam\/|account\/|kubernetes\/|dns\/)?assets\//.test(path))return '/assets/:file';
  if(fixedRoutes.has(path))return path;
  if(path.startsWith('/api/scoped/catalog/'))return '/api/scoped/catalog/:scope';
  if(path.startsWith('/api/dns/zones/'))return '/api/dns/zones/:resource';
  if(path.startsWith('/api/kubernetes/clusters/'))return '/api/kubernetes/clusters/:resource';
  return path.startsWith('/api/')?'/api/:other':'/:other';
}

export function createAccessLogger(service,sink=process.stdout){
  let overflow=false,dropped=0;
  return function access(req,res){
    const route=requestRoute(req.url);
    if(!route)return;
    const method=methods.has(req.method)?req.method:'OTHER';
    const start=process.hrtime.bigint();
    let sent=false;
    const write=(aborted)=>{
      if(sent)return;
      sent=true;
      if(!aborted&&route==='/assets/:file'&&res.statusCode<400)return;
      if(overflow){dropped++;return;}
      const event={event:'http_request',service,method,route,status:aborted?499:res.statusCode,
        duration_us:Number((process.hrtime.bigint()-start)/1000n),...(dropped?{dropped_before:dropped}:{})};
      dropped=0;
      if(sink.write(JSON.stringify(event)+'\n')===false){
        overflow=true;
        sink.once('drain',()=>{overflow=false;});
      }
    };
    res.once('finish',()=>write(false));
    res.once('close',()=>write(!res.writableFinished));
  };
}
