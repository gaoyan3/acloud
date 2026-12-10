export function workspaceAccount(scope){
  const match=typeof scope==='string'&&scope.match(/^a\/([a-z0-9_-]{1,48})(?:\/[a-z0-9_-]{1,48})?$/);
  return match?'a/'+match[1]:null;
}

export const types=['A','AAAA','CNAME','TXT','MX','NS'];

export const hints={
  A:'例如 192.0.2.10',AAAA:'例如 2001:db8::10',CNAME:'例如 target.example.com。',
  TXT:'直接输入文本，不需要加引号',MX:'例如 mail.example.com。',NS:'例如 ns1.example.com。',
};

export function currentDnsScope(profile,requested,zone){
  // The API only returns metadata that the actor may read. On a deep link,
  // the exact URL id remains the target even for a record-only delegate.
  const current=profile?.current;
  if(requested&&current?.id!==requested){
    if(!zone&&requested===workspaceAccount(requested)&&current?.kind==='project'&&
      current.parent===requested&&workspaceAccount(current.id)===requested)return current;
    return profile?{id:requested,name:requested}:null;
  }
  return profile?.current??null;
}

export function dnsScopeLabel(scope){
  const name=scope.name||scope.slug||scope.id;
  if(scope.kind==='account')return name+' · 账号级';
  if(scope.kind!=='project')return name;
  const parent=scope.parent?.split('/').at(-1);
  return (parent?parent+' / ':'')+name+' · 项目级';
}

export function dnsProjectLabel(scope){
  return scope.kind==='account'?'不选项目（账号级）':scope.name||scope.slug||scope.id.split('/').at(-1);
}

export function dnsDirectoryPath(mode,{scope,role,q,cursor,limit=12,kind}={}){
  const params=new URLSearchParams();
  if(scope)params.set('scope',scope);
  if(role)params.set('role',role);
  if(mode==='profile'){
    params.set('compact','true');
    return '/api/dns/profile?'+params;
  }
  params.set('limit',String(limit));
  if(kind)params.set('kind',kind);
  if(q)params.set('q',q);
  if(cursor)params.set('cursor',cursor);
  return '/api/dns/scopes?'+params;
}

export function recordData(draft){
  const data={
    name:draft.name.trim()||'@',
    type:draft.type,
    value:draft.type==='TXT'?draft.value:draft.value.trim(),
    ttl:draft.ttl,
    priority:draft.type==='MX'?draft.priority:null,
  };
  if(!types.includes(data.type)||!data.value.trim())throw new Error('请填写记录值。');
  if(!Number.isInteger(data.ttl)||data.ttl<1||data.ttl>2147483647)throw new Error('TTL 必须在 1 到 2147483647 秒之间。');
  if(data.type==='MX'&&(!Number.isInteger(data.priority)||data.priority<0||data.priority>65535))
    throw new Error('MX 优先级必须是 0 至 65535 的整数。');
  return data;
}

export function pathFor(scope,zone=null,record=null,role=null){
  if(!scope)throw new Error('请选择管理范围。');
  let path='/api/dns/zones';
  if(zone!==null)path+='/'+encodeURIComponent(zone);
  if(record!==null)path+='/records'+(record===''?'':'/'+encodeURIComponent(record));
  return path+'?'+new URLSearchParams({scope,...(role?{role}:{})});
}

export function pagePath(path,{limit,after,q,type}){
  const [route,query]=path.split('?');
  const params=new URLSearchParams(query);
  params.set('limit',String(limit));
  if(after)params.set('after',after);
  if(q)params.set('q',q);
  if(type)params.set('type',type);
  return route+'?'+params;
}
