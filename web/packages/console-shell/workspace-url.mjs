// Public links use English workspace codes. The service still authorizes the
// derived internal scope and the exact role ID; this parser grants nothing.
const fields=['account','project','scope','role'];
const all='';
const code=/^[a-z0-9_-]{1,48}$/;
const accountID=/^a\/([a-z0-9_-]{1,48})$/;
const projectID=/^a\/([a-z0-9_-]{1,48})\/([a-z0-9_-]{1,48})$/;
const invalid=()=>({scope:null,role:null,error:'链接里的账号、项目或角色参数无效，请检查后重试。'});

export function readWorkspaceQuery(params,legacyFragment=new URLSearchParams()){
  const legacyAllowed=!params.has('account')&&!params.has('project');
  const values=Object.fromEntries(fields.map(key=>[key,
    params.has(key)||!legacyAllowed?params.getAll(key):legacyFragment.getAll(key)]));
  if(Object.entries(values).some(([key,entries])=>entries.length>1||entries.some(value=>
    (!value&&(key==='account'||key==='scope'))||value!==value.trim()||/[\u0000-\u001f\u007f]/.test(value))))return invalid();
  const {account:[account],project:[project],scope:[oldScope],role:[roleField]}=values;
  if((project===all||roleField===all)&&(!account||oldScope))return invalid();
  const role=roleField===all?null:roleField;
  let scope=oldScope??null;
  if(account||project){
    const a=account&&(account.match(accountID)?.[1]??account);
    if(!a||!code.test(a))return invalid();
    const p=project?.match(projectID);
    if(project&&!(p?p[1]===a:code.test(project)))return invalid();
    scope='a/'+a+(project?'/'+(p?.[2]??project):'');
    if(oldScope&&oldScope!==scope)return invalid();
  }
  if(role&&(!scope||scope==='system'))return invalid();
  return {scope,role:role??null};
}

export function writeWorkspaceQuery(params,{scope,role},{omitSystem=false}={}){
  for(const key of fields)params.delete(key);
  if(!scope||omitSystem&&scope==='system')return params;
  const named=scope.match(projectID)??scope.match(accountID);
  if(named){
    params.set('account',named[1]);
    params.set('project',named[2]??all);
    params.set('role',role??all);
  }else{
    params.set('scope',scope); // Preserve the exact explicit scope, including system.
    if(role&&scope!=='system')params.set('role',role);
  }
  return params;
}

// Replaces the current entry rather than adding a duplicate Back stop.
export function syncWorkspaceLocation(context){
  if(!context?.scope)return;
  const url=new URL(location.href);
  const canonical=writeWorkspaceQuery(new URLSearchParams(),context);
  if(fields.every(key=>{
    const live=url.searchParams.getAll(key);
    return live.length===(canonical.has(key)?1:0)&&(live[0]??null)===canonical.get(key);
  }))return false;
  writeWorkspaceQuery(url.searchParams,context);
  history.replaceState(history.state,'',url);
  return true;
}

const entryPaths={
  iam:/^\/(?:projects(?:\/(?:new|edit|detail\/(?:groups|roles|policies)))?|users(?:\/(?:permissions|actions))?|groups(?:\/actions)?|roles(?:\/actions)?|policies(?:\/actions)?|grants(?:\/actions)?|entitlements|checks)?\/?$/,
  kubernetes:/^\/(?:clusters|nodes|pods)?\/?$/,
  dns:/^\/?$/,
};

// Only UI pages on the configured product origin can be resumed after login.
export function workspaceReturnTarget(product,origin,relative){
  if(!Object.hasOwn(entryPaths,product)||typeof relative!=='string'||relative.length>4096||
     !relative.startsWith('/')||relative.startsWith('//')||relative.includes('\\'))return null;
  try{
    const base=new URL(origin),target=new URL(relative,base);
    if(target.origin!==base.origin||target.username||target.password||target.hash||
      !entryPaths[product].test(target.pathname))return null;
    const requested=readWorkspaceQuery(target.searchParams);
    if(requested.error||!requested.scope||requested.scope==='system'&&product!=='iam')return null;
    writeWorkspaceQuery(target.searchParams,requested);
    return target.href;
  }catch{return null;}
}
