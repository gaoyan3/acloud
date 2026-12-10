export class ApiError extends Error{
  constructor(status,message){super(message);this.status=status;}
}

export function errorText(error){
  if(error.status===409)return error.message||'记录发生冲突，请刷新后重试。';
  return error.message||'请求失败，请重试。';
}

export async function api(path,{method='GET',body,signal}={}){
  const headers={Accept:'application/json'};
  if(body!==undefined)headers['Content-Type']='application/json';
  if(method!=='GET'&&path.startsWith('/api/dns/')){
    headers['X-ACloud-Intent']='dns-mutation';
  }
  const response=await fetch(path,{method,signal,headers,credentials:'same-origin',cache:'no-store',body:body===undefined?undefined:JSON.stringify(body)});
  const data=response.status===204?null:await response.json().catch(()=>null);
  if(!response.ok){
    const message=data?.error?.message??data?.error??data?.message;
    const fallback={401:'请先登录 ACloud。',403:'当前账号没有此范围的 DNS 管理权限。',404:'找不到此域名或记录。',409:'记录发生冲突，请刷新后重试。',503:'DNS 管理服务暂不可用。'};
    throw new ApiError(response.status,(typeof message==='string'&&message)||fallback[response.status]||'请求失败，请重试。');
  }
  return data;
}
