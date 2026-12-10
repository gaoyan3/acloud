export function errorText(e){return e.message||'请求失败，请重试';}
export async function api(path,init={}){
  const r=await fetch('/api'+path,{credentials:'same-origin',cache:'no-store',...init,
    headers:{Accept:'application/json',...(init.headers??{})}});
  const data=await r.json().catch(()=>null);
  if(!r.ok){
    const e=new Error(data?.error??'账号管理服务暂不可用');
    e.status=r.status;throw e;
  }
  return data;
}
