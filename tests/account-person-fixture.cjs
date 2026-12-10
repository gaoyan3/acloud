exports.accountPerson=async function accountPerson(page,body){
  const original=page.url(),url=new URL(original);
  if(url.hostname==='acloud.example.test'||url.hostname.endsWith('.acloud.example.test'))url.hostname='account.acloud.example.test';
  const move=url.origin!==new URL(original).origin;
  try{
    if(move)await page.goto(url.origin+'/');
    return await page.evaluate(async(data)=>{
      const r=await fetch('/api/account/changes',{method:'POST',headers:{
        'Content-Type':'application/json','X-ACloud-Intent':'account-admin'
      },body:JSON.stringify(data)});
      return {status:r.status,data:await r.json()};
    },body);
  }finally{if(move)await page.goto(original);}
};
