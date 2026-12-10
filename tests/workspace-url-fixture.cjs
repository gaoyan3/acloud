function urlScope(href){
  const query=new URL(href).searchParams;
  const account=query.get('account'), project=query.get('project');
  return account?'a/'+account+(project?'/'+project:''):query.get('scope');
}
module.exports={urlScope};
