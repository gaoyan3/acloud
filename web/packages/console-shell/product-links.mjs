import {workspaceReturnTarget,writeWorkspaceQuery} from './workspace-url.mjs';

export function deployedConsoleLinks(current=location.href) {
  const url=new URL(current);
  if(url.username||url.password||!['http:','https:'].includes(url.protocol))return null;
  // The same image can be deployed on another DNS suffix without rebuilding.
  // Only infer links from the console's known host layout, not query parameters,
  // arbitrary sibling names, or the internal backend URLs returned by APIs.
  const match=/^(?:(?:iam|kubernetes|account|dns)\.)?(acloud(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?){2,})$/.exec(url.hostname);
  if(!match)return null;
  const home=match[1];
  const hosts={home,iam:'iam.'+home,kubernetes:'kubernetes.'+home,account:'account.'+home,dns:'dns.'+home};
  return Object.fromEntries(Object.entries(hosts).map(([key,hostname])=>{
    const target=new URL("/",url.origin);
    target.hostname=hostname;
    return [key,target.href];
  }));
}
export function consoleHomeHref(){return deployedConsoleLinks()?.home??'/';}

export function consoleLoginHref(product,current=location.href){
  const from=new URL(current);
  const links=deployedConsoleLinks(from.href);
  if(!links)return '/';
  const home=new URL(links.home);
  if(!Object.hasOwn(links,product)||new URL(links[product]).origin!==from.origin)return home.href;
  const target=workspaceReturnTarget(product,links[product],from.pathname+from.search);
  if(target){
    const entry=new URL(target);
    home.searchParams.set('entry_product',product);
    home.searchParams.set('entry_page',entry.pathname+entry.search);
  }
  return home.href;
}
export function consoleResumeHref(current=location.href){
  const home=new URL(current);
  const links=deployedConsoleLinks(home.href);
  const product=home.searchParams.getAll('entry_product');
  const page=home.searchParams.getAll('entry_page');
  if(!links||home.origin!==new URL(links.home).origin||product.length!==1||page.length!==1||
      !Object.hasOwn(links,product[0]))return null;
  return workspaceReturnTarget(product[0],links[product[0]],page[0]);
}

export function productMenuHref(origin,context,key,current=location.href){
  try {
    const currentOrigin=new URL(current).origin;
    const url=new URL(origin,currentOrigin);
    if(!origin||url.username||url.password||url.search||url.hash)return null;
    if(!['/','/iam/','/kubernetes/','/account/','/dns/'].includes(url.pathname))return null;
    const local=url.hostname==='127.0.0.1'||url.hostname==='127.0.0.2'||url.hostname==='localhost'||url.hostname.endsWith('.localhost');
    const consoleLink=deployedConsoleLinks(current)?.[key];
    const configured=consoleLink&&new URL(consoleLink).origin===url.origin;
    if(url.protocol!=='https:'&&!(url.protocol==='http:'&&(local||url.origin===currentOrigin||configured)))return null;
    if(configured)url.pathname='/';
    else if(key==='iam')url.pathname='/iam/';
    else if(key==='account')url.pathname='/account/';
    if(key!=='account'&&context)writeWorkspaceQuery(url.searchParams,context,{omitSystem:true});
    return url.href;
  } catch {return null;}
}
