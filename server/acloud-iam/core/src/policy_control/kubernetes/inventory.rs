//! Node and Pod inventory owned by the Kubernetes product. No cluster API credentials.
use super::{bad,conflict,cookie,find_target,forbidden,lifecycle,parsed_workspace,reply,unavailable,
    App,Error,R,Target,Workspace,INTENT,collection,paging::{self,Page}};
use crate::policy_control::{bin,number,utf8,Db,kube_names::{self,Kind,CLUSTER_PREFIX}};
use axum::{body::to_bytes,extract::{Path,Request,State},http::{header,HeaderMap,StatusCode,Uri},response::Response};
use serde::Deserialize;
use serde_json::{json,Value};
use std::sync::Arc;

struct Filters { workspace:Workspace,cluster:Option<String>,namespace:Option<String>,page:Page }
fn cursor_parts(key:&str,kind:Kind)->Option<Vec<&str>>{
    let parts:Vec<_>=key.split('/').collect();
    let valid=match (kind,parts.as_slice()){
        (Kind::Node,[cluster,id])=>kube_names::cluster_id(cluster)&&kube_names::item_id(id),
        (Kind::Pod,[cluster,namespace,id])=>kube_names::cluster_id(cluster)&&kube_names::namespace(namespace)&&kube_names::item_id(id),
        _=>false,
    };
    valid.then_some(parts)
}
fn filters(uri:&Uri,kind:Kind,list:bool)->R<Filters>{
    let invalid=||bad("无效的账号、项目或筛选条件");
    let mut keys=vec!["scope","role"];
    if list{
        keys.extend(["cluster","limit","after","q"]);
        if kind==Kind::Pod{keys.push("namespace");}
    }
    let mut fields=paging::params(uri,&keys)?;
    let workspace=parsed_workspace(&mut fields)?;
    let cluster=fields.remove("cluster");
    let namespace=fields.remove("namespace");
    if cluster.as_ref().is_some_and(|x|!kube_names::cluster_id(x))
        ||namespace.as_ref().is_some_and(|x|!kube_names::namespace(x)){return Err(invalid());}
    let page=Page::take(&mut fields,|key|cursor_parts(key,kind).is_some_and(|parts|
        cluster.as_ref().is_none_or(|value|value==parts[0])
        &&namespace.as_ref().is_none_or(|value|value==parts[1])))?;
    Ok(Filters{workspace,cluster,namespace,page})
}

#[derive(Deserialize)]struct Checked{actor:String,revision:u64,items:Vec<Permission>}
#[derive(Deserialize)]struct Permission{arn:String,scope:String,scope_owner:String,cordon:bool,uncordon:bool}
async fn authorize(app:&App,headers:&HeaderMap,w:&Workspace,kind:Kind,target:Option<&Target>)->R<Checked>{
    let endpoint=app.iam.join("inventory-authorize").map_err(|_|unavailable())?;
    let response=app.http.post(endpoint).bearer_auth(&app.iam_token).header(header::COOKIE,cookie(headers)?.clone())
        .json(&json!({"scope":w.scope,"role":w.role,"kind":kind,"resources":target.as_slice()}))
        .send().await.map_err(|_|unavailable())?;
    match response.status(){
        StatusCode::OK=>response.json().await.map_err(|_|unavailable()),
        StatusCode::UNAUTHORIZED=>Err(Error(StatusCode::UNAUTHORIZED,"请先登录")),
        StatusCode::FORBIDDEN=>Err(forbidden()),
        _=>Err(unavailable()),
    }
}
// Expanded lexicographic clauses let MySQL use every eligible PK key part,
// unlike a row-constructor inequality over the same columns.
fn seek(columns:&[&str],positions:&[String])->String{
    let parts=columns.iter().enumerate().map(|(i,column)|{
        let mut pre=(0..i).map(|k|format!("{}={}",columns[k],bin(&positions[k]))).collect::<Vec<_>>();
        pre.push(format!("{column}>{}",bin(&positions[i])));
        format!("({})",pre.join(" AND "))
    }).collect::<Vec<_>>().join(" OR ");
    format!(" AND ({parts})")
}
fn inventory_table(kind:Kind)->&'static str{
    if kind==Kind::Node{"kubernetes_node_inventory"}else{"kubernetes_pod_inventory"}
}

fn inventory_filter(f:&Filters,kind:Kind)->String{
    let fields:&[&str]=match kind{
        Kind::Node=>&["i.node_id","i.name"],
        Kind::Pod=>&["i.pod_id","i.name","i.node"],
    };
    let mut filter=String::new();
    if let Some(id)=&f.cluster{filter.push_str(&format!(" AND i.cluster_id={}",bin(id)));}
    if let Some(ns)=&f.namespace{filter.push_str(&format!(" AND i.namespace={}",bin(ns)));}
    filter.push_str(&paging::search_sql(f.page.search.as_deref(),fields));
    filter
}

fn rows(db:&Db,f:&Filters,kind:Kind,mut filter:String,after:Option<&[String]>,batch:usize,policy:&[String])->R<Vec<(Vec<String>,Value)>>{
    let (list,cordon,uncordon)=match (kind,policy){
        (Kind::Node,[read,cordon,uncordon])=>(read.as_str(),cordon.as_str(),uncordon.as_str()),
        (Kind::Pod,[read])=>(read.as_str(),"0","0"),
        _=>return Err(unavailable()),
    };
    let table=inventory_table(kind);
    let (cols,keys):(&str,&[&str])=match kind{
        Kind::Node=>("i.node_id,i.name,i.status,i.unschedulable,i.version",&["i.cluster_id","i.node_id"]),
        Kind::Pod=>("i.pod_id,i.name,i.status,i.namespace,i.node",&["i.cluster_id","i.namespace","i.pod_id"]),
    };
    // The cursor restricts the final authorized read, not the ownership
    // domain, so authorization grouping is stable across continuation pages.
    if let Some(after)=after{filter.push_str(&seek(keys,after));}
    let scope=bin(&f.workspace.scope);
    let order=keys.join(",");
    let query=format!("SELECT i.cluster_id,d.name,d.scope,{cols},({cordon}),({uncordon})
        FROM {table} i JOIN kubernetes_cluster_directory d ON d.arn=CONCAT({prefix},i.cluster_id)
        WHERE d.deleted=0 AND (d.scope={scope} OR d.account={scope}) AND ({list}){filter}
        ORDER BY {order} LIMIT {batch}",prefix=bin(CLUSTER_PREFIX));
    let mut source=db.rows(&query)?;
    let mut rows=Vec::new();
    while let Some(row)=source.next()?{
        let [cluster,cluster_name,scope,id,name,status,field1,field2,cordon,uncordon]:[Vec<u8>;10]=row.try_into().map_err(|_|unavailable())?;
        let (cluster,id)=(utf8(&cluster)?,utf8(&id)?);
        let namespace=if kind==Kind::Pod{Some(utf8(&field1)?)}else{None};
        let position=namespace.map_or_else(||vec![cluster.to_owned(),id.to_owned()],
            |ns|vec![cluster.to_owned(),ns.to_owned(),id.to_owned()]);
        if !kube_names::cluster_id(cluster)||!kube_names::item_id(id)||namespace.is_some_and(|ns|!kube_names::namespace(ns)){
            return Err(unavailable());
        }
        let scope=utf8(&scope)?;
        let mut item=json!({"id":id,"name":utf8(&name)?,"cluster":cluster,"cluster_name":utf8(&cluster_name)?,"scope":scope,"status":utf8(&status)?});
        if let Some(ns)=namespace{
            item["namespace"]=json!(ns);
            item["node"]=json!(utf8(&field2)?);
        }else{
            item["unschedulable"]=json!(number(&field1)?!=0);
            item["version"]=json!(number(&field2)?);
            item["can_cordon"]=json!(number(&cordon)?!=0);
            item["can_uncordon"]=json!(number(&uncordon)?!=0);
        }
        rows.push((position,item));
    }
    Ok(rows)
}
// One product-local query, with indexed existence by cluster. This is a
// candidate set only; no row or permission is returned from this read.
fn inventory_owners(db:&Db,account:&str,kind:Kind,filter:&str)->R<Option<Vec<collection::InventoryOwner>>>{
    use crate::iam_runtime::kube_collection_projection::MAX_CHECKS;
    let table=inventory_table(kind);
    let limit=MAX_CHECKS+1;
    let account=bin(account);
    let prefix_len=CLUSTER_PREFIX.len();
    let mut rows=db.rows(&format!("SELECT DISTINCT d.scope,d.scope_owner FROM kubernetes_cluster_directory d
        WHERE d.deleted=0 AND (d.scope={account} OR d.account={account})
        AND EXISTS (SELECT 1 FROM {table} i WHERE i.cluster_id=SUBSTRING(CAST(d.arn AS BINARY),{}){filter})
        LIMIT {limit}",prefix_len+1))?;
    let mut owners=Vec::new();
    while let Some(row)=rows.next()?{
        if owners.len()==MAX_CHECKS { return Ok(None); } // never truncate a candidate set
        let [scope,owner]:[Vec<u8>;2]=row.try_into().map_err(|_|unavailable())?;
        let (scope,owner)=(utf8(&scope)?,utf8(&owner)?);
        if lifecycle::valid_scope_owner(scope,owner){
            owners.push(collection::InventoryOwner{scope:scope.into(),scope_owner:owner.into()});
        }else{
            return Ok(None); // retain baseline when local directory evidence is malformed
        }
    }
    Ok(Some(owners))
}

fn candidate_owners(db:&Db,account:&str,kind:Kind,selected:bool,filter:&str)
    ->R<Option<Vec<collection::InventoryOwner>>>{
    use crate::iam_runtime::kube_collection_projection::MAX_CHECKS;
    // A name search can scan thousands of rows within even a single
    // cluster. Do that additional scan only when Policy would otherwise
    // evaluate a substantial owner set. This threshold only chooses a
    // query plan; it does not allow or deny access.
    let broad=inventory_owners(db,account,kind,"")?;
    let actions=if kind==Kind::Node { 3 }else{ 1 };
    let max_checks_per_owner=actions*if selected { 2 }else{ 1 };
    let small=broad.as_ref().is_some_and(|owners|owners.len()*max_checks_per_owner<=MAX_CHECKS/4);
    if filter.is_empty()||small{return Ok(broad);}
    match inventory_owners(db,account,kind,filter){
        Ok(Some(narrow))=>Ok(Some(narrow)),
        _=>Ok(broad),
    }
}

async fn list(app:Arc<App>,uri:Uri,headers:HeaderMap,kind:Kind)->R<Response>{
    let filters=filters(&uri,kind,true)?;
    let family=if kind==Kind::Node{collection::Family::Node}else{collection::Family::Pod};
    cookie(&headers)?;
    // The directory is product-owned. The incoming cluster ID selects a
    // row, but never supplies its account/project or immutable owner.
    let cluster_hint=match filters.cluster.as_deref() {
        Some(cluster) if lifecycle::account_path(&filters.workspace.scope)==Some(filters.workspace.scope.as_str())=>{
            find_target(&app,&format!("{CLUSTER_PREFIX}{cluster}")).await.ok().flatten().filter(|target|
                lifecycle::account_path(&target.scope)==Some(filters.workspace.scope.as_str())
                &&lifecycle::valid_scope_owner(&target.scope,&target.scope_owner))
        }
        _=>None,
    };
    let filter=inventory_filter(&filters,kind);
    let owners=if filters.cluster.is_none()
        &&lifecycle::account_path(&filters.workspace.scope)==Some(filters.workspace.scope.as_str()){
        let config=app.config.clone();
        let account=filters.workspace.scope.clone();
        let filter=filter.clone();
        let selected=filters.workspace.role.is_some();
        tokio::task::spawn_blocking(move||candidate_owners(&Db::open(&config)?,&account,kind,selected,&filter))
            .await.ok().and_then(Result::ok).flatten()
    }else{None};
    let hint=cluster_hint.as_ref().map(collection::Hint::Cluster)
        .or_else(||owners.as_deref().map(collection::Hint::Inventory));
    let (revision,policy)=collection::authorize(&app,&headers,&filters.workspace,family,hint).await?;
    let limit=filters.page.limit;
    let config=app.config.clone();
    let mut visible=tokio::task::spawn_blocking(move||{
        let after=filters.page.after.as_deref().and_then(|key|cursor_parts(key,kind))
            .map(|parts|parts.into_iter().map(str::to_owned).collect::<Vec<_>>());
        rows(&Db::open(&config)?,&filters,kind,filter,after.as_deref(),limit+1,&policy)
    }).await.map_err(|_|unavailable())??;
    let next_cursor=if visible.len()>limit{
        visible.pop();
        visible.last().map(|(key,_)|key.join("/"))
    }else{None};
    let items:Vec<_>=visible.into_iter().map(|(_,item)|item).collect();
    Ok(reply(StatusCode::OK,json!({"source":"inventory","items":items,"next_cursor":next_cursor,"revision":revision})))
}

pub(super) async fn nodes(State(app):State<Arc<App>>,uri:Uri,headers:HeaderMap)->R<Response>{list(app,uri,headers,Kind::Node).await}
pub(super) async fn pods(State(app):State<Arc<App>>,uri:Uri,headers:HeaderMap)->R<Response>{list(app,uri,headers,Kind::Pod).await}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scheduling{version:u64,unschedulable:bool}
pub(super) async fn scheduling(State(app):State<Arc<App>>,Path((cluster,id)):Path<(String,String)>,req:Request)->R<Response>{
    let f=filters(req.uri(),Kind::Node,false)?;
    if !kube_names::cluster_id(&cluster)||!kube_names::item_id(&id){return Err(bad("无效的节点标识"));}
    if req.headers().get(INTENT).and_then(|v|v.to_str().ok())!=Some("node-scheduling"){return Err(forbidden());}
    if !req.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).is_some_and(|v|v.split(';').next()==Some("application/json")){
        return Err(bad("需要 application/json"));
    }
    let headers=req.headers().clone();
    let body=to_bytes(req.into_body(),4096).await.map_err(|_|bad("无效的节点变更请求"))?;
    let input:Scheduling=serde_json::from_slice(&body).map_err(|_|bad("无效的节点变更字段"))?;
    cookie(&headers)?;
    let cluster_arn=format!("{CLUSTER_PREFIX}{cluster}");
    let Some(parent)=find_target(&app,&cluster_arn).await? else{
        authorize(&app,&headers,&f.workspace,Kind::Node,None).await?;
        return Err(forbidden());
    };
    let arn=kube_names::node_arn(&cluster,&id);
    let node=parent.clone().with_arn(arn.clone());
    let grant=authorize(&app,&headers,&f.workspace,Kind::Node,Some(&node)).await?;
    if !grant.items.iter().any(|p|p.arn==arn&&parent.matches(&p.scope,&p.scope_owner)
        &&if input.unschedulable{p.cordon}else{p.uncordon}){return Err(forbidden());}
    let config=app.config.clone();
    let version=tokio::task::spawn_blocking(move||->R<u64>{
        let db=Db::open(&config)?;
        db.committed(||->R<u64>{
            lifecycle::require_open(&db,&parent.scope,&parent.scope_owner)?;
            let row=db.one(&format!("SELECT scope,scope_owner,deleted FROM kubernetes_cluster_directory
                WHERE arn={} FOR UPDATE",bin(&cluster_arn)))?.ok_or_else(conflict)?;
            let [scope,scope_owner,deleted]:[Vec<u8>;3]=row.try_into().map_err(|_|unavailable())?;
            if !parent.matches(utf8(&scope)?,utf8(&scope_owner)?)||number(&deleted)?!=0{return Err(conflict());}
            let key=format!("cluster_id={} AND node_id={}",bin(&cluster),bin(&id));
            let node=db.one(&format!("SELECT version,unschedulable FROM kubernetes_node_inventory WHERE {key} FOR UPDATE"))?
                .ok_or(Error(StatusCode::NOT_FOUND,"节点不在本地目录"))?;
            let version=number(&node[0])?;
            if version!=input.version{return Err(conflict());}
            if (number(&node[1])?!=0)==input.unschedulable{return Ok(version);}
            let next=version.checked_add(1).ok_or_else(conflict)?;
            let state=u8::from(input.unschedulable);
            db.exec(&format!("UPDATE kubernetes_node_inventory SET unschedulable={state},version={next} WHERE {key}"))?;
            db.exec(&format!("INSERT INTO kubernetes_node_scheduling_audit(cluster_id,node_id,actor,unschedulable,inventory_version,iam_revision)
                VALUES ({},{},{},{state},{next},{})",bin(&cluster),bin(&id),bin(&grant.actor),grant.revision))?;
            Ok(next)
        })
    }).await.map_err(|_|unavailable())??;
    Ok(reply(StatusCode::OK,json!({"version":version,"unschedulable":input.unschedulable,"source":"inventory"})))
}
