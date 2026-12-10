//! Keyset pages over the authorized inventory. A cursor is only a seek
//! position; even a user-chosen position never grants access to an item.
use super::{bad,bin,workspace,R,Workspace};
use axum::http::Uri;
use std::collections::BTreeMap;

pub(super) type Params=BTreeMap<String,String>;
#[derive(Clone,Debug)]
pub(super) struct Page {
    pub limit:usize,
    pub after:Option<String>,
    pub search:Option<String>,
}

pub(super) fn params(uri:&Uri,allowed:&[&str])->R<Params>{
    let invalid=||bad("无效的筛选或分页条件");
    let raw=uri.query().ok_or_else(invalid)?;
    if raw.len()>4096||raw.contains('#')||!raw.split('&').all(|pair|pair.split_once('=')
        .is_some_and(|(key,value)|allowed.contains(&key)&&!value.is_empty())){
        return Err(invalid());
    }
    let url=reqwest::Url::parse(&format!("http://localhost/?{raw}")).map_err(|_|invalid())?;
    let mut out=Params::new();
    for (key,value) in url.query_pairs(){
        if out.insert(key.into_owned(),value.into_owned()).is_some(){return Err(invalid());}
    }
    Ok(out)
}

pub(super) fn parsed_workspace(fields:&mut Params)->R<Workspace>{
    let mut origin=reqwest::Url::parse("http://localhost/").expect("constant URL");
    let mut form=origin.query_pairs_mut();
    for key in ["scope","role"]{if let Some(value)=fields.remove(key){form.append_pair(key,&value);}}
    drop(form);
    let uri:Uri=format!("/?{}",origin.query().unwrap_or_default()).parse().map_err(|_|bad("无效的账号或项目"))?;
    workspace(&uri)
}
impl Page {
    pub fn take(fields:&mut Params,valid_after:impl Fn(&str)->bool)->R<Self>{
        let invalid=||bad("无效的筛选或分页条件");
        let limit=match fields.remove("limit"){
            None=>20,
            Some(n)=>n.parse::<usize>().ok().filter(|v|(1..=100).contains(v)&&n.bytes().all(|b|b.is_ascii_digit())).ok_or_else(invalid)?,
        };
        let after=fields.remove("after");
        if after.as_deref().is_some_and(|key|!valid_after(key)){return Err(invalid());}
        let search=fields.remove("q").map(|q|q.trim().to_owned());
        if search.as_ref().is_some_and(|s|s.chars().count()>128||s.chars().any(char::is_control)||s.contains('\u{fffd}')){
            return Err(invalid());
        }
        Ok(Self{limit,after,search:search.filter(|s|!s.is_empty())})
    }

    pub fn batch(&self)->usize{(self.limit+1).max(32)}
}

pub(super) fn search_sql(search:Option<&str>,fields:&[&str])->String{
    let Some(q)=search else{return String::new();};
    // Values use hex quoting for SQL safety; columns are compile-time strings.
    // LOCATE is a literal substring search, not a wildcard expression.
    let needle=bin(q);
    let condition=fields.iter().map(|f|format!("LOCATE(CONVERT({needle} USING utf8mb4) COLLATE utf8mb4_0900_as_ci,CONVERT({f} USING utf8mb4) COLLATE utf8mb4_0900_as_ci)>0"))
        .collect::<Vec<_>>().join(" OR ");
    format!(" AND ({condition})")
}

#[cfg(test)]
mod tests{
    use super::*;
    fn parse(query:&str)->R<Page>{
        let uri:Uri=format!("/api/kubernetes/nodes?{query}").parse().unwrap();
        Page::take(&mut params(&uri,&["scope","limit","after","q"] )?,|key|crate::policy_control::kube_names::item_id(key))
    }

    #[test]
    fn bounded_cursor_params(){
        let first=parse("scope=a%2Fops").unwrap();
        assert_eq!(first.limit,20);
        assert!(first.after.is_none());
        let next=parse("scope=a%2Fops&after=node-01&limit=100&q=foo%25").unwrap();
        assert_eq!(next.after.as_deref(),Some("node-01"));
        assert_eq!(next.search.as_deref(),Some("foo%"));
        assert_eq!(next.batch(),101);
        for invalid in ["limit=0","limit=101","limit=1&limit=2","after=../bad","offset=50","l%69mit=2","q=%00"]{
            assert!(parse(invalid).is_err(),"{invalid}");
        }
    }
}
