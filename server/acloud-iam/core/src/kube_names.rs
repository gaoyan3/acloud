#[cfg(any(feature = "scoped-policy", test))]
pub(crate) mod collection;

use serde::{Deserialize,Serialize};

pub(crate) const CLUSTER_PREFIX:&str="arn:acloud:kubernetes:::cluster/";
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(crate) enum Kind{Node,Pod}
impl Kind {
    pub(crate) fn segment(self)->&'static str {match self{Self::Node=>"node",Self::Pod=>"pod"}}
    pub(crate) fn actions(self)->&'static[&'static str]{match self{
        Self::Node=>&["kubernetes:ListNodes","kubernetes:CordonNode","kubernetes:UncordonNode"],
        Self::Pod=>&["kubernetes:ListPods"],
    }}
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClusterOperation { Update, Delete }

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NodeOperation { Cordon, Uncordon }

pub(crate) fn cluster_id(id:&str)->bool{
    !id.is_empty()&&id.len()<=128&&id.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'||b==b'_')
}
fn label(name:&str)->bool{
    let bytes=name.as_bytes();
    let alnum=|b:u8|b.is_ascii_lowercase()||b.is_ascii_digit();
    !bytes.is_empty()&&bytes.len()<=63&&alnum(bytes[0])&&alnum(bytes[bytes.len()-1])
        &&bytes.iter().all(|&b|alnum(b)||b==b'-')
}
pub(crate) fn item_id(name:&str)->bool{name.len()<=253&&name.split('.').all(label)}
pub(crate) fn namespace(name:&str)->bool{label(name)}
pub(crate) fn cluster_of(arn:&str,kind:Kind)->Option<&str>{
    let mut p=arn.strip_prefix(CLUSTER_PREFIX)?.split('/');
    let cluster=p.next().filter(|c|cluster_id(c))?;
    match (kind,p.next()){
        (Kind::Node,Some("node"))=>{p.next().filter(|id|item_id(id))?;}
        (Kind::Pod,Some("namespace"))=>{
            p.next().filter(|ns|namespace(ns))?;
            if p.next()!=Some("pod"){return None;}
            p.next().filter(|id|item_id(id))?;
        }
        _=>return None,
    }
    p.next().is_none().then_some(cluster)
}
pub(crate) fn node_arn(cluster:&str,id:&str)->String{format!("{CLUSTER_PREFIX}{cluster}/node/{id}")}
pub(crate) fn pod_arn(cluster:&str,namespace:&str,id:&str)->String{format!("{CLUSTER_PREFIX}{cluster}/namespace/{namespace}/pod/{id}")}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn children_require_exact_parent_and_kind(){
        let p=pod_arn("dev","observability","pod-4");
        assert_eq!(cluster_of(&p,Kind::Pod),Some("dev"));
        assert_eq!(cluster_of(&p,Kind::Node),None);
        assert_eq!(cluster_of(&pod_arn("dev","prod/../obsi","p"),Kind::Pod),None);
        assert_eq!(cluster_of(&node_arn("dev","n-1.acloud"),Kind::Node),Some("dev"));
        assert_eq!(cluster_of(&node_arn("dev","*"),Kind::Node),None);
        assert_eq!(cluster_of(&pod_arn("dev","-broken","p"),Kind::Pod),None);
    }
}
