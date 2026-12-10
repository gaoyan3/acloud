//! Immutable AVL tree. Updating a key copies one path, not the whole map.
use std::{borrow::Borrow, cmp::Ordering, sync::Arc};

type Link<K,V> = Option<Arc<Node<K,V>>>;
struct Node<K,V> {
    entry: Arc<(K,V)>,
    left: Link<K,V>,
    right: Link<K,V>,
    height: u32,
}
pub(crate) struct CowMap<K,V>(Link<K,V>);
impl<K,V> Default for CowMap<K,V> { fn default()->Self {Self(None)} }
impl<K,V> Clone for CowMap<K,V> { fn clone(&self)->Self {Self(self.0.clone())} }
fn height<K,V>(n:&Link<K,V>)->u32 { n.as_ref().map_or(0,|n|n.height) }
fn node<K,V>(entry:Arc<(K,V)>,left:Link<K,V>,right:Link<K,V>)->Arc<Node<K,V>>{
    let height=1+height(&left).max(height(&right));
    Arc::new(Node{entry,left,right,height})
}
fn balance<K,V>(e:Arc<(K,V)>,l:Link<K,V>,r:Link<K,V>)->Arc<Node<K,V>>{
    if height(&l)>height(&r)+1 {
        let a=l.as_ref().unwrap();
        if height(&a.left)>=height(&a.right) {
            return node(a.entry.clone(),a.left.clone(),Some(node(e,a.right.clone(),r)));
        }
        let b=a.right.as_ref().unwrap();
        return node(b.entry.clone(),Some(node(a.entry.clone(),a.left.clone(),b.left.clone())),
            Some(node(e,b.right.clone(),r)));
    }
    if height(&r)>height(&l)+1 {
        let a=r.as_ref().unwrap();
        if height(&a.right)>=height(&a.left) {
            return node(a.entry.clone(),Some(node(e,l,a.left.clone())),a.right.clone());
        }
        let b=a.left.as_ref().unwrap();
        return node(b.entry.clone(),Some(node(e,l,b.left.clone())),
            Some(node(a.entry.clone(),b.right.clone(),a.right.clone())));
    }
    node(e,l,r)
}
fn set<K:Ord,V>(n:&Link<K,V>,key:&K,value:Option<&Arc<(K,V)>>)->Link<K,V>{
    let Some(n)=n else {return value.map(|v|node(v.clone(),None,None));};
    match key.cmp(&n.entry.0) {
        Ordering::Less=>Some(balance(n.entry.clone(),set(&n.left,key,value),n.right.clone())),
        Ordering::Greater=>Some(balance(n.entry.clone(),n.left.clone(),set(&n.right,key,value))),
        Ordering::Equal=>match value {
            Some(v)=>Some(node(v.clone(),n.left.clone(),n.right.clone())),
            None=>match (&n.left,&n.right) {
                (None,_)=>n.right.clone(),(_,None)=>n.left.clone(),
                _=>{
                    let mut low=n.right.as_deref().unwrap();
                    while let Some(child)=low.left.as_deref(){low=child;}
                    Some(balance(low.entry.clone(),n.left.clone(),set(&n.right,&low.entry.0,None)))
                }
            }
        }
    }
}
impl<K:Ord,V> CowMap<K,V>{
    pub fn is_empty(&self)->bool{self.0.is_none()}
    pub fn get<Q:Ord+?Sized>(&self,key:&Q)->Option<&V> where K:Borrow<Q>{
        self.get_by(|x|key.cmp(x.borrow()))
    }
    pub fn get_by(&self,mut cmp:impl FnMut(&K)->Ordering)->Option<&V>{
        let mut cur=self.0.as_deref();
        while let Some(n)=cur{
            match cmp(&n.entry.0){
                Ordering::Less=>cur=n.left.as_deref(),
                Ordering::Greater=>cur=n.right.as_deref(),
                Ordering::Equal=>return Some(&n.entry.1),
            }
        }
        None
    }
    pub fn put(&mut self,k:K,v:V) {let pair=Arc::new((k,v));self.0=set(&self.0,&pair.0,Some(&pair));}
    pub fn remove(&mut self,k:&K) {self.0=set(&self.0,k,None);}
    pub fn values<'a>(&'a self,mut f:impl FnMut(&'a V)){
        fn walk<'a,K,V>(n:&'a Link<K,V>,f:&mut impl FnMut(&'a V)){
            if let Some(n)=n{walk(&n.left,f);f(&n.entry.1);walk(&n.right,f);}
        }
        walk(&self.0,&mut f);
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn versions_and_rotations(){
        let mut root=CowMap::default();
        let mut expected=std::collections::BTreeMap::new();
        let mut seed=73u64;
        fn verify(n:&Link<u32,u32>)->u32{
            let Some(n)=n else{return 0;};
            let (l,r)=(verify(&n.left),verify(&n.right));
            assert!(l.abs_diff(r)<=1);assert_eq!(n.height,1+l.max(r));n.height
        }
        for i in 0..20000{
            seed=seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let k=(seed>>32) as u32%1001;
            let previous=root.clone();
            let original=expected.get(&k).copied();
            if i%3==0{root.remove(&k);expected.remove(&k);}
            else{root.put(k,i);expected.insert(k,i);}
            assert_eq!(previous.get(&k).copied(),original);
            if i%101==0{
                verify(&root.0);
                for k in 0..1001{assert_eq!(root.get(&k),expected.get(&k));}
                let mut v=Vec::new();root.values(|p|v.push(*p));
                assert_eq!(v,expected.values().copied().collect::<Vec<_>>());
            }
        }
    }
}
