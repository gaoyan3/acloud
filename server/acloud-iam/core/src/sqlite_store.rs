// Single-owner local SQLite policy storage. No authorization request uses this module.
use crate::{
    iam_runtime::{route_for,KeyKind,LiveSnapshot,Route,Snapshot},
    identity::{validate,IdentityChange,IdentityGraph,IdentityKind,Record},
};
use serde::{Deserialize,Serialize};
use serde_json::{Value, value::RawValue};
use std::{
    collections::{BTreeMap,BTreeSet,HashSet},ffi::{c_char,c_int,c_void,CStr,CString},
    fs::{File,OpenOptions},io::{self,BufRead,BufReader,Cursor,Read},os::{fd::AsRawFd,unix::ffi::OsStrExt},
    path::Path,ptr::{self,NonNull},sync::Arc,time::Instant,
};
#[repr(C)] struct Sqlite{_opaque:[u8;0]}
#[repr(C)] struct SqliteStmt{_opaque:[u8;0]}
#[cfg_attr(target_os="linux",link(name="libsqlite3.so.0",kind="dylib",modifiers="+verbatim"))]
#[cfg_attr(not(target_os="linux"),link(name="sqlite3"))]
extern "C" {
    fn sqlite3_open_v2(p:*const c_char,out:*mut *mut Sqlite,flags:c_int,vfs:*const c_char)->c_int;
    fn sqlite3_close(db:*mut Sqlite)->c_int;
    fn sqlite3_errmsg(db:*mut Sqlite)->*const c_char;
    fn sqlite3_busy_timeout(db:*mut Sqlite,ms:c_int)->c_int;
    fn sqlite3_exec(db:*mut Sqlite,sql:*const c_char,callback:Option<unsafe extern "C" fn(*mut c_void,c_int,*mut *mut c_char,*mut *mut c_char)->c_int>,arg:*mut c_void,msg:*mut *mut c_char)->c_int;
    fn sqlite3_prepare_v2(db:*mut Sqlite,sql:*const c_char,n:c_int,stmt:*mut *mut SqliteStmt,tail:*mut *const c_char)->c_int;
    fn sqlite3_bind_text(stmt:*mut SqliteStmt,i:c_int,v:*const c_char,n:c_int,destructor:Option<unsafe extern "C" fn(*mut c_void)>)->c_int;
    fn sqlite3_step(stmt:*mut SqliteStmt)->c_int;
    fn sqlite3_column_text(stmt:*mut SqliteStmt,col:c_int)->*const u8;
    fn sqlite3_column_bytes(stmt:*mut SqliteStmt,col:c_int)->c_int;
    fn sqlite3_reset(stmt:*mut SqliteStmt)->c_int;
    fn sqlite3_clear_bindings(stmt:*mut SqliteStmt)->c_int;
    fn sqlite3_finalize(stmt:*mut SqliteStmt)->c_int;
}
extern "C" { fn flock(fd:c_int,op:c_int)->c_int; }
struct Db(NonNull<Sqlite>);
// FULLMUTEX connection, owned by the single publisher mutex. Statements
// borrow the connection and cannot outlive it or move to another thread.
unsafe impl Send for Db {}
impl Drop for Db {fn drop(&mut self){unsafe{sqlite3_close(self.0.as_ptr())};}}
impl Db {
    fn open(path:&Path)->Result<Self,String>{
        let p=CString::new(path.as_os_str().as_bytes()).map_err(|e|e.to_string())?;
        let mut out=ptr::null_mut();
        let status=unsafe{sqlite3_open_v2(p.as_ptr(),&mut out,0x2|0x4|0x10000,ptr::null())};
        let db=Self(NonNull::new(out).ok_or("could not allocate SQLite connection")?);
        db.ok(status)?;
        db.ok(unsafe{sqlite3_busy_timeout(db.0.as_ptr(),5000)})?;
        Ok(db)
    }
    fn ok(&self,c:c_int)->Result<(),String>{
        if c==0 {return Ok(());}
        Err(unsafe{CStr::from_ptr(sqlite3_errmsg(self.0.as_ptr()))}.to_string_lossy().into_owned())
    }
    fn exec(&self,sql:&str)->Result<(),String>{
        let sql=CString::new(sql).map_err(|e|e.to_string())?;
        self.ok(unsafe{sqlite3_exec(self.0.as_ptr(),sql.as_ptr(),None,ptr::null_mut(),ptr::null_mut())})
    }
    fn stmt(&self,sql:&str)->Result<Stmt<'_>,String>{
        let sql=CString::new(sql).map_err(|e|e.to_string())?;
        let mut out=ptr::null_mut();
        self.ok(unsafe{sqlite3_prepare_v2(self.0.as_ptr(),sql.as_ptr(),-1,&mut out,ptr::null_mut())})?;
        Ok(Stmt{db:self,p:NonNull::new(out).ok_or("empty SQL statement")?,parameters:Vec::new()})
    }
    fn one(&self,sql:&str,bind:&[&str])->Result<Option<String>,String>{
        let mut s=self.stmt(sql)?;s.bind(bind)?;
        if s.row()? {Ok(Some(s.get(0)?))} else {Ok(None)}
    }
    fn change(&self,sql:&str,bind:&[&str])->Result<(),String>{
        let mut s=self.stmt(sql)?;s.run(bind)
    }
    fn tx<T>(&self,f:impl FnOnce()->Result<T,String>)->Result<T,String>{
        self.exec("BEGIN IMMEDIATE")?;
        match f(){
            Ok(v)=>match self.exec("COMMIT"){Ok(())=>Ok(v),Err(e)=>{let _=self.exec("ROLLBACK");Err(e)}},
            Err(e)=>{let _=self.exec("ROLLBACK");Err(e)}
        }
    }
}
struct Stmt<'a>{db:&'a Db,p:NonNull<SqliteStmt>,parameters:Vec<Box<[u8]>>}
impl Drop for Stmt<'_>{fn drop(&mut self){unsafe{sqlite3_finalize(self.p.as_ptr())};}}
impl Stmt<'_>{
    fn bind(&mut self,bind:&[&str])->Result<(),String>{
        for (i,v) in bind.iter().enumerate(){
            let n:i32=v.len().try_into().map_err(|_|"SQLite parameter overflow")?;
            let v:Box<[u8]>=v.as_bytes().into();
            // SQLITE_STATIC: parameters live until cleared or finalized.
            self.db.ok(unsafe{sqlite3_bind_text(self.p.as_ptr(),(i+1)as i32,v.as_ptr().cast(),n,None)})?;
            self.parameters.push(v);
        }
        Ok(())
    }
    fn row(&mut self)->Result<bool,String>{
        match unsafe{sqlite3_step(self.p.as_ptr())}{100=>Ok(true),101=>Ok(false),c=>{self.db.ok(c)?;Err("unexpected SQLite result".into())}}
    }
    fn get(&self,i:i32)->Result<String,String>{
        let p=unsafe{sqlite3_column_text(self.p.as_ptr(),i)};
        if p.is_null(){return Err("missing SQLite column".into());}
        let len=unsafe{sqlite3_column_bytes(self.p.as_ptr(),i)} as usize;
        std::str::from_utf8(unsafe{std::slice::from_raw_parts(p,len)}).map(str::to_owned).map_err(|e|e.to_string())
    }
    fn run(&mut self,bind:&[&str])->Result<(),String>{
        self.bind(bind)?;
        if self.row()?{return Err("unexpected rows for update".into());}
        self.db.ok(unsafe{sqlite3_reset(self.p.as_ptr())})?;
        self.db.ok(unsafe{sqlite3_clear_bindings(self.p.as_ptr())})?;
        self.parameters.clear();
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Initial<'a>{kind:&'a str,scope:&'a str,#[serde(borrow)]policy:&'a RawValue}
#[derive(Clone)]
struct Item{seq:u64,kind:String,scope:String,policy:String,statements:usize}
fn count(policy:&str)->Result<usize,String>{
    #[derive(Deserialize)]
    struct Shape<'a>{#[serde(rename="Statement",borrow)]s:&'a RawValue}
    let p:Shape=serde_json::from_str(policy).map_err(|e|e.to_string())?;
    if p.s.get().trim_start().starts_with('[') {
        serde_json::from_str::<Vec<&RawValue>>(p.s.get()).map(|v|v.len()).map_err(|e|e.to_string())
    }else{Ok(1)}
}
fn append_binding(out:&mut Vec<u8>,seq:u64,kind:&str,scope:&str,policy:&str) {
    use std::io::Write;
    write!(out,"{{\"binding_seq\":{seq},\"kind\":{},\"scope\":{},\"policy\":",serde_json::json!(kind),serde_json::json!(scope)).expect("Vec");
    out.extend_from_slice(policy.as_bytes());out.extend_from_slice(b"}\n");
}
fn header_at(header:&str,revision:u64)->Result<Vec<u8>,String>{
    let mut header:Value=serde_json::from_str(header).map_err(|e|e.to_string())?;
    header["revision"]=revision.into();
    let mut b=serde_json::to_vec(&header).map_err(|e|e.to_string())?;b.push(b'\n');Ok(b)
}
struct Bundle<'a>{stmt:Stmt<'a>,line:Vec<u8>,pos:usize,eof:bool}
impl BufRead for Bundle<'_>{
    fn fill_buf(&mut self)->io::Result<&[u8]>{
        if self.pos<self.line.len(){return Ok(&self.line[self.pos..]);}
        self.pos=0;self.line.clear();
        if !self.eof && self.stmt.row().map_err(io::Error::other)? {
            let f=|i|self.stmt.get(i).map_err(io::Error::other);
            let seq=f(0)?.parse().map_err(io::Error::other)?;
            append_binding(&mut self.line,seq,&f(1)?,&f(2)?,&f(3)?);
        } else {self.eof=true;}
        Ok(&self.line)
    }
    fn consume(&mut self,n:usize){self.pos=(self.pos+n).min(self.line.len());}
}
impl Read for Bundle<'_>{
    fn read(&mut self,out:&mut [u8])->io::Result<usize>{
        let mut src=self.fill_buf()?;
        let n=src.read(out)?;
        self.consume(n);
        Ok(n)
    }
}

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update{
    operation_id:String,
    expected_revision:u64,
    #[serde(default)]
    changes:Vec<Change>,
    // Preserve old policy-only operation records byte-for-byte on replay.
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    identity_changes:Vec<IdentityChange>,
}
#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum ChangeKind{Put,Delete}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Change{op:ChangeKind,id:String,kind:Option<String>,scope:Option<String>,policy:Option<Box<RawValue>>}
pub(crate) enum Apply{New{next:LiveSnapshot,compile_us:u128,commit_us:u128,pages_rebuilt:usize,bindings_compiled:usize},Replay(u64)}
// Page size limits rebuild work, never how many policies may be authorized.
// A replacement that keeps its route keeps its slot; each leaf carries at most
// 64 original sequence slots. A single document can still have many statements.
const PAGE_SLOTS:u64=64;
#[derive(Clone,Debug,Eq,Ord,PartialEq,PartialOrd)]
struct PageKey{kind:KeyKind,scope:String,route:Route,page:u64}
type Rows=BTreeMap<u64,Arc<Item>>;
pub(crate) enum StoreError {Conflict(String), Invalid(String), Unavailable(String)}
impl From<String> for StoreError{fn from(e:String)->Self{Self::Unavailable(e)}}
pub(crate) struct Store {
    db:Db, _owner:File, registry:String, active_revision:u64, next_seq:u64,
    pages:BTreeMap<PageKey,Rows>, locations:BTreeMap<u64,PageKey>,
}
impl Store {
    pub fn open(path:&Path,seed:Option<&Path>)->Result<(Self,LiveSnapshot),String>{
        if !path.exists() && seed.is_none(){return Err("SQLite store missing: provide a seed IAM bundle".into());}
        let path=if path.exists() {path.canonicalize().map_err(|e|e.to_string())?}
            else {
                let parent=path.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
                parent.canonicalize().map_err(|e|e.to_string())?.join(path.file_name().ok_or("invalid DB path")?)
            };
        let mut lock=path.as_os_str().to_os_string();lock.push(".owner");
        let owner=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock).map_err(|e|e.to_string())?;
        // LOCK_EX|LOCK_NB: SQLite durability alone doesn't coordinate
        // separate in-memory publishers. Never share one DB between servers.
        if unsafe{flock(owner.as_raw_fd(),2|4)}!=0{return Err("another process owns this policy DB".into());}
        let db=Db::open(&path)?;
        // Explicit local benchmark/test seed imports are separate from deployed edge startup.
        if seed.is_some(){db.exec(include_str!("../../../../tools/sqlite/10-policy-schema.sql"))?;}
        let mode=db.one("PRAGMA journal_mode",&[])?.unwrap_or_default();
        if !mode.eq_ignore_ascii_case("wal"){return Err("local policy DB requires WAL; run tools/sqlite/10-policy-schema.sql manually".into());}
        db.exec("PRAGMA synchronous=FULL")?;
        if db.one("PRAGMA synchronous",&[])?.as_deref()!=Some("2") {return Err("SQLite synchronous=FULL required".into());}
        let seeded=if db.one("SELECT v FROM meta WHERE k='header'",&[])?.is_none() {
            Some(Self::import(&db,seed.ok_or("empty SQLite store: provide a seed IAM bundle")?)?)
        }else{None};
        let meta=|k|db.one("SELECT v FROM meta WHERE k=?",&[k]).and_then(|v|v.ok_or(format!("missing SQLite metadata {k}")));
        let registry=meta("header")?;
        let active_revision=meta("revision")?.parse::<u64>().map_err(|e|e.to_string())?;
        let next_seq=meta("next_seq")?.parse::<u64>().map_err(|e|e.to_string())?;
        let snap=match seeded{Some(s)=>s,None=>Self::full(&db,&registry,active_revision)?};
        let mut live=LiveSnapshot::from_base(snap);
        live.identity=Self::full_identity(&db)?;
        Ok((Self{db,_owner:owner,registry,active_revision,next_seq,pages:BTreeMap::new(),locations:BTreeMap::new()},live))
    }
    fn import(db:&Db,seed:&Path)->Result<Snapshot,String>{
        let mut f=BufReader::new(File::open(seed).map_err(|e|e.to_string())?);
        let mut header=String::new();f.read_line(&mut header).map_err(|e|e.to_string())?;
        let revision=Snapshot::load(Cursor::new(header.as_bytes()))?.revision();
        db.tx(||{
            let mut insert=db.stmt("INSERT INTO bindings(seq,id,kind,scope,policy,statements) VALUES(?,?,?,?,?,?)")?;
            let mut names=BTreeSet::new();
            let mut line=String::new();
            let mut seq=1u64;
            loop{
                line.clear();if f.read_line(&mut line).map_err(|e|e.to_string())?==0{break;}
                let v:Initial=serde_json::from_str(&line).map_err(|e|format!("seed row {seq}: {e}"))?;
                let id=format!("seed-{seq}");
                insert.run(&[&seq.to_string(),&id,v.kind,v.scope,v.policy.get(),&count(v.policy.get())?.to_string()])?;
                names.insert((v.kind.to_owned(),v.scope.to_owned()));
                seq=seq.checked_add(1).ok_or("binding sequence exhausted")?;
            }
            for (k,s) in names {db.change("INSERT INTO scopes VALUES(?,?)",&[&k,&s])?;}
            // Validate the complete seed before a persistent first commit.
            let full=Self::full(db,&header,revision)?;
            for (k,v) in [("header",header),("revision",revision.to_string()),("next_seq",seq.to_string())]{
                db.change("INSERT INTO meta VALUES(?,?)",&[k,&v])?;
            }
            Ok(full)
        })
    }
    fn full(db:&Db,registry:&str,rev:u64)->Result<Snapshot,String>{
        let stmt=db.stmt("SELECT seq,kind,scope,policy FROM bindings ORDER BY seq")?;
        let mut s=Snapshot::load(Bundle{stmt,line:header_at(registry,rev)?,pos:0,eof:false})?;
        let mut scopes=db.stmt("SELECT kind,scope FROM scopes")?;
        while scopes.row()?{s.ensure_scope(&scopes.get(0)?,&scopes.get(1)?)?;}
        Ok(s)
    }
    fn full_identity(db:&Db)->Result<IdentityGraph,String>{
        let mut identity=IdentityGraph::default();
        let mut rows=db.stmt("SELECT kind,id,deleted,payload FROM identity_entities")?;
        while rows.row()?{
            let kind=IdentityKind::parse(&rows.get(0)?)?;
            let id=rows.get(1)?;
            let deleted=rows.get(2)?;
            let payload=rows.get(3)?;
            let record=match deleted.as_str(){
                "0"=>Some(serde_json::from_str::<Record>(&payload)
                    .map_err(|e|format!("invalid local identity record: {e}"))?),
                "1" if payload.is_empty()=>None,
                _=>return Err("invalid local identity tombstone".into()),
            };
            identity.load_row(kind,id,record)?;
        }
        Ok(identity)
    }
    fn item(&self,id:&str)->Result<Option<Item>,String>{
        let mut s=self.db.stmt("SELECT seq,kind,scope,policy,statements FROM bindings WHERE id=?")?;
        s.bind(&[id])?;
        if !s.row()?{return Ok(None);}
        Ok(Some(Item{seq:s.get(0)?.parse::<u64>().map_err(|e|e.to_string())?,kind:s.get(1)?,scope:s.get(2)?,policy:s.get(3)?,statements:s.get(4)?.parse::<usize>().map_err(|e|e.to_string())?}))
    }
    pub fn apply(&mut self,live:&LiveSnapshot,q:Update)->Result<Apply,StoreError>{
        use StoreError::*;
        let valid_id=|s:&str|!s.is_empty()&&s.len()<=256&&!s.chars().any(char::is_control);
        if !valid_id(&q.operation_id)||(q.changes.is_empty()&&q.identity_changes.is_empty()){
            return Err(Invalid("operation_id and at least one policy or identity change are required".into()));
        }
        let canonical=serde_json::to_string(&q).map_err(|e|Invalid(e.to_string()))?;
        let mut replay=self.db.stmt("SELECT revision,request FROM operations WHERE id=?")?;
        replay.bind(&[&q.operation_id])?;
        if replay.row()?{
            if replay.get(1)?!=canonical{return Err(Conflict("operation_id already used with different content".into()));}
            let rev=replay.get(0)?.parse::<u64>().map_err(|e|Unavailable(e.to_string()))?;
            if live.revision<rev{return Err(Unavailable("stored revision not active yet".into()));}
            return Ok(Apply::Replay(rev));
        }
        drop(replay);
        if q.expected_revision!=self.active_revision||q.expected_revision!=live.revision {
            return Err(Conflict(format!("expected_revision differs from active revision {}",live.revision)));
        }
        let rev=live.revision.checked_add(1).filter(|r|*r<=i64::MAX as u64).ok_or(Conflict("revision exhausted".into()))?;
        let mut checked=HashSet::new();
        let mut next=self.next_seq;
        let compiled_at=Instant::now();
        let identity_changes=validate(&q.identity_changes).map_err(Invalid)?;
        let identity=live.identity.stage(&identity_changes).map_err(Invalid)?;
        let mut identity_rows=Vec::with_capacity(identity_changes.len());
        for change in &identity_changes {
            let row=match &change.record {
                Some(record)=>("0",serde_json::to_string(record)
                    .map_err(|e|Unavailable(e.to_string()))?),
                None=>("1",String::new()),
            };
            identity_rows.push(row);
        }
        let mut staged:BTreeMap<PageKey,Rows>=BTreeMap::new();
        let mut placements=Vec::new();
        let mut retired=Vec::new();
        let mut delta=live.delta.clone();
        let mut dead=live.dead.clone();
        let mut touched=BTreeSet::new();
        let mut writes=Vec::new();
        let mut statement_total=live.statements;
        for change in q.changes {
            let id=change.id;
            if change.op==ChangeKind::Delete && (change.kind.is_some()||change.scope.is_some()||change.policy.is_some()){
                return Err(Invalid("delete accepts only op and id".into()));
            }
            if !valid_id(&id)||!checked.insert(id.clone()){return Err(Invalid("duplicate or invalid binding ID".into()));}
            let mut preceding=None;
            if let Some(old)=self.item(&id)? {
                if let Some(key)=self.locations.get(&old.seq){
                    let rows=staged.entry(key.clone()).or_insert_with(||self.pages[key].clone());
                    if rows.remove(&old.seq).is_none(){return Err(Unavailable("missing indexed binding".into()));}
                    preceding=Some(key);
                    retired.push(old.seq);
                }else{dead.put(old.seq,());}
                statement_total=statement_total.checked_sub(old.statements).ok_or(Unavailable("invalid statement count".into()))?;
                touched.insert((old.kind,old.scope));
            } else if change.op==ChangeKind::Delete {
                return Err(Invalid(format!("unknown binding ID {id}")));
            }
            let item=if change.op==ChangeKind::Put {
                let (Some(kind),Some(scope),Some(policy))=(change.kind,change.scope,change.policy) else {
                    return Err(Invalid("put requires kind, scope and policy".into()));
                };
                touched.insert((kind.clone(),scope.clone()));
                let seq=next;next=next.checked_add(1).filter(|n|*n<=i64::MAX as u64).ok_or(Conflict("binding sequence exhausted".into()))?;
                let raw=policy.get();
                let parsed=crate::iam_syntax::Kind::parse(&kind).map_err(Invalid)?;
                let doc=crate::iam_syntax::parse(raw.as_bytes(),parsed,false).map_err(Invalid)?;
                let route=route_for(&doc).map_err(Invalid)?;
                let mut key=PageKey{kind:parsed.into(),scope:scope.clone(),route,page:seq/PAGE_SLOTS};
                if let Some(prior)=preceding {
                    if (prior.kind,&prior.scope,&prior.route)==(key.kind,&key.scope,&key.route){key.page=prior.page;}
                }
                let compact:Value=serde_json::from_str(raw).map_err(|e|Invalid(e.to_string()))?;
                let statements=count(raw).map_err(Invalid)?;
                statement_total=statement_total.checked_add(statements).ok_or(Unavailable("statement count overflow".into()))?;
                let v=Arc::new(Item{seq,kind,scope,policy:compact.to_string(),statements});
                staged.entry(key.clone()).or_insert_with(||self.pages.get(&key).cloned().unwrap_or_default()).insert(seq,v.clone());
                placements.push((seq,key));
                Some(v)
            } else {None};
            writes.push((id,item));
        }
        let mut bindings_compiled=0;
        let pages_rebuilt=staged.len();
        for (k,s) in &touched {
            delta.ensure(crate::iam_syntax::Kind::parse(k).map_err(Invalid)?.into(),s);
        }
        for (key,rows) in &staged{
            let index=if rows.is_empty(){None}else {
                bindings_compiled+=rows.len();
                let mut bytes=Vec::new();
                for r in rows.values(){append_binding(&mut bytes,r.seq,&r.kind,&r.scope,&r.policy);}
                Some(Arc::new(live.base.load_page(Cursor::new(bytes),rev).map_err(Invalid)?))
            };
            delta.page(key.kind,&key.scope,&key.route,key.page,index);
        }
        let compile_us=compiled_at.elapsed().as_micros();
        let commit_at=Instant::now();
        self.db.tx(||{
            for (id,item) in writes {
                self.db.change("DELETE FROM bindings WHERE id=?",&[&id])?;
                if let Some(v)=item {
                    self.db.change("INSERT INTO bindings VALUES(?,?,?,?,?,?)",&[&v.seq.to_string(),&id,&v.kind,&v.scope,&v.policy,&v.statements.to_string()])?;
                }
            }
            for (kind,scope) in touched {
                self.db.change("INSERT OR IGNORE INTO scopes VALUES(?,?)",&[&kind,&scope])?;
                if crate::iam_syntax::Kind::parse(&kind).is_ok_and(|k|matches!(k,crate::iam_syntax::Kind::Endpoint|crate::iam_syntax::Kind::GatewayEndpoint|crate::iam_syntax::Kind::ScopeDown)){
                    let n=if kind=="endpoint"||kind=="gateway_endpoint" {
                        self.db.one("SELECT count(*) FROM bindings WHERE kind IN ('endpoint','gateway_endpoint') AND scope=?",&[&scope])?
                    } else { self.db.one("SELECT count(*) FROM bindings WHERE kind=? AND scope=?",&[&kind,&scope])? };
                    if n.as_deref().is_some_and(|n|n!="0"&&n!="1") {return Err("restricted policy scope must have at most one document".into());}
                }
            }
            if !identity_changes.is_empty() {
                // Keep deletion markers permanently: dangling references must
                // never become grants through reuse of a deleted stable ID.
                let mut upsert=self.db.stmt("INSERT INTO identity_entities(kind,id,deleted,payload)
                    VALUES(?,?,?,?) ON CONFLICT(kind,id) DO UPDATE
                    SET deleted=excluded.deleted,payload=excluded.payload")?;
                for (change,(deleted,payload)) in identity_changes.iter().zip(&identity_rows) {
                    upsert.run(&[change.kind.as_str(),&change.id,deleted,payload])?;
                }
            }
            self.db.change("UPDATE meta SET v=? WHERE k='revision'",&[&rev.to_string()])?;
            self.db.change("UPDATE meta SET v=? WHERE k='next_seq'",&[&next.to_string()])?;
            self.db.change("INSERT INTO operations VALUES(?,?,?)",&[&q.operation_id,&rev.to_string(),&canonical])
        }).map_err(|e|if e=="restricted policy scope must have at most one document"{Invalid(e)}else{Unavailable(e)})?;
        let commit_us=commit_at.elapsed().as_micros();
        self.active_revision=rev;self.next_seq=next;
        for (key,rows) in staged {
            if rows.is_empty(){self.pages.remove(&key);}else{self.pages.insert(key,rows);}
        }
        for seq in retired {self.locations.remove(&seq);}
        self.locations.extend(placements);
        let next=LiveSnapshot{base:live.base.clone(),dead,revision:rev,statements:statement_total,delta,identity};
        Ok(Apply::New{next,compile_us,commit_us,pages_rebuilt,bindings_compiled})
    }
    pub fn compact(&mut self,live:&LiveSnapshot)->Result<LiveSnapshot,String>{
        if live.revision()!=self.active_revision{
            return Err("active revision changed during local compaction".into());
        }
        let next=Self::full(&self.db,&self.registry,self.active_revision)?;
        let mut compacted=LiveSnapshot::from_base(next);
        // Policy compaction must publish the exact same identity graph.
        compacted.identity=live.identity.clone();
        self.pages.clear();self.locations.clear();
        Ok(compacted)
    }
}

#[cfg(test)]
mod identity_persistence_tests {
    use super::*;
    use std::{fs, path::PathBuf, sync::atomic::{AtomicU64,Ordering}};

    struct Temp(PathBuf);
    impl Temp {
        fn new()->Self{
            static N:AtomicU64=AtomicU64::new(0);
            loop {
                let dir=std::env::temp_dir().join(format!("policy-store-test-{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed)));
                match fs::create_dir(&dir) {
                    Ok(())=>return Self(dir),
                    Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
                    Err(e)=>panic!("create test directory: {e}"),
                }
            }
        }
        fn seed(&self)->PathBuf{
            let seed=self.0.join("seed.jsonl");
            fs::write(&seed, include_str!("../examples/initial.jsonl")).unwrap();
            seed
        }
    }
    impl Drop for Temp {
        fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}
    }

    fn update(raw:&str)->Update{
        serde_json::from_str(raw).expect("test operation JSON")
    }
    const TEST_USER:&str="arn:aws:iam::111111111111:user/alice";
    const TEST_ACCOUNT:&str="111111111111";
    fn mixed_create()->Update{
        update(r#"{"operation_id":"create","expected_revision":42,
            "identity_changes":[
              {"op":"put","kind":"user","id":"arn:aws:iam::111111111111:user/alice","value":{"account":"111111111111","groups":["team"]}},
              {"op":"put","kind":"group","id":"team","value":{"roles":["reader"]}},
              {"op":"put","kind":"role","id":"reader","value":{"policy_scopes":["alice"]}}
            ],
            "changes":[{"op":"put","kind":"identity","id":"new-binding","scope":"alice",
              "policy":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/report"}}}]}"#)
    }
    fn create_same_role()->Update{
        update(r#"{"operation_id":"recreate","expected_revision":44,"identity_changes":[
            {"op":"put","kind":"role","id":"reader","value":{"policy_scopes":["alice"]}}]}"#)
    }
    fn apply(store:&mut Store,live:&LiveSnapshot,q:Update)->LiveSnapshot{
        match store.apply(live,q){
            Ok(Apply::New{next,..})=>next,
            Ok(Apply::Replay(_))=>panic!("unexpected replay"),
            Err(StoreError::Conflict(e)|StoreError::Invalid(e)|StoreError::Unavailable(e))=>panic!("update failed: {e}"),
        }
    }

    #[test]
    fn identity_batch_and_tombstone_survive_compaction_and_reopen() {
        let dir=Temp::new();
        let db=dir.0.join("policy.db");
        let seed=dir.seed();
        let (mut store,live)=Store::open(&db,Some(&seed)).unwrap();
        let live=apply(&mut store,&live,mixed_create());
        assert_eq!(live.revision(),43);
        assert_eq!(live.len(),2);
        assert_eq!(live.identity.resolve(TEST_USER,TEST_ACCOUNT),Some(vec!["alice"]));
        assert!(matches!(store.apply(&live,mixed_create()),Ok(Apply::Replay(43))));
        let live=apply(&mut store,&live,update(r#"{"operation_id":"remove","expected_revision":43,
            "identity_changes":[{"op":"delete","kind":"role","id":"reader"}]}"#));
        assert_eq!(live.revision(),44);
        assert_eq!(store.db.one("SELECT deleted FROM identity_entities WHERE kind='role' AND id='reader'",&[]).unwrap().as_deref(),Some("1"));
        let compacted=store.compact(&live).unwrap();
        assert_eq!(compacted.identity.resolve(TEST_USER,TEST_ACCOUNT),Some(vec![]));
        assert!(matches!(store.apply(&compacted,create_same_role()),Err(StoreError::Invalid(_))));
        drop(store);
        let (mut reopened,live)=Store::open(&db,None).unwrap();
        assert_eq!(live.revision(),44);
        assert_eq!(live.len(),2);
        assert_eq!(live.identity.resolve(TEST_USER,TEST_ACCOUNT),Some(vec![]));
        assert!(matches!(reopened.apply(&live,create_same_role()),Err(StoreError::Invalid(_))));
        assert!(matches!(reopened.apply(&live,mixed_create()),Ok(Apply::Replay(43))));
    }

    #[test]
    fn commit_failure_rolls_back_policy_identity_and_operation_together() {
        let dir=Temp::new();
        let db=dir.0.join("policy.db");
        let seed=dir.seed();
        let (mut store,live)=Store::open(&db,Some(&seed)).unwrap();
        store.db.exec("CREATE TRIGGER fail_revision BEFORE UPDATE ON meta
            WHEN NEW.k='revision' BEGIN SELECT RAISE(ABORT, 'forced test rollback'); END;").unwrap();
        assert!(matches!(store.apply(&live,mixed_create()),Err(StoreError::Unavailable(_))));
        assert_eq!(store.db.one("SELECT count(*) FROM identity_entities",&[]).unwrap().as_deref(),Some("0"));
        assert!(store.item("new-binding").unwrap().is_none());
        assert_eq!(store.db.one("SELECT count(*) FROM operations",&[]).unwrap().as_deref(),Some("0"));
        assert_eq!(store.db.one("SELECT v FROM meta WHERE k='revision'",&[]).unwrap().as_deref(),Some("42"));
        store.db.exec("DROP TRIGGER fail_revision").unwrap();
        assert_eq!(apply(&mut store,&live,mixed_create()).revision(),43);
    }
}

// Keep the same on-disk marker and lock as the previous synchronizer.
pub fn open_edge_state(path: &Path, cluster: &str) -> Result<(File,bool), String> {
    use std::os::unix::fs::OpenOptionsExt;
    fn suffix(path: &Path, s: &str) -> std::path::PathBuf {
        let mut p = path.as_os_str().to_os_string();
        p.push(s);
        p.into()
    }
    fn regular(path: &Path) -> Result<bool, String> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            _ => Err("cache and sidecars must be regular, non-symlink files".into()),
        }
    }
    let owner_path = suffix(path, ".edge-owner");
    regular(&owner_path)?;
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&owner_path).map_err(|e| e.to_string())?;
    if unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
        return Err("another synchronizer owns this cache".into());
    }
    let present = regular(path)?;
    for ext in ["-wal", "-shm", "-journal", ".owner"] {
        let seen = regular(&suffix(path, ext))?;
        if seen && !present && ext != ".owner" { return Err("orphaned SQLite sidecars".into()); }
    }
    if !present{return Ok((lock,false));}
    let db = Db::open(path)?;
    let pinned = db.one("SELECT cluster_id FROM policy_sync_lineage WHERE id=1", &[])
        .map_err(|_| "local SQLite is unmarked or unreadable; refusing automatic replacement")?;
    if pinned.as_deref() != Some(cluster) { return Err("local SQLite belongs to a different cluster".into()); }
    if db.one("SELECT v FROM meta WHERE k='header'",&[])?.is_none(){
        return Err("local SQLite has no policy header; initialize it manually".into());
    }
    Ok((lock,true))
}

// Only used for a new edge in a private staging directory, never on an
// existing database. The caller holds the edge owner lock until after publish.
pub fn stage_edge_state(path:&Path, cluster:&str, seed:&Path, seed_revision:u64,
    events:&Path, head:u64)->Result<(),String>{
    let (mut store,mut live)=Store::open(path,Some(seed))?;
    if live.revision()!=seed_revision || head<seed_revision{return Err("policy seed revision mismatch".into());}
    let mut events=BufReader::new(File::open(events).map_err(|e|e.to_string())?);
    while live.revision()<head {
        let mut size=[0u8;4];
        events.read_exact(&mut size).map_err(|_|"incomplete bootstrap event")?;
        let size=u32::from_be_bytes(size) as usize;
        if size==0||size>8*1024*1024{return Err("invalid bootstrap event length".into());}
        let mut raw=vec![0;size];
        events.read_exact(&mut raw).map_err(|_|"incomplete bootstrap update")?;
        let q=serde_json::from_slice::<Update>(&raw).map_err(|_|"invalid bootstrap policy update")?;
        match store.apply(&live,q){
            Ok(Apply::New{next,..}) if next.revision()==live.revision()+1=>live=next,
            _=>return Err("cannot apply bootstrap update in sequence".into()),
        }
    }
    if events.read(&mut [0u8;1]).map_err(|_|"cannot verify bootstrap event end")?!=0{
        return Err("unexpected trailing bootstrap data".into());
    }
    store.db.tx(||{
        store.db.exec("CREATE TABLE policy_sync_lineage (id INTEGER PRIMARY KEY CHECK(id=1), cluster_id TEXT NOT NULL)")?;
        store.db.change("INSERT INTO policy_sync_lineage(id,cluster_id) VALUES(1,?)",&[cluster])
    })?;
    if store.db.one("PRAGMA wal_checkpoint(TRUNCATE)",&[])?.as_deref()!=Some("0"){
        return Err("cannot checkpoint staged SQLite".into());
    }
    drop(store);
    File::open(path).and_then(|f|f.sync_all()).map_err(|e|e.to_string())
}

// Separate database for the scoped review feed. Existing Policy stores are not migrated.
#[cfg(feature="scoped-policy")]
pub(crate) struct ScopedReviewCache(Db, #[allow(dead_code)] File);
#[cfg(feature="scoped-policy")]
impl ScopedReviewCache {
    #[cfg(feature="control")]
    pub fn open(path:&Path)->Result<Self,String>{Self::open_impl(path,false)}
    pub fn open_console_policy(path:&Path)->Result<Self,String>{Self::open_impl(path,true)}
    fn open_impl(path:&Path,create:bool)->Result<Self,String>{
        use std::os::unix::fs::OpenOptionsExt;
        if !create&&!path.is_file(){return Err("initialize the scoped review SQLite with tools/sqlite/30-scoped-review.sql".into());}
        let mut owner=path.as_os_str().to_os_string();owner.push(".review-owner");
        let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW).open(owner).map_err(|e|e.to_string())?;
        if unsafe{flock(lock.as_raw_fd(),2|4)}!=0{return Err("another review edge owns this cache".into());}
        let present=match std::fs::symlink_metadata(path){
            Ok(m) if m.is_file()=>true,
            Err(e) if e.kind()==io::ErrorKind::NotFound=>false,
            _=>return Err("Policy cache must be a regular, non-symlink file".into()),
        };
        let db=Db::open(path)?;
        if create&&(!present||db.one("SELECT count(*) FROM sqlite_schema WHERE type='table'",&[])?.as_deref()==Some("0")){
            db.exec(include_str!("../../../../tools/sqlite/30-scoped-review.sql"))?;
        }
        if db.one("PRAGMA journal_mode",&[])?.as_deref()!=Some("wal"){return Err("initialize the scoped review SQLite with tools/sqlite/30-scoped-review.sql".into());}
        db.exec("PRAGMA synchronous=FULL")?;
        db.one("SELECT 1 FROM scoped_review_cache LIMIT 0",&[])?;
        Ok(Self(db,lock))
    }
    pub fn load(&self)->Result<Option<String>,String>{
        self.0.one("SELECT document FROM scoped_review_cache WHERE id=1",&[])
    }
    pub fn load_predecessor(&self,revision:u64,max_bytes:usize)->Result<Option<String>,String>{
        // Bound bytes before copying the document out of SQLite. A missing
        // revision or oversized predecessor is only a cache miss.
        self.0.one("SELECT document FROM scoped_review_cache WHERE id=1 AND version=CAST(? AS INTEGER) AND length(CAST(document AS BLOB))<=CAST(? AS INTEGER)",
            &[&revision.to_string(),&max_bytes.to_string()])
    }
    pub fn save_console_policy(&self, rev:u64, doc:&str)->Result<(),String>{
        self.0.tx(||self.0.change(
            "INSERT INTO scoped_review_cache(id,version,document) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,document=excluded.document WHERE excluded.version>=scoped_review_cache.version",
            &[&rev.to_string(),doc]))
    }
    #[cfg(feature="control")]
    pub fn save(&self, rev:u64, doc:&str)->Result<(),String>{
        self.0.tx(||self.0.change(
            "INSERT INTO scoped_review_cache(id,version,document) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,document=excluded.document WHERE CAST(excluded.version AS INTEGER)>CAST(scoped_review_cache.version AS INTEGER)",
            &[&rev.to_string(),doc]))
    }
}
