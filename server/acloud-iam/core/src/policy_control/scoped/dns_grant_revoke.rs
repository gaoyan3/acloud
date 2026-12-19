//! Standalone revocation of one restricted DNS binding. No DNS read or
//! ownership call is necessary to remove access, including to deleted zones.
use super::*;

pub(super) struct Request {
    pub expected_revision: u64,
    pub scope: String,
    pub subject_kind: String,
    pub subject: String,
    pub role: String,
    pub grant_id: String,
    pub active_role: Option<ActiveRole>,
}

impl Request {
    /// The caller stages this within the same transaction as graph rebuilding,
    /// and publishes only after commit. No route dispatches this helper yet.
    pub(super) fn stage(self,db:&Db,g:&Graph,actor:&str)->R<u64>{
        let q=self;
        if g.revision!=q.expected_revision || revision(db,true)?!=q.expected_revision {
            return Err(conflict());
        }
        if q.grant_id.len()!=32 || !q.grant_id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')) {
            return Err(bad("无效的受限授权标识"));
        }
        let id=u128::from_str_radix(&q.grant_id,16).map_err(|_|bad("无效的受限授权标识"))?;
        let scope=g.scopes.get(&q.scope).filter(|scope|scope.kind=="project").ok_or_else(forbidden)?;
        let role=g.roles.get(&q.role).filter(|role|g.can_reference(role,&q.scope)).ok_or_else(forbidden)?;
        let active=q.active_role.as_ref();
        let check=default_roles::binding_check(g,actor,&q.scope,role,true,false,active)?;
        let decisions=read_batch::parent_collection_visibility(g,actor,active,&[&check])?;
        if decisions.len()!=1 {return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,POLICY_UNAVAILABLE));}
        if !default_roles::check_outcome(&decisions)? {return Err(forbidden());}
        let row=g.limited.exact_binding(&q.subject_kind,&q.subject,&q.scope,&q.role,
            data_scope::TargetKind::DnsZone,id).ok_or_else(not_found)?;
        let owner=scope.public_id.as_deref().ok_or_else(conflict)?;
        if db.one(&format!("SELECT public_id FROM scoped_workspace_number
            WHERE scope_id={} AND public_id={} FOR UPDATE",bin(&q.scope),bin(owner)))?.is_none(){
            return Err(conflict());
        }
        let next=q.expected_revision.checked_add(1).ok_or_else(conflict)?;
        db.exec(&format!("INSERT INTO scoped_audit (revision,actor,operation,target)
            VALUES ({next},{},'revoke_limited',{})",bin(actor),bin(&q.grant_id)))?;
        data_scope::persist_revocation(db,next,&q.subject_kind,&q.subject,owner,&row)?;
        db.exec(&format!("UPDATE scoped_revision SET revision={next} WHERE id=1"))?;
        Ok(next)
    }
}
