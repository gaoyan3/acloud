//! Restricted bindings are deliberately absent from Graph::grants. A consumer
//! that cannot represent resource limits must never see a workspace-wide role.
use super::*;
use std::collections::HashMap;

const MAX_RESOURCES: usize = 128;

pub(super) fn id(raw: &str) -> Result<u128, String> {
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("invalid limited grant or resource identifier".into());
    }
    u128::from_str_radix(raw, 16).map_err(|_| "invalid hexadecimal identifier".into())
}

// Closed set: production storage still admits DNS zones only. A second
// namespace can be exercised without enabling an unverified product adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all="snake_case")]
pub(super) enum TargetKind {
    DnsZone,
    #[cfg(test)]
    DocsBucket,
}

impl TargetKind {
    pub(super) fn wire(self) -> (&'static str,&'static str) {
        match self {
            Self::DnsZone => ("dns","zone"),
            #[cfg(test)]
            Self::DocsBucket => ("docs","bucket"),
        }
    }
    fn from_storage(service:&str,resource:&str)->Result<Self,String>{
        match (service,resource) {
            ("dns","zone")=>Ok(Self::DnsZone),
            _=>Err("unsupported limited grant resource kind".into()),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum MembershipExit {
    /// Remove the selected membership and its exact-scope grants.
    Exact,
    /// Remove this user's access and direct bindings across the account.
    AccountTree,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RemovedBinding<'a> {
    pub grant_id: u128,
    pub scope: &'a str,
    pub role: &'a str,
    target_kind: TargetKind,
    pub resources: &'a [u128],
}

const MAX_EXIT_BINDINGS: usize = 512;

struct Binding {
    subject_kind: String,
    subject: String,
    scope: String,
    target_kind: TargetKind,
    role: String,
    id: u128,
}

impl Binding {
    fn subject_key(&self) -> (&str,&str) {
        (&self.subject_kind,&self.subject)
    }
    fn scope_key(&self) -> (&str,&str,&str) {
        (&self.subject_kind,&self.subject,&self.scope)
    }
    fn target_key(&self) -> (&str,&str,&str,TargetKind) {
        (&self.subject_kind,&self.subject,&self.scope,self.target_kind)
    }
    fn order_key(&self) -> (&str,&str,&str,TargetKind,&str) {
        (&self.subject_kind,&self.subject,&self.scope,self.target_kind,&self.role)
    }
}

#[derive(Default)]
pub(super) struct Index {
    // Compact sorted vectors avoid a hash allocation per small grant.
    resources: HashMap<u128, Vec<u128>>,
    kinds: BTreeSet<TargetKind>,
    bindings: Vec<Binding>,
}

impl Index {
    pub(super) fn is_empty(&self) -> bool {
        self.resources.is_empty()
    }
    pub(super) fn has_kind(&self,kind:TargetKind)->bool {
        self.kinds.contains(&kind)
    }
    // A full-scope role must not silently override a restriction in any product.
    pub(super) fn contains(&self, kind: &str, subject: &str, scope: &str, role: &str) -> bool {
        let key=(kind,subject,scope);
        let start=self.bindings.partition_point(|b|b.scope_key()<key);
        self.bindings[start..].iter().take_while(|b|b.scope_key()==key).any(|b|b.role==role)
    }
    /// Exact lookup for a management operation; not a data-plane grant expansion.
    pub(super) fn exact_binding<'a>(
        &'a self, kind:&str, subject:&str, scope:&str, role:&str, target:TargetKind, grant_id:u128,
    ) -> Option<RemovedBinding<'a>> {
        self.configured_binding(kind,subject,scope,role,target)
            .filter(|row|row.grant_id==grant_id)
    }
    pub(super) fn configured_binding<'a>(
        &'a self, kind:&str, subject:&str, scope:&str, role:&str, target:TargetKind,
    ) -> Option<RemovedBinding<'a>> {
        let key=(kind,subject,scope,target,role);
        let i=self.bindings.binary_search_by(|row|row.order_key().cmp(&key)).ok()?;
        let row=&self.bindings[i];
        Some(RemovedBinding {
            grant_id:row.id,
            scope:&row.scope,
            role:&row.role,
            target_kind:target,
            resources:self.resources.get(&row.id)?.as_slice(),
        })
    }
    /// Bounded administrative callers iterate only one subject's ordered range.
    /// The projection carries counts, never the resource IDs.
    pub(super) fn subject_summaries<'a>(
        &'a self, kind:&'a str, subject:&'a str, after:Option<(&str,TargetKind,&str)>,
    ) -> impl Iterator<Item=(&'a str,TargetKind,&'a str,usize)>+'a {
        let prefix=(kind,subject);
        let start=match after{
            Some((scope,target,role))=>self.bindings.partition_point(|b|b.order_key()<=(kind,subject,scope,target,role)),
            None=>self.bindings.partition_point(|b|b.subject_key()<prefix),
        };
        self.bindings[start..].iter().take_while(move |b|b.subject_key()==prefix)
            .map(|b|(b.scope.as_str(),b.target_kind,b.role.as_str(),self.resources[&b.id].len()))
    }
    pub(super) fn has_subject(&self, kind: &str, subject: &str) -> bool {
        let key = (kind, subject);
        let start = self.bindings.partition_point(|b|b.subject_key()<key);
        self.bindings.get(start).is_some_and(|b|b.subject_key()==key)
    }
    // These are infrequent deletion checks, not data-plane evaluation.
    pub(super) fn uses_role(&self, role: &str) -> bool {
        self.bindings.iter().any(|b|b.role==role)
    }
    pub(super) fn uses_scope(&self, scope: &str) -> bool {
        self.bindings.iter().any(|b|b.scope==scope)
    }
    /// Exact candidates for the owning transaction and audit; never expand or
    /// remove a group's grant when a user leaves. The caller must authorize the
    /// operation and the concrete revocations on the same graph revision.
    pub(super) fn member_exit<'a>(
        &'a self, g: &Graph, subject: &str, scope: &str, mode: MembershipExit,
    ) -> R<Vec<RemovedBinding<'a>>> {
        let workspace = g.scopes.get(scope).ok_or_else(not_found)?;
        if !matches!(workspace.kind.as_str(), "account" | "project")
            || matches!(mode, MembershipExit::AccountTree) && workspace.kind != "account"
        {
            return Err(bad("无效的成员退出范围"));
        }
        let key = ("user", subject);
        let start = self.bindings.partition_point(|b|b.subject_key()<key);
        let mut out = Vec::new();
        for entry in self.bindings[start..].iter().take_while(|b|b.subject_key()==key) {
            let (bound,role,grant_id)=(&entry.scope,&entry.role,entry.id);
            let inside_account = workspace.kind == "account" && g.account_of(bound) == Some(scope);
            let remove = bound == scope || inside_account && match mode {
                MembershipExit::AccountTree => true,
                MembershipExit::Exact => {
                    // A child with an independent project membership keeps its grant.
                    !g.members.get(subject).is_some_and(|members| {
                        g.ancestry(bound).into_iter()
                            .any(|ancestor| ancestor != scope && members.contains_key(ancestor))
                    })
                }
            };
            if !remove {
                continue;
            }
            if out.len() == MAX_EXIT_BINDINGS {
                return Err(Fault(StatusCode::UNPROCESSABLE_ENTITY, "受限授权过多，请先分批撤销"));
            }
            out.push(RemovedBinding {
                grant_id,
                scope: bound,
                role,
                target_kind: entry.target_kind,
                resources: self.resources.get(&grant_id).ok_or_else(|| {
                    Fault(StatusCode::SERVICE_UNAVAILABLE, "受限授权快照不完整")
                })?,
            });
        }
        Ok(out)
    }

    fn subjects<'a>(
        g: &'a Graph,
        user: &'a str,
    ) -> impl Iterator<Item = (&'static str, &'a str)> + 'a {
        let groups = g
            .user_groups
            .get(user)
            .into_iter()
            .flatten()
            .filter(move |group| {
                g.groups
                    .get(*group)
                    .is_some_and(|entry| g.tenant_binding_recipient(user, &entry.owner))
            })
            .map(|group| ("group", group.as_str()));
        std::iter::once(("user", user)).chain(groups)
    }

    // Seek only the current principals' bindings in the picker key range.
    // This is a candidate index, never proof of membership or visibility.
    pub(super) fn project_candidates<'a>(
        &'a self,
        g: &Graph,
        user: &str,
        projects: &[&Scope],
        target_kind: TargetKind,
    ) -> BTreeSet<&'a str> {
        let mut ids = BTreeSet::new();
        let Some(lo) = projects.iter().map(|p| p.id.as_str()).min() else {
            return ids;
        };
        let hi = projects.iter().map(|p| p.id.as_str()).max().unwrap_or(lo);
        for (kind, subject) in Self::subjects(g, user) {
            let start = self.bindings.partition_point(|b|b.scope_key()<(kind,subject,lo));
            for binding in &self.bindings[start..] {
                if binding.subject_key()!=(kind,subject)||binding.scope.as_str()>hi {
                    break;
                }
                if binding.target_kind==target_kind {
                    ids.insert(binding.scope.as_str());
                }
            }
        }
        ids
    }
    pub(super) fn grants<'a>(
        &'a self,
        g: &'a Graph,
        user: &'a str,
        project: &'a str,
        target_kind: TargetKind,
    ) -> impl Iterator<Item = (&'a str, &'a [u128])> + 'a {
        let eligible = self.has_kind(target_kind) && g.tenant_binding_recipient(user, project);
        Self::subjects(g, user)
            .take_while(move |_| eligible)
            .flat_map(move |(kind, subject)| {
                let prefix=(kind,subject,project,target_kind);
                let start=self.bindings.partition_point(|b|b.target_key()<prefix);
                self.bindings[start..].iter().take_while(move |b|b.target_key()==prefix)
                    .map(|b|(b.role.as_str(),self.resources[&b.id].as_slice()))
            })
    }
    fn matches<'a>(
        &'a self,
        g: &'a Graph,
        user: &'a str,
        project: &'a str,
        target_kind: TargetKind,
        resource: u128,
    ) -> BTreeSet<&'a str> {
        self.grants(g, user, project,target_kind)
            .filter_map(|(r, ids)| ids.binary_search(&resource).is_ok().then_some(r))
            .collect()
    }
    fn header(
        &mut self,
        key: u128,
        (kind, subject): (String, String),
        scope: String,
        role: String,
        target_kind: TargetKind,
    ) -> Result<(), String> {
        if self.resources.insert(key, Vec::new()).is_some() {
            return Err("duplicate limited grant id".into());
        }
        self.kinds.insert(target_kind);
        self.bindings.push(Binding{subject_kind:kind,subject,scope,target_kind,role,id:key});
        Ok(())
    }
    fn resource(&mut self, key: u128, id: u128) -> Result<(), String> {
        let resources = self
            .resources
            .get_mut(&key)
            .ok_or("orphan limited grant resource")?;
        if resources.len() >= MAX_RESOURCES || resources.last().is_some_and(|last| *last >= id) {
            return Err("invalid limited resource order, duplicate or capacity exceeded".into());
        }
        resources.push(id);
        Ok(())
    }
    fn finish(mut self) -> Result<Self, String> {
        // Flat index for point and prefix searches without a tree per principal.
        self.bindings.sort_unstable_by(|a,b|a.order_key().cmp(&b.order_key()));
        if self.bindings.windows(2).any(|w|w[0].order_key()==w[1].order_key()) {
            return Err("duplicate limited binding".into());
        }
        if self.resources.values().any(Vec::is_empty) {
            return Err("empty limited grant".into());
        }
        Ok(self)
    }
}

/// Persist the exact authorized cleanup. Call after inserting the parent
/// audit event, inside the transaction that removes membership and publishes
/// the replacement graph. The audit intentionally survives binding deletion.
pub(super) fn persist_member_exit(
    db: &Db, g: &Graph, subject: &str, rows: &[RemovedBinding<'_>],
) -> R<()> {
    if rows.is_empty() {
        return Ok(());
    }
    if revision(db, true)? != g.revision {
        return Err(conflict());
    }
    let next = g.revision.checked_add(1).ok_or_else(conflict)?;
    for row in rows {
        let owner = g.scopes.get(row.scope).and_then(|s| s.public_id.as_deref())
            .ok_or_else(conflict)?;
        persist_revocation(db,next,"user",subject,owner,row)?;
    }
    Ok(())
}

/// Lock one exact binding and compare the full previous resource set.
pub(super) fn lock_binding_resources(
    db:&Db, kind:&str, subject:&str, owner:&str, row:&RemovedBinding<'_>,
) -> R<Vec<String>> {
    let (qid, qsubject, qscope, qowner, qrole) =
        (bin(&format!("{:032x}",row.grant_id)), bin(subject), bin(row.scope), bin(owner), bin(row.role));
    let qkind=bin(kind);
    let stored = db.one(&format!(
        "SELECT service,resource_type,mode FROM scoped_limited_grant WHERE grant_id={qid}
        AND subject_kind={qkind} AND subject_id={qsubject} AND scope_id={qscope}
        AND owner_id={qowner} AND role_id={qrole} FOR UPDATE"
    ))?.ok_or_else(conflict)?;
    let (service,resource_type)=row.target_kind.wire();
    if stored.len()!=3 || stored[0]!=service.as_bytes() || stored[1]!=resource_type.as_bytes() || stored[2]!=b"include" {
        return Err(conflict());
    }
    let ids: Vec<String> = row.resources.iter().map(|n| format!("{n:032x}")).collect();
    {
        let mut found = db.rows(&format!(
            "SELECT resource_id FROM scoped_limited_grant_resource
            WHERE grant_id={qid} ORDER BY resource_id FOR UPDATE"
        ))?;
        for id in &ids {
            if !found.next()?.is_some_and(|values| values.len()==1 && values[0]==id.as_bytes()) {
                return Err(conflict());
            }
        }
        if found.next()?.is_some() {
            return Err(conflict());
        }
    }
    Ok(ids)
}

/// The caller holds the revision lock and has inserted the parent audit.
pub(super) fn persist_revocation(
    db:&Db, next:u64, kind:&str, subject:&str, owner:&str, row:&RemovedBinding<'_>,
) -> R<()> {
    let ids=lock_binding_resources(db,kind,subject,owner,row)?;
    let (qid,qsubject,qscope,qowner,qrole,qkind)=(bin(&format!("{:032x}",row.grant_id)),
        bin(subject),bin(row.scope),bin(owner),bin(row.role),bin(kind));
    let (service,resource_type)=row.target_kind.wire();
    let resources = bin(serde_json::to_string(&ids).map_err(|_| conflict())?);
    let service = bin(service);
    let resource_type = bin(resource_type);
    db.exec(&format!(
        "INSERT INTO scoped_limited_grant_audit
        (revision,grant_id,scope_id,owner_id,subject_kind,subject_id,role_id,service,resource_type,mode,removed_resources)
        VALUES ({next},{qid},{qscope},{qowner},{qkind},{qsubject},{qrole},{service},{resource_type},'include',CONVERT({resources} USING utf8mb4))"
    ))?;
    db.exec(&format!("DELETE FROM scoped_limited_grant WHERE grant_id={qid}"))?;
    Ok(())
}

fn header(g: &Graph, index: &mut Index, row: [String; 9]) -> Result<(), String> {
    let [key, kind, subject, scope, role, owner, service, resource, mode]: [String; 9] = row;
    let principal = (kind, subject);
    let valid_subject = match principal.0.as_str() {
        "user" => g.users.contains_key(&principal.1) && g.workspace_member(&principal.1, &scope),
        "group" => g
            .groups
            .get(&principal.1)
            .is_some_and(|group| g.contains(&group.owner, &scope)),
        _ => false,
    };
    let target_kind=TargetKind::from_storage(&service,&resource)?;
    if mode != "include"
        || !valid_subject
        || !g
            .scopes
            .get(&scope)
            .is_some_and(|s| s.kind == "project" && s.public_id.as_ref() == Some(&owner))
        || !g
            .roles
            .get(&role)
            .is_some_and(|r| g.can_reference(r, &scope))
        || g.grants
            .get(&principal)
            .is_some_and(|rows| rows.binary_search(&(role.clone(), scope.clone())).is_ok())
    {
        return Err("invalid or conflicting limited grant".into());
    }
    index.header(id(&key)?, principal, scope, role,target_kind)
}

// Keep the two scans on the caller's revision snapshot. No nested query
// while streaming: the connection is occupied until the rows guard drops.
pub(super) fn load(db: &Db, g: &Graph) -> Result<Index, String> {
    let mut tables = 0;
    each(
        db,
        "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()
        AND table_name IN ('scoped_limited_grant','scoped_limited_grant_resource')",
        |_| {
            tables += 1;
            Ok(())
        },
    )?;
    let mut index = Index::default();
    match tables {
        0 => return Ok(index), // legacy installation
        2 => {}
        _ => return Err("incomplete limited grant schema".into()),
    }
    {
        let mut rows = db.streaming_rows(
            "SELECT grant_id,subject_kind,subject_id,scope_id,role_id,
            owner_id,service,resource_type,mode FROM scoped_limited_grant",
        )?;
        while let Some(fields) = rows.next_utf8::<9>()? {
            header(g, &mut index, fields)?;
        }
    }
    let mut rows = db.streaming_rows(
        "SELECT grant_id,resource_id FROM scoped_limited_grant_resource
        ORDER BY grant_id,resource_id",
    )?;
    while let Some([grant, resource]) = rows.next_utf8::<2>()? {
        index.resource(id(&grant)?, id(&resource)?)?;
    }
    index.finish()
}

pub(super) fn target_roles<'a>(
    g: &'a Graph,
    user: &'a str,
    scope: &'a Scope,
    target: &DnsTarget,
) -> R<BTreeSet<&'a str>> {
    if !g.limited.has_kind(TargetKind::DnsZone) {
        return Ok(BTreeSet::new());
    }
    let zone = match target {
        DnsTarget::Zone { id } => id,
        DnsTarget::Record { zone, .. } => zone,
        DnsTarget::ZoneName { .. } => return Ok(BTreeSet::new()),
    };
    Ok(g.limited.matches(
        g,
        user,
        &scope.id,
        TargetKind::DnsZone,
        id(zone).map_err(|_| bad("无效的域名 ID"))?,
    ))
}

pub(super) fn policy_sets<'g>(
    g: &'g Graph,
    actor: &str,
    base: &Resource,
    selection: Option<&ActiveRole>,
    extra: &BTreeSet<&str>,
) -> (Vec<&'g str>, Option<Vec<&'g str>>) {
    let policies = |selected: Option<&ActiveRole>| {
        let mut ids = g.resolve(actor, base, selected);
        for role in extra {
            if selected.is_some_and(|s| s.role != *role) {
                continue;
            }
            if let Some(entry) = g.roles.get(*role) {
                ids.extend(g.linked_policy_ids(entry));
            }
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let all = policies(None);
    let selected = selection.map(|s| policies(Some(s))).filter(|v| v != &all);
    (all, selected)
}

// All contexts here belong to ONE concrete target. Never reuse a workspace
// Allow from this call for another zone or a collection.
pub(super) fn evaluate_target(
    g: &Graph,
    actor: &str,
    requests: &[(&str, &Resource)],
    selection: Option<&ActiveRole>,
    extra: &BTreeSet<&str>,
) -> R<Vec<Decision>> {
    let base = requests.first().ok_or_else(forbidden)?.1;
    let (all, selected) = policy_sets(g, actor, base, selection, extra);
    let mut checks = Vec::new();
    let mut bases = String::new();
    for (action, resource) in requests {
        checks.push(attachment_input(g, actor, action, resource, &all));
        bases.push('a');
        if let Some(ids) = &selected {
            checks.push(attachment_input(g, actor, action, resource, ids));
            bases.push('s');
        }
    }
    let results = g.evaluate_logged(checks, g.decision_log(actor, selection, &bases))?;
    if results.len() != bases.len() {
        return Err(Fault(StatusCode::SERVICE_UNAVAILABLE, POLICY_UNAVAILABLE));
    }
    Ok(results
        .chunks(if selected.is_some() { 2 } else { 1 })
        .map(|pair| {
            if pair[0] == Decision::Allow {
                *pair.last().unwrap()
            } else {
                pair[0]
            }
        })
        .collect())
}

#[cfg(test)]
#[path="restricted_document_http_test.rs"]
mod restricted_document_http_test;

#[cfg(test)]
pub(super) fn dns_create_fixture()->Graph{tests::fixture_with_exit_actors(true)}

#[cfg(test)]
mod tests {
    use super::*;
    const PROJECT: &str = "a/demo/prod";
    const OWNER: &str = "1234567890123456";
    pub(super) fn fixture() -> Graph {
        fixture_with_exit_actors(false)
    }

    pub(super) fn fixture_with_exit_actors(exit_actors: bool) -> Graph {
        let mut wire:Wire=serde_json::from_value(json!({
            "revision":7,"registry":{"actions":{"dns:ListZones":{
                "resource_types":{"zone":"arn:acloud:dns::*:*"},"required_types":["zone"]
            }}},
            "scopes":{
                "system":{"id":"system","parent":"","name":"root","kind":"system","slug":"system"},
                "a/demo":{"id":"a/demo","parent":"system","name":"demo","kind":"account","slug":"demo","public_id":"123456789012"},
                (PROJECT):{"id":PROJECT,"parent":"a/demo","kind":"project","name":"prod","slug":"prod","public_id":OWNER}
            },
            "users":{"alice":false,"bob":false},"members":{"alice":{(PROJECT):false},"bob":{"a/demo":false}},
            "policies":{},"roles":{},"role_policies":{},"resources":{},
            "groups":{"dev":{"id":"dev","name":"dev","owner":PROJECT,"reusable":false}},
            "user_groups":{"alice":["dev"]},"grants":[]
        })).unwrap();
        register_dns_actions(&mut wire.registry).unwrap();
        default_roles::registry(&mut wire.registry).unwrap();
        wire.registry["actions"]["docs:Get"]=json!({
            "resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]
        });
        for (role,action,effect) in [
            ("document-reader","docs:Get","Allow"),
            ("document-deny","*","Deny"),
        ]{
            let entry=Entry{id:role.into(),name:role.into(),owner:PROJECT.into(),reusable:false};
            wire.roles.insert(role.into(),entry.clone());
            wire.role_policies.insert(role.into(),BTreeSet::from([role.into()]));
            wire.policies.insert(role.into(),(entry,json!({"Version":"2012-10-17","Statement":[
                {"Effect":effect,"Action":action,"Resource":"*"}
            ]}).to_string()));
        }
        let entry = Entry {
            id: "self-service".into(),
            name: "self-service".into(),
            owner: "system".into(),
            reusable: false,
        };
        wire.roles.insert(entry.id.clone(), entry.clone());
        wire.role_policies
            .insert(entry.id.clone(), BTreeSet::from([entry.id.clone()]));
        wire.policies.insert(entry.id.clone(),(entry,json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListOwnWorkspaces","Resource":"*"}]}).to_string()));
        for role in ["reader", "writer", "deny"] {
            let entry = Entry {
                id: role.into(),
                owner: PROJECT.into(),
                name: role.into(),
                reusable: false,
            };
            wire.roles.insert(role.into(), entry.clone());
            let action = if role == "reader" {
                "dns:ListZones"
            } else {
                "dns:*"
            };
            let effect = if role == "deny" { "Deny" } else { "Allow" };
            let doc=json!({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":action,"Resource":"*"}]}).to_string();
            wire.policies.insert(role.into(), (entry, doc));
            wire.role_policies
                .insert(role.into(), BTreeSet::from([role.into()]));
        }
        if exit_actors {
            let tenant = "a/demo";
            for (role, actions, effect) in [
                ("exit-operator", json!(["iam:RemoveAccountMember", "iam:RemoveMember", "iam:RevokeRole"]), "Allow"),
                ("exit-membership-only", json!(["iam:RemoveAccountMember", "iam:RemoveMember"]), "Allow"),
                ("exit-deny-revoke", json!("iam:RevokeRole"), "Deny"),
                ("grant-operator", json!(["iam:GrantRole","dns:ListZones"]), "Allow"),
                ("replace-operator", json!(["iam:GrantRole","iam:RevokeRole","dns:ListZones"]), "Allow"),
                ("expand-operator", json!(["iam:GrantRole","iam:RevokeRole"]), "Allow"),
            ] {
                let entry = Entry {id:role.into(), owner:tenant.into(), name:role.into(), reusable:true};
                wire.roles.insert(role.into(), entry.clone());
                wire.role_policies.insert(role.into(), BTreeSet::from([role.into()]));
                wire.policies.insert(role.into(), (entry, json!({"Version":"2012-10-17","Statement":[{
                    "Effect":effect,"Action":actions,"Resource":"*"
                }]}).to_string()));
                if effect == "Allow" {
                    wire.grants.push(Grant {
                        kind:"user".into(), subject:"bob".into(), role:role.into(), scope:tenant.into()
                    });
                }
            }
            wire.members.get_mut("alice").unwrap().insert(tenant.into(),false);
        }
        // Only the scoped compiler builds DNS child projections.
        let mut registry = wire.registry.clone();
        registry["revision"] = json!(wire.revision);
        let docs = wire
            .policies
            .iter()
            .map(|(id, (_, doc))| (id.clone(), doc.clone()))
            .collect();
        let mut graph = wire.compile().unwrap();
        graph.evaluator = Evaluator::Review(PolicySnapshot::load_scoped(registry, &docs).unwrap());
        graph
    }
    fn row(key: u128, kind: &str, subject: &str, role: &str) -> [String; 9] {
        [
            format!("{key:032x}"),
            kind.into(),
            subject.into(),
            PROJECT.into(),
            role.into(),
            OWNER.into(),
            "dns".into(),
            "zone".into(),
            "include".into(),
        ]
    }
    #[test]
    fn exit_cleanup_needs_current_policy_for_membership_and_every_revoke() {
        let mut g = fixture_with_exit_actors(true);
        let mut index = Index::default();
        header(&g, &mut index, row(1, "user", "alice", "reader")).unwrap();
        index.resource(1, 10).unwrap();
        g.limited = index.finish().unwrap();
        let check = |g: &Graph, role: Option<&str>, revision, mode| {
            let selected = role.map(|role| ActiveRole { account:"a/demo".into(), role:role.into() });
            let scope = if matches!(mode, MembershipExit::Exact) { PROJECT } else { "a/demo" };
            default_roles::authorize_restricted_member_exit(
                g, "bob", "alice", scope, selected.as_ref(), mode, revision,
            ).map(|rows| rows.into_iter().map(|row| row.grant_id).collect::<Vec<_>>())
                .map_err(|err| err.0)
        };
        for mode in [MembershipExit::Exact, MembershipExit::AccountTree] {
            assert_eq!(check(&g, None, g.revision, mode), Ok(vec![1]));
            assert_eq!(check(&g, Some("exit-membership-only"), g.revision, mode), Err(StatusCode::FORBIDDEN));
            assert_eq!(check(&g, None, g.revision - 1, mode), Err(StatusCode::CONFLICT));
        }
        g.grants.entry(("user".into(),"bob".into())).or_default()
            .push(("exit-deny-revoke".into(),"a/demo".into()));
        assert_eq!(check(&g, Some("exit-operator"), g.revision, MembershipExit::AccountTree),
            Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn member_exit_distinguishes_exact_account_tree_and_group_grants() {
        let mut g = fixture();
        let add_project = |g: &mut Graph, id: &str, parent: &str, number: &str| {
            let sample = g.scopes[PROJECT].clone();
            g.scopes.insert(id.into(), Scope {
                id: id.into(), parent: parent.into(), public_id: Some(number.into()), ..sample
            });
        };
        add_project(&mut g, "a/demo/other", "a/demo", "1234567890123457");
        g.scopes.insert("a/foreign".into(), Scope {
            id: "a/foreign".into(), name: "foreign".into(), slug: "foreign".into(),
            parent: "system".into(), kind: "account".into(),
            description: String::new(), public_id: Some("123456789013".into()),
        });
        add_project(&mut g, "a/foreign/prod", "a/foreign", "1234567890123458");
        g.members.get_mut("alice").unwrap().insert("a/demo".into(), false);
        g.members.get_mut("alice").unwrap().insert("a/foreign".into(), false);
        let mut index = Index::default();
        for (id, kind, subject, scope) in [
            (1, "user", "alice", PROJECT), (2, "user", "alice", "a/demo/other"),
            (3, "user", "alice", "a/foreign/prod"), (4, "group", "dev", PROJECT),
            (5, "user", "bob", PROJECT),
        ] {
            index.header(id, (kind.into(), subject.into()), scope.into(), "reader".into(), TargetKind::DnsZone).unwrap();
            index.resource(id, id * 10).unwrap();
        }
        let index = index.finish().unwrap();
        let ids = |scope, mode| {
            index.member_exit(&g, "alice", scope, mode).unwrap()
                .into_iter().map(|row| (row.grant_id, row.resources[0])).collect::<BTreeSet<_>>()
        };
        assert_eq!(ids(PROJECT, MembershipExit::Exact), BTreeSet::from([(1,10)]));
        assert_eq!(ids("a/demo", MembershipExit::Exact), BTreeSet::from([(2,20)]));
        assert_eq!(ids("a/demo", MembershipExit::AccountTree), BTreeSet::from([(1,10),(2,20)]));
        assert!(matches!(index.member_exit(&g, "alice", PROJECT, MembershipExit::AccountTree),
            Err(Fault(StatusCode::BAD_REQUEST, _))));
    }
    #[test]
    fn restricted_bindings_block_dependency_deletion_even_for_empty_groups() {
        let mut g = fixture();
        for role in g.roles.values_mut() {
            role.owner = "system".into();
            role.reusable = true;
        }
        for (policy, _) in g.policies.values_mut() {
            policy.owner = "system".into();
        }
        g.groups.get_mut("dev").unwrap().owner = "a/demo".into();
        g.user_groups.clear();
        g.members_by_group.clear();
        g.members.clear();
        assert!(!role_bound(&g, "reader"));
        assert!(!group_bound(&g, "dev"));
        assert!(!occupied_workspace(&g, PROJECT, None, None));
        let mut index = Index::default();
        header(&g, &mut index, row(1, "group", "dev", "reader")).unwrap();
        index.resource(1, 10).unwrap();
        g.limited = index.finish().unwrap();
        assert!(role_bound(&g, "reader"));
        assert!(group_bound(&g, "dev"));
        assert!(occupied_workspace(&g, PROJECT, None, None));
        assert!(!role_bound(&g, "writer"));
        assert!(!group_bound(&g, "dev-copy"));
        assert!(!g.limited.uses_scope("a/demo"));
        assert!(!g.limited.has_subject("user", "dev"));
    }
    #[test]
    fn invalid_or_conflicting_headers_abort_load() {
        let mut g = fixture();
        for (i, bad) in [
            (0, "ABC"),
            (1, "other"),
            (2, "unknown"),
            (3, "a/demo"),
            (4, "missing"),
            (5, "123456789012345679"),
            (6, "iam"),
            (7, "record"),
            (8, "all"),
        ] {
            let mut r = row(1, "user", "alice", "reader");
            r[i] = bad.into();
            assert!(header(&g, &mut Index::default(), r).is_err());
        }
        let mut x = Index::default();
        header(&g, &mut x, row(1, "user", "alice", "reader")).unwrap();
        header(&g, &mut x, row(2, "user", "alice", "reader")).unwrap();
        x.resource(1, 10).unwrap();
        x.resource(2, 11).unwrap();
        assert!(x.finish().is_err());
        g.grants.insert(
            ("user".into(), "alice".into()),
            vec![("reader".into(), PROJECT.into())],
        );
        assert!(header(&g, &mut Index::default(), row(3, "user", "alice", "reader")).is_err());
    }
    #[test]
    fn malformed_empty_duplicate_or_oversized_sets_never_become_all() {
        for bad in [
            "A",
            "",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag",
            "+0000000000000000000000000000000",
        ] {
            assert!(id(bad).is_err());
        }
        let new_index = || {
            let mut x = Index::default();
            header(&fixture(), &mut x, row(1, "user", "alice", "reader")).unwrap();
            x
        };
        assert!(new_index().finish().is_err());
        let mut x = new_index();
        assert!(x.resource(2, 1).is_err());
        x.resource(1, 0).unwrap();
        assert!(x.resource(1, 0).is_err());
        for n in 1..128 {
            x.resource(1, n).unwrap();
        }
        assert!(x.resource(1, 128).is_err());
    }
    #[test]
    fn restricted_roles_never_enter_unrestricted_resolution() {
        let mut g = fixture();
        let mut x = Index::default();
        header(&g, &mut x, row(1, "user", "alice", "reader")).unwrap();
        x.resource(1, 10).unwrap();
        header(&g, &mut x, row(2, "group", "dev", "writer")).unwrap();
        x.resource(2, 11).unwrap();
        g.limited = x.finish().unwrap();
        let resource = Resource {
            id: "other".into(),
            owner: PROJECT.into(),
            name: "other".into(),
            resource_type: "other".into(),
        };
        assert!(g.resolve("alice", &resource, None).is_empty());
        assert!(g.limited.contains("group", "dev", PROJECT, "writer"));
        assert!(!g.limited.contains("user", "alice", PROJECT, "writer"));
        assert!(!g.limited.contains("user", "alice", "a/demo", "reader"));
        assert!(checked_grant(&g, "alice", "user", "alice", "reader", PROJECT).is_err());
        assert!(checked_grant(&g, "alice", "user", "bob", "reader", PROJECT).is_ok());
    }
    #[test]
    fn same_numeric_id_isolated_by_product_with_real_policy_engine() {
        let mut g=fixture();
        let mut index=Index::default();
        for (key,subject_kind,subject,role,resource_kind,targets) in [
            (1,"user","alice","writer",TargetKind::DnsZone,vec![10]),
            (2,"user","alice","document-reader",TargetKind::DocsBucket,vec![10,12]),
            (3,"group","dev","document-deny",TargetKind::DocsBucket,vec![10]),
            // Reusing a role in a second product must not erase the typed binding.
            (4,"user","alice","writer",TargetKind::DocsBucket,vec![12]),
        ] {
            index.header(key,(subject_kind.into(),subject.into()),PROJECT.into(),role.into(),resource_kind).unwrap();
            for target in targets {index.resource(key,target).unwrap();}
        }
        g.limited=index.finish().unwrap();
        let dns_check=|g:&Graph,n:u128| {
            scoped_dns_target(g,"alice",&g.scopes[PROJECT],None,"dns:ListZones",
                &DnsTarget::Zone{id:format!("{n:032x}")}).ok().unwrap()
        };
        let docs_check=|g:&Graph,n:u128| {
            let resource=Resource{id:format!("arn:jaco:docs:::bucket/{n:032x}/report"),
                owner:PROJECT.into(),name:"report".into(),resource_type:"object".into()};
            let extra=g.limited.matches(g,"alice",PROJECT,TargetKind::DocsBucket,n);
            evaluate_target(g,"alice",&[("docs:Get",&resource)],None,&extra).ok().unwrap()[0]
        };
        assert_eq!(dns_check(&g,10),Decision::Allow);
        assert_eq!(docs_check(&g,10),Decision::ExplicitDeny);
        assert_eq!(dns_check(&g,12),Decision::ImplicitDeny);
        assert_eq!(docs_check(&g,12),Decision::Allow);
        assert_eq!(docs_check(&g,13),Decision::ImplicitDeny);
        assert!(g.limited.contains("user","alice",PROJECT,"document-reader"));
        assert_eq!(g.limited.member_exit(&g,"alice",PROJECT,MembershipExit::Exact).ok().unwrap().len(),3);
        g.user_groups.remove("alice");
        assert_eq!(docs_check(&g,10),Decision::Allow);
        assert_eq!(dns_check(&g,10),Decision::Allow);
        let mut docs_only=Index::default();
        docs_only.header(8,("user".into(),"alice".into()),PROJECT.into(),"document-reader".into(),
            TargetKind::DocsBucket).unwrap();
        docs_only.resource(8,10).unwrap();
        g.limited=docs_only.finish().unwrap();
        let projects=[&g.scopes[PROJECT]];
        assert!(g.limited.project_candidates(&g,"alice",&projects,TargetKind::DnsZone).is_empty());
        assert!(g.limited.project_candidates(&g,"alice",&projects,TargetKind::DocsBucket).contains(PROJECT));
        // The test adapter must not activate storage on deployed IAM servers.
        assert!(TargetKind::from_storage("docs","bucket").is_err());
    }
    #[test]
    fn group_removal_and_account_suspension_remove_effective_sources() {
        let mut g = fixture();
        let mut x = Index::default();
        header(&g, &mut x, row(1, "user", "alice", "reader")).unwrap();
        header(&g, &mut x, row(2, "group", "dev", "writer")).unwrap();
        for zone in [10, 11] {
            x.resource(1, zone).unwrap();
        }
        x.resource(2, 11).unwrap();
        g.limited = x.finish().unwrap();
        let roles = |g: &Graph, zone: u128| {
            g.limited
                .matches(g, "alice", PROJECT, TargetKind::DnsZone, zone)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(roles(&g, 10), ["reader"]);
        assert_eq!(roles(&g, 11), ["reader", "writer"]);
        assert!(roles(&g, 12).is_empty());
        assert!(g.limited.matches(&g, "bob", PROJECT, TargetKind::DnsZone, 11).is_empty());
        g.user_groups.remove("alice");
        assert_eq!(roles(&g, 11), ["reader"]);
        g.disabled_accounts
            .insert("alice".into(), BTreeSet::from(["a/demo".into()]));
        assert!(roles(&g, 11).is_empty());
    }
    #[test]
    fn target_uses_parent_zone_and_preserves_denies_and_active_role() {
        let mut g = fixture();
        let mut x = Index::default();
        for (n, role) in [(1, "reader"), (2, "writer"), (3, "deny")] {
            header(&g, &mut x, row(n, "user", "alice", role)).unwrap();
        }
        for (grant, zone) in [(1, 10), (1, 11), (2, 11), (2, 12), (3, 12)] {
            x.resource(grant, zone).unwrap();
        }
        g.limited = x.finish().unwrap();
        let check = |action: &str, target: DnsTarget, role: Option<&str>| {
            let active = role.map(|id| ActiveRole {
                account: "a/demo".into(),
                role: id.into(),
            });
            scoped_dns_target(
                &g,
                "alice",
                &g.scopes[PROJECT],
                active.as_ref(),
                action,
                &target,
            )
            .ok()
            .unwrap()
        };
        let zone = |n: u128| DnsTarget::Zone {
            id: format!("{n:032x}"),
        };
        let record = |n: u128| DnsTarget::Record {
            zone: format!("{n:032x}"),
            id: format!("{:032x}", 11),
        };
        assert_eq!(check("dns:ListZones", zone(10), None), Decision::Allow);
        assert_ne!(check("dns:UpdateRecord", record(10), None), Decision::Allow);
        assert_eq!(check("dns:UpdateRecord", record(11), None), Decision::Allow);
        assert_ne!(
            check("dns:UpdateRecord", record(11), Some("reader")),
            Decision::Allow
        );
        assert_eq!(
            check("dns:UpdateRecord", record(12), Some("writer")),
            Decision::ExplicitDeny
        );
        assert_ne!(
            check(
                "dns:CreateZone",
                DnsTarget::ZoneName {
                    name: "new.example".into()
                },
                None
            ),
            Decision::Allow
        );
    }
    fn list(g: &Graph, role: Option<&str>, record_parent: Option<u128>, v2: bool) -> R<Value> {
        let target = record_parent.map(|id| json!({"kind":"zone","id":format!("{id:032x}")}));
        let action = if target.is_some() {
            "dns:ListRecords"
        } else {
            "dns:ListZones"
        };
        let protocol = if v2 {
            "dns-collection-v2"
        } else {
            "dns-target-v1"
        };
        let q = serde_json::from_value(json!({"protocol":protocol,"scope":PROJECT,
            "action":action,"role":role,"target":target,"collection":true}))
        .unwrap();
        dns_check(g, "alice", q)
    }

    #[test]
    fn grant_targets_require_every_zone_visible_before_ownership_review() {
        let mut g = fixture();
        let mut x = Index::default();
        header(&g, &mut x, row(1, "user", "alice", "reader")).unwrap();
        header(&g, &mut x, row(2, "group", "dev", "writer")).unwrap();
        header(&g, &mut x, row(3, "user", "alice", "deny")).unwrap();
        for (grant, zone) in [(1, 10), (2, 11), (2, 12), (3, 12)] {
            x.resource(grant, zone).unwrap();
        }
        g.limited = x.finish().unwrap();
        let check = |g: &Graph, role: Option<&str>, zones: &[u128]| {
            let active = role.map(|role| ActiveRole {
                account: "a/demo".into(),
                role: role.into(),
            });
            let ids: Vec<_> = zones.iter().map(|id| format!("{id:032x}")).collect();
            dns_scope_plan::require_grant_target_visibility(
                g, "alice", &g.scopes[PROJECT], active.as_ref(), &ids
            ).err().map(|fault| fault.0)
        };
        assert_eq!(check(&g, None, &[11, 10]), None);
        assert_eq!(check(&g, None, &[10, 12]), Some(StatusCode::FORBIDDEN));
        assert_eq!(check(&g, None, &[10, 13]), Some(StatusCode::FORBIDDEN));
        assert_eq!(check(&g, Some("reader"), &[10, 11]), Some(StatusCode::FORBIDDEN));
        assert_eq!(check(&g, Some("writer"), &[12]), Some(StatusCode::FORBIDDEN));
        assert_eq!(check(&g, None, &[]), Some(StatusCode::BAD_REQUEST));
        g.user_groups.remove("alice");
        assert_eq!(check(&g, None, &[10, 11]), Some(StatusCode::FORBIDDEN));
        assert_eq!(check(&g, None, &[10]), None);
    }

    #[test]
    fn collection_matches_individual_decisions_across_group_role_deny_and_revoke() {
        let mut g = fixture();
        let mut x = Index::default();
        header(&g, &mut x, row(1, "user", "alice", "reader")).unwrap();
        header(&g, &mut x, row(2, "group", "dev", "writer")).unwrap();
        header(&g, &mut x, row(3, "user", "alice", "deny")).unwrap();
        for (grant, zone) in [(1, 10), (1, 11), (2, 11), (2, 12), (2, 13), (3, 13)] {
            x.resource(grant, zone).unwrap();
        }
        g.limited = x.finish().unwrap();
        assert!(list(&g, None, None, false).is_err());
        for role in [None, Some("reader"), Some("writer")] {
            let plan = list(&g, role, None, true).map_err(|e| e.1).unwrap();
            assert_eq!(plan["allowed"]["kind"], "only");
            let active = role.map(|s| ActiveRole {
                account: "a/demo".into(),
                role: s.into(),
            });
            for n in 9..15 {
                let id = format!("{n:032x}");
                let visible = plan["allowed"]["ids"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(id));
                let single = scoped_dns_target(
                    &g,
                    "alice",
                    &g.scopes[PROJECT],
                    active.as_ref(),
                    "dns:ListZones",
                    &DnsTarget::Zone { id },
                );
                assert_eq!(
                    visible,
                    single.ok() == Some(Decision::Allow),
                    "{role:?} {n}"
                );
            }
        }
        assert!(list(&g, None, Some(10), true).is_err());
        list(&g, None, Some(11), true).map_err(|e| e.1).unwrap();
        assert!(list(&g, None, Some(13), true).is_err());
        g.user_groups.remove("alice");
        assert!(list(&g, None, Some(11), true).is_err());
        assert_eq!(
            list(&g, None, None, true).ok().unwrap()["allowed"]["ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn unrestricted_grant_keeps_new_zones_but_respects_local_denies() {
        let mut g = fixture();
        g.grants.insert(
            ("user".into(), "alice".into()),
            vec![("reader".into(), PROJECT.into())],
        );
        let legacy = list(&g, None, None, false).map_err(|e| e.1).unwrap();
        assert!(legacy.get("allowed").is_none());
        let mut x = Index::default();
        header(&g, &mut x, row(1, "group", "dev", "deny")).unwrap();
        x.resource(1, 10).unwrap();
        g.limited = x.finish().unwrap();
        let plan = list(&g, Some("reader"), None, true)
            .map_err(|e| e.1)
            .unwrap();
        assert_eq!(plan["allowed"]["kind"], "all");
        assert_eq!(
            plan["denied"],
            json!({"kind":"finite","ids":[format!("{:032x}",10)]})
        );
    }
    #[test]
    fn sparse_batches_preserve_all_ids_or_refuse_overflow() {
        let mut g = fixture();
        let mut x = Index::default();
        for n in 0..9u128 {
            let name = format!("group-{n}");
            let mut group = g.groups["dev"].clone();
            group.id = name.clone();
            g.groups.insert(name.clone(), group);
            g.user_groups.get_mut("alice").unwrap().insert(name.clone());
            header(&g, &mut x, row(n, "group", &name, "reader")).unwrap();
            for i in 0..128 {
                x.resource(n, n * 128 + i).unwrap();
            }
        }
        g.limited = x.finish().unwrap();
        assert!(matches!(
            list(&g, None, None, true),
            Err(Fault(StatusCode::UNPROCESSABLE_ENTITY, _))
        ));
        g.user_groups.get_mut("alice").unwrap().remove("group-8");
        let plan = list(&g, None, None, true).map_err(|e| e.1).unwrap();
        assert_eq!(plan["allowed"]["ids"].as_array().unwrap().len(), 1024);
    }
    fn nav_fixture() -> Graph {
        let mut g = fixture();
        g.scopes.get_mut(PROJECT).unwrap().name = "confidential".into();
        let mut bindings = Index::default();
        for (key, kind, name, role, zone) in [
            (1, "user", "alice", "reader", 11),
            (2, "group", "dev", "writer", 12),
        ] {
            header(&g, &mut bindings, row(key, kind, name, role)).unwrap();
            bindings.resource(key, zone).unwrap();
        }
        g.limited = bindings.finish().unwrap();
        g.catalog_index = catalog_page::Index::build(&g.scopes, &g.roles, &g.policies, &g.groups);
        g
    }
    fn directory(g: &Graph, scope: Option<&str>, role: Option<&str>, request: Value) -> Value {
        dns_management_page::read(
            g,
            "alice",
            scope,
            role.map(str::to_owned),
            serde_json::from_value(request).unwrap(),
        )
        .map_err(|e| e.1)
        .unwrap()
    }
    #[test]
    fn dns_navigation_keeps_iam_metadata_separate() {
        let mut g = nav_fixture();
        for (scope, role) in [
            (Some(PROJECT), None),
            (Some(PROJECT), Some("writer")),
            (Some("a/demo"), Some("reader")),
            (None, None),
        ] {
            let v = directory(&g, scope, role, json!({"mode":"profile"}));
            assert_eq!(v["current"]["id"], PROJECT);
            assert_eq!(v["current"]["name"], "prod");
            assert!(v["current"]["public_id"].is_null());
        }
        let projects = |q: &str| {
            directory(
                &g,
                Some(PROJECT),
                Some("reader"),
                json!({"mode":"options","limit":10,"kind":"projects","q":q}),
            )
        };
        assert_eq!(projects("prod")["items"][0]["id"], PROJECT);
        assert_eq!(projects("confidential")["items"], json!([]));
        assert_eq!(projects(OWNER)["items"], json!([]));
        let accounts = directory(
            &g,
            None,
            None,
            json!({"mode":"options","limit":10,"kind":"accounts"}),
        );
        assert_eq!(accounts["items"][0]["id"], "a/demo");
        assert!(accounts["items"][0]["public_id"].is_null());
        assert!(
            !dns_navigation_allowed(&g, "alice", &g.scopes["a/demo"], None)
                .map_err(|e| e.1)
                .unwrap()
        );
        g.user_groups.remove("alice");
        assert!(
            directory(&g, Some(PROJECT), Some("writer"), json!({"mode":"profile"}))["current"]
                .is_null()
        );
        g.disabled_accounts
            .insert("alice".into(), BTreeSet::from(["a/demo".into()]));
        assert!(directory(&g, Some(PROJECT), None, json!({"mode":"profile"}))["current"].is_null());
    }
    #[test]
    fn dns_picker_requires_self_permission_and_merges_bindings() {
        let mut g = nav_fixture();
        let page = |g: &Graph, cursor: Option<&str>| {
            let query = serde_json::from_value(json!({"account":"a/demo","scope":PROJECT,
                "product":"dns","limit":1,"selected_role":"writer","cursor":cursor}))
            .unwrap();
            workspace_roles::page(g, "alice", &query)
        };
        assert!(matches!(
            page(&g, None),
            Err(Fault(StatusCode::FORBIDDEN, _))
        ));
        g.grants.insert(
            ("user".into(), "alice".into()),
            vec![("self-service".into(), "system".into())],
        );
        let first = page(&g, None).map_err(|e| e.1).unwrap();
        assert_eq!(first["items"], json!([{"id":"reader","name":"reader"}]));
        assert_eq!(first["selected_role"]["id"], "writer");
        let second = page(&g, Some(first["next_cursor"].as_str().unwrap()))
            .map_err(|e| e.1)
            .unwrap();
        assert_eq!(
            second["items"],
            json!([{"id":"self-service","name":"self-service"}])
        );
        let third = page(&g, Some(second["next_cursor"].as_str().unwrap()))
            .map_err(|e| e.1)
            .unwrap();
        assert_eq!(third["items"], json!([{"id":"writer","name":"writer"}]));
        assert!(third["next_cursor"].is_null());
        assert!(!g.account_roles("alice", "a/demo").contains_key("reader"));
        g.user_groups.remove("alice");
        let updated = page(&g, None).map_err(|e| e.1).unwrap();
        assert!(updated["selected_role"].is_null());
        let last = page(&g, Some(updated["next_cursor"].as_str().unwrap()))
            .map_err(|e| e.1)
            .unwrap();
        assert!(last["next_cursor"].is_null());
    }
    #[test]
    fn restricted_navigation_isolated_by_project_even_with_same_zone_id() {
        let mut g = nav_fixture();
        let other = "a/demo/other";
        let mut scope = g.scopes[PROJECT].clone();
        scope.id = other.into();
        scope.public_id = Some("1234567890123457".into());
        g.scopes.insert(other.into(), scope);
        g.members
            .get_mut("alice")
            .unwrap()
            .insert(other.into(), false);
        let mut bindings = Index::default();
        for (k, role, p) in [
            (1, "reader", PROJECT),
            (2, "deny", PROJECT),
            (3, "reader", other),
        ] {
            let entry = g.roles.get_mut(role).unwrap();
            entry.owner = "a/demo".into();
            entry.reusable = true;
            g.policies.get_mut(role).unwrap().0.owner = "a/demo".into();
            let mut r = row(k, "user", "alice", role);
            r[3] = p.into();
            r[5] = g.scopes[p].public_id.clone().unwrap();
            header(&g, &mut bindings, r).unwrap();
            bindings.resource(k, 11).unwrap();
        }
        g.limited = bindings.finish().unwrap();
        let visible = dns_scope_plan::navigation(&g, "alice", None, g.scopes.values())
            .map_err(|e| e.1)
            .unwrap();
        assert_eq!(visible, BTreeSet::from([other]));
        assert!(
            directory(&g, Some(PROJECT), Some("reader"), json!({"mode":"profile"}))["current"]
                .is_null()
        );
    }
    #[test]
    fn navigation_probes_visible_zones_across_multiple_windows() {
        let mut g = fixture();
        let mut bindings = Index::default();
        for role in ["reader", "deny"] {
            let entry = g.roles.get_mut(role).unwrap();
            entry.owner = "a/demo".into();
            entry.reusable = true;
            g.policies.get_mut(role).unwrap().0.owner = "a/demo".into();
        }
        for n in 0..130u128 {
            let mut scope = g.scopes[PROJECT].clone();
            scope.id = format!("a/demo/project-{n:03}");
            scope.public_id = Some(format!("{}", 1234567890124000 + n));
            g.members
                .get_mut("alice")
                .unwrap()
                .insert(scope.id.clone(), false);
            g.scopes.insert(scope.id.clone(), scope.clone());
            for (key, role, count) in [
                (2 * n, "reader", 128),
                (
                    2 * n + 1,
                    "deny",
                    if n == 129 {
                        128
                    } else if n == 64 {
                        127
                    } else {
                        1
                    },
                ),
            ] {
                let mut r = row(key, "user", "alice", role);
                r[3] = scope.id.clone();
                r[5] = scope.public_id.clone().unwrap();
                header(&g, &mut bindings, r).unwrap();
                for id in 0..count {
                    bindings.resource(key, id).unwrap();
                }
            }
        }
        g.limited = bindings.finish().unwrap();
        let visible = dns_scope_plan::navigation(&g, "alice", None, g.scopes.values())
            .map_err(|e| e.1)
            .unwrap();
        assert_eq!(visible.len(), 129);
        assert!(visible.contains("a/demo/project-064"));
        assert!(!visible.contains("a/demo/project-129"));
        let projects = [
            &g.scopes["a/demo/project-063"],
            &g.scopes["a/demo/project-064"],
        ];
        assert_eq!(
            g.limited.project_candidates(&g, "alice", &projects, TargetKind::DnsZone).len(),
            2
        );
        assert!(g
            .limited
            .project_candidates(&g, "bob", &projects, TargetKind::DnsZone)
            .is_empty());
    }
    #[test]
    fn legacy_grant_cannot_silently_accept_a_resource_filter() {
        let change = json!({"kind":"grant","subject_kind":"user","subject":"alice","role":"reader","scope":PROJECT});
        assert!(serde_json::from_value::<Change>(change.clone()).is_ok());
        let mut filtered = change;
        filtered["data_scope"] =
            json!({"mode":"include","ids":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]});
        assert!(serde_json::from_value::<Change>(filtered).is_err());
    }
}

// Only use an isolated MySQL instance initialized with the IAM DDL. All
// fixture tables shadow the real tables and disappear with the connection.
#[cfg(test)]
#[test]
#[ignore = "requires an isolated MySQL 8.4 database with the IAM schema"]
fn mysql_streaming_scope_roundtrip() -> Result<(), String> {
    let db = Db::open(&Config::load()?)?;
    let graph = tests::fixture();
    for table in ["scoped_limited_grant", "scoped_limited_grant_resource"] {
        db.exec(&format!(
            "CREATE TEMPORARY TABLE template_{table} LIKE {table}"
        ))?;
        db.exec(&format!(
            "CREATE TEMPORARY TABLE {table} LIKE template_{table}"
        ))?;
    }
    assert!(load(&db, &graph)?.is_empty());
    db.exec("INSERT INTO scoped_limited_grant VALUES
        ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','user','alice','reader','a/demo/prod','1234567890123456','dns','zone','include')")?;
    assert!(load(&db, &graph).is_err());
    let values = (0..128)
        .rev()
        .map(|i| format!("('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','{i:032x}')"))
        .collect::<Vec<_>>();
    db.exec(&format!(
        "INSERT INTO scoped_limited_grant_resource VALUES {}",
        values.join(",")
    ))?;
    let x = db.read_only(|| load(&db, &graph))?;
    assert!(x.contains("user", "alice", "a/demo/prod", "reader"));
    assert_eq!(
        x.resources[&id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")?],
        (0..128).collect::<Vec<_>>()
    );
    db.exec("INSERT INTO scoped_limited_grant_resource VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','ffffffffffffffffffffffffffffffff')")?;
    assert!(load(&db, &graph).is_err());
    db.exec("DELETE FROM scoped_limited_grant_resource")?;
    db.exec("DELETE FROM scoped_limited_grant")?;
    assert!(load(&db, &graph)?.is_empty());
    Ok(())
}

// Run only on an empty loopback IAM database on a disposable test server.
// Keep the production foreign keys and actual InnoDB tables.
#[cfg(test)]
#[test]
#[ignore = "requires freshly initialized, isolated MySQL 8.4 IAM DDL"]
fn mysql_member_exit_audit_atomic() -> Result<(), String> {
    if std::env::var("ACLOUD_TEST_ISOLATED_MYSQL").as_deref()!=Ok("1")
        || std::env::var("POLICY_MYSQL_HOST").as_deref()!=Ok("127.0.0.1")
        || std::env::var("POLICY_MYSQL_DB").as_deref()!=Ok("acloud-iam")
        || std::env::var_os("POLICY_MYSQL_SOCKET").is_some() {
        return Err("use a disposable loopback IAM test database".into());
    }
    let db = Db::open(&Config::load()?)?;
    if db.one("SELECT id FROM scoped_scope LIMIT 1")?.is_some()
        || db.one("SELECT id FROM scoped_revision LIMIT 1")?.is_some()
    {
        return Err("test requires a fresh schema with no prior IAM data".into());
    }
    let mut g = tests::fixture();
    db.committed(|| -> Result<(),String> {
        db.exec("INSERT INTO scoped_revision VALUES (1,7)")?;
        db.exec("INSERT INTO scoped_scope VALUES
        ('system',NULL,'system','system','System'),('a/demo','system','account','demo','Demo'),
        ('a/demo/prod','a/demo','project','prod','Prod')")?;
        db.exec("INSERT INTO scoped_role VALUES ('reader','a/demo/prod','Reader',0)")?;
        db.exec("INSERT INTO scoped_limited_grant VALUES
        ('00000000000000000000000000000001','user','alice','reader','a/demo/prod','1234567890123456','dns','zone','include')")?;
        db.exec("INSERT INTO scoped_limited_grant_resource VALUES
        ('00000000000000000000000000000001','0000000000000000000000000000000a')")?;
        Ok(())
    })?;
    g.limited = load(&db, &g)?;
    let plan = g.limited.member_exit(&g,"alice","a/demo/prod", MembershipExit::Exact)
        .map_err(|fault| fault.1.to_string())?;
    assert_eq!(plan.len(),1);
    let add_audit = ||db.exec("INSERT INTO scoped_audit (revision,actor,operation,target)
        VALUES (8,'bob','remove_member','a/demo/prod:alice')");
    let save = ||persist_member_exit(&db,&g,"alice",&plan).map_err(|fault|fault.1.to_string());
    for (target_kind,resources) in [
        (TargetKind::DocsBucket,plan[0].resources),
        (TargetKind::DnsZone,&[11][..]),
    ]{
        let refused = db.committed(|| -> R<()> {
            add_audit()?;
            let wrong = RemovedBinding {
                grant_id: plan[0].grant_id, scope: plan[0].scope, role: plan[0].role,
                target_kind, resources
            };
            persist_member_exit(&db, &g, "alice", &[wrong])
        });
        assert!(matches!(refused, Err(Fault(StatusCode::CONFLICT, _))));
    }
    let rolled_back = db.committed(|| -> Result<(),String> {
        add_audit()?; save()?;
        assert!(db.one("SELECT grant_id FROM scoped_limited_grant LIMIT 1")?.is_none());
        assert!(db.one("SELECT resource_id FROM scoped_limited_grant_resource LIMIT 1")?.is_none());
        assert!(db.one("SELECT revision FROM scoped_limited_grant_audit LIMIT 1")?.is_some());
        Err("simulate error before commit".into())
    });
    assert_eq!(rolled_back.unwrap_err(), "simulate error before commit");
    assert!(db.one("SELECT grant_id FROM scoped_limited_grant LIMIT 1")?.is_some());
    assert!(db.one("SELECT resource_id FROM scoped_limited_grant_resource LIMIT 1")?.is_some());
    assert!(db.one("SELECT revision FROM scoped_audit LIMIT 1")?.is_none());
    assert!(db.one("SELECT revision FROM scoped_limited_grant_audit LIMIT 1")?.is_none());
    db.committed(|| -> Result<(),String> {
        add_audit()?; save()?;
        db.exec("UPDATE scoped_revision SET revision=8 WHERE id=1")
    })?;
    assert!(db.one("SELECT grant_id FROM scoped_limited_grant LIMIT 1")?.is_none());
    assert!(db.one("SELECT resource_id FROM scoped_limited_grant_resource LIMIT 1")?.is_none());
    let row = db.one("SELECT revision,owner_id,JSON_UNQUOTE(JSON_EXTRACT(removed_resources,'$[0]'))
        FROM scoped_limited_grant_audit WHERE subject_id='alice'")?.ok_or("missing audit")?;
    assert_eq!(row, [b"8".to_vec(), b"1234567890123456".to_vec(), b"0000000000000000000000000000000a".to_vec()]);
    assert_eq!(revision(&db,false)?, 8);
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "capacity probe: 100k bindings, one million DNS zone links"]
fn million_zone_links() {
    let started = std::time::Instant::now();
    let mut index = Index::default();
    for n in (0..100_000u128).rev() {
        index
            .header(
                n,
                ("user".into(), format!("user-{n}")),
                "a/demo/prod".into(),
                "reader".into(),
                TargetKind::DnsZone,
            )
            .unwrap();
        for i in 0..10 {
            index.resource(n, n * 10 + i).unwrap();
        }
    }
    let index = index.finish().unwrap();
    let built = started.elapsed();
    for n in 0..100_000u128 {
        assert!(index.contains("user", &format!("user-{n}"), "a/demo/prod", "reader"));
        assert!(index.resources[&n].binary_search(&(n * 10 + 9)).is_ok());
        assert!(index.resources[&n].binary_search(&(n * 10 + 10)).is_err());
    }
    eprintln!("build={built:?}, verify={:?}", started.elapsed() - built);
}
