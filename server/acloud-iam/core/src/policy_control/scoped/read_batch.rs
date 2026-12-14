//! Page candidate batches: one revision, indexed seek order, and no per-row
//! HTTP round trip. A List permission never substitutes for an object Allow.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct RoleBindingContext<'a> {
    role_owner_kind: &'a str,
    target_kind: &'a str,
    mode: &'static str,
}

impl<'a> RoleBindingContext<'a> {
    pub(super) fn new(g: &'a Graph, owner: &str, target: &str, all_projects: bool) -> R<Self> {
        Ok(Self {
            role_owner_kind: &g.scopes.get(owner).ok_or_else(not_found)?.kind,
            target_kind: &g.scopes.get(target).ok_or_else(not_found)?.kind,
            mode: if all_projects { "all_projects" } else { "direct" },
        })
    }
}

pub(super) struct Check<'a> {
    view: &'a str,
    subject: Option<&'a str>,
    action: &'static str,
    resource_type: &'static str,
    arns: [Option<String>; 2],
    binding: Option<RoleBindingContext<'a>>,
}

impl<'a> Check<'a> {
    pub(super) fn one(view: &'a str, kind: IamKind, arn: Option<String>) -> Self {
        Self { view, subject: None, binding: None, action: kind.action(), resource_type: kind.segment(), arns: [arn, None] }
    }

    pub(super) fn with_binding(mut self, facts: RoleBindingContext<'a>) -> Self {
        self.binding = Some(facts);
        self
    }

    fn input(&self, g: &Graph, actor: &str, resource: &Resource, scopes: &[&str]) -> Value {
        let mut input = attachment_input(g, actor, self.action, resource, scopes);
        if let Some(facts) = self.binding {
            let attributes = &mut input["checks"][0]["attributes"];
            attributes["acloud:roleownerkind"] = json!(facts.role_owner_kind);
            attributes["acloud:bindingtargetkind"] = json!(facts.target_kind);
            attributes["acloud:bindingmode"] = json!(facts.mode);
        }
        input
    }

    pub(super) fn workspace(g: &Graph, view: &'a Scope, action: &'static str) -> Self {
        let arn = g.scope_arn(view).or_else(|| (view.id == "system").then(|| "arn:acloud:iam:::workspace/system".into()));
        Self { view: &view.id, subject: None, binding: None, action, resource_type: "iam-target", arns: [arn, None] }
    }

    pub(super) fn target(view: &'a str, action: &'static str, arn: Option<String>) -> Self {
        Self { view, subject: None, binding: None, action, resource_type: "iam-target", arns: [arn, None] }
    }

    // Used only for server-derived status of rows the viewer can already
    // read. Policy logs still identify the actual requester separately.
    pub(super) fn for_subject(mut self, id: &'a str) -> Self {
        self.subject = Some(id);
        self
    }

    pub(super) fn entry(g: &Graph, view: &'a str, kind: IamKind, e: &Entry) -> Self {
        let primary = g.entry_arn(kind, e);
        let legacy = if kind == IamKind::Group && g.group_codes.contains_key(&e.id) {
            g.entry_arn_leaf(kind, e, None).filter(|v| Some(v) != primary.as_ref())
        } else { None };
        Self { view, subject: None, binding: None, action: kind.action(), resource_type: kind.segment(), arns: [primary, legacy] }
    }
}

const MAX_CHECK_BYTES: usize = 500 * 1024;

#[derive(Default)]
struct JsonSize(usize);
impl std::io::Write for JsonSize {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

pub(super) fn run(g: &Graph, actor: &str, active: Option<&ActiveRole>, basis: char, inputs: Vec<Value>) -> R<Vec<Decision>> {
    let mut decisions = Vec::with_capacity(inputs.len());
    let mut batch = Vec::new();
    let mut bytes = 0;
    let mut submit = |checks: Vec<Value>| -> R<()> {
        let bases: String = std::iter::repeat_n(basis, checks.len()).collect();
        decisions.extend(g.evaluate_logged(checks, g.decision_log(actor, active, &bases))?);
        Ok(())
    };
    for input in inputs {
        let mut size = JsonSize::default();
        serde_json::to_writer(&mut size, &input).map_err(|_| bad("鉴权输入无效"))?;
        // Allow a single large check all the headroom the transport already
        // gives it; packing multiple checks must not introduce a new 503.
        if !batch.is_empty() && bytes + size.0 + 1 > MAX_CHECK_BYTES {
            submit(std::mem::take(&mut batch))?;
            bytes = 0;
        }
        bytes += size.0 + 1;
        batch.push(input);
    }
    if !batch.is_empty() { submit(batch)?; }
    Ok(decisions)
}

fn pass(
    g: &Graph, actor: &str, active: Option<&ActiveRole>, selected: bool,
    checks: &[&Check<'_>],
) -> R<Vec<Decision>> {
    let mut scopes = BTreeMap::<(&str,&str), (Vec<&str>, Option<Vec<&str>>)>::new();
    let mut initial = Vec::new();
    let mut positions = Vec::new();
    for (index, check) in checks.iter().enumerate() {
        if check.arns[0].is_none() || !g.registry_action(check.action) { continue; }
        // Role bindings and conditions are separate: bindings depend on
        // workspace, not on the object's ARN or kind.
        let subject = check.subject.unwrap_or(actor);
        let (all, _) = scopes.entry((subject,check.view)).or_insert_with(|| {
            let target = Resource { id: String::new(), owner: check.view.into(), name: String::new(), resource_type: String::new() };
            let all = g.resolve(subject, &target, if selected && check.subject.is_none() { active } else { None });
            let positive = all.iter().any(|id| g.not_resource_allows.contains(*id)).then(|| {
                all.iter().copied().filter(|id| !g.not_resource_allows.contains(*id)).collect()
            });
            (all, positive)
        });
        if all.is_empty() { continue; }
        for arn in check.arns.iter().flatten() {
            let resource = Resource { id: arn.clone(), owner: check.view.into(), name: String::new(), resource_type: check.resource_type.into() };
            initial.push(check.input(g, subject, &resource, all));
            positions.push((index, resource));
        }
    }
    let basis = if selected { 's' } else { 'a' };
    let mut result = vec![Decision::ImplicitDeny; checks.len()];
    for ((index, _), decision) in positions.iter().zip(run(g, actor, active, basis, initial)?) {
        let current = &mut result[*index];
        if *current == Decision::ExplicitDeny { continue; }
        match decision {
            Decision::ExplicitDeny => *current = decision,
            Decision::Indeterminate | Decision::Stale | Decision::Cancelled => *current = Decision::Indeterminate,
            Decision::Allow if *current == Decision::ImplicitDeny => *current = decision,
            _ => (),
        }
    }

    // A NotResource Allow cannot be laundered via a second ARN spelling.
    // Check both aliases for deny above, then require a positive proof.
    let mut positive_inputs = Vec::new();
    let mut positive_positions = Vec::new();
    for (index, resource) in positions {
        if result[index] != Decision::Allow || checks[index].arns[1].is_none() { continue; }
        if let Some(scopes) = scopes.get(&(checks[index].subject.unwrap_or(actor),checks[index].view)).and_then(|(_, p)| p.as_deref()) {
            if !scopes.is_empty() {
                positive_inputs.push(checks[index].input(g, checks[index].subject.unwrap_or(actor), &resource, scopes));
                positive_positions.push(index);
            }
        }
    }
    for (i, check) in checks.iter().enumerate() {
        if result[i] == Decision::Allow && check.arns[1].is_some()
            && scopes.get(&(check.subject.unwrap_or(actor),check.view)).is_some_and(|(_, p)| p.is_some()) {
            result[i] = Decision::ImplicitDeny;
        }
    }
    for (index, decision) in positive_positions.into_iter().zip(run(g, actor, active, basis, positive_inputs)?) {
        if decision == Decision::Allow { result[index] = Decision::Allow; }
    }
    Ok(result)
}

pub(super) fn visibility(g: &Graph, actor: &str, active: Option<&ActiveRole>, checks: &[&Check<'_>]) -> R<Vec<Decision>> {
    let mut all = pass(g, actor, active, false, checks)?;
    if active.is_some() {
        let allowed: Vec<_> = all.iter().zip(checks).enumerate()
            .filter_map(|(i, (d, check))| (*d == Decision::Allow && check.subject.is_none()).then_some((i, *check))).collect();
        let selected: Vec<_> = allowed.iter().map(|(_, check)| *check).collect();
        for ((index, _), decision) in allowed.into_iter().zip(pass(g, actor, active, true, &selected)?) {
            all[index] = decision;
        }
    }
    Ok(all)
}

/// A universal resource selector without a principal selector can prove
/// equality if its conditions only test scope attributes that are invariant
/// for every candidate in the same collection view.
pub(super) fn uniform_document(statements:&Value, action:&str)->bool{
    let universal=|s:&Value|{
        // A nonmatching positive Action cannot affect this decision, even
        // if the statement's resource predicate differs between rows. On
        // unknown selectors (including NotAction), keep the strict proof.
        let never_matches = |value:&Value| value.as_str().is_some_and(|pattern|
            crate::iam_runtime::literal_catalogue_action_mismatch(pattern, action));
        if s.get("NotAction").is_none() && s.get("Action").is_some_and(|selector|
            selector.as_array().map_or_else(||never_matches(selector),
                |items|!items.is_empty()&&items.iter().all(never_matches))){
            return true;
        }
        if !matches!(s["Effect"].as_str(),Some("Allow"|"Deny"))
            || ["Principal","NotPrincipal","NotResource"].iter().any(|key|s.get(key).is_some())
            || !s.get("Condition").is_none_or(|condition|{
                // Seeded account and project policies use these presence
                // tests. Both attributes come from the fixed check.view
                // in attachment_input, never from the row ARN. Unknown
                // operators, resource attributes and variables stay ineligible.
                condition.as_object().is_some_and(|operators|operators.len()==1)
                    && condition.get("Null").and_then(Value::as_object).is_some_and(|keys|{
                        !keys.is_empty()&&keys.iter().all(|(key,value)|{
                            matches!(key.as_str(),"acloud:workspaceaccount"|"acloud:workspaceproject")
                                && matches!(value.as_str(),Some("true"|"false"))
                        })
                    })
            }){
            return false;
        }
        let resource=&s["Resource"];
        resource.as_str()==Some("*")||resource.as_array().is_some_and(|values|
            !values.is_empty()&&values.iter().all(|value|value.as_str()==Some("*")))
    };
    statements.as_array().map_or_else(||universal(statements),|items|!items.is_empty()&&items.iter().all(universal))
}

type UniformKey<'a>=(&'a str,&'static str,&'static str,String);

/// This is an equivalence proof, never an authorization decision. Membership,
/// candidate ownership, Policy decisions and selected-role narrowing stay intact.
fn uniform_key<'a>(g:&Graph,actor:&str,active:Option<&ActiveRole>,check:&Check<'a>,
    views:&mut BTreeMap<(&'a str,&'static str),bool>)->Option<UniformKey<'a>>{
    if check.subject.is_some()||check.binding.is_some()||check.arns[1].is_some(){return None;}
    let arn=check.arns[0].as_deref()?;
    let name=IamName::parse(arn)?;
    if name.kind.action()!=check.action||name.kind.segment()!=check.resource_type{return None;}
    let eligible=*views.entry((check.view,check.action)).or_insert_with(||{
        let target=Resource{id:String::new(),owner:check.view.into(),name:String::new(),resource_type:String::new()};
        let all=g.resolve(actor,&target,None);
        let selected=active.map(|role|g.resolve(actor,&target,Some(role)));
        !all.is_empty()&&all.iter().copied().chain(selected.iter().flatten().copied())
            .all(|id|g.resource_uniform_policies.get(id).is_some_and(|actions|actions.contains(check.action)))
    });
    eligible.then(||(check.view,check.action,check.resource_type,scoped_eval_account(arn).into()))
}

fn collection_visibility<'a>(g:&Graph,actor:&str,active:Option<&ActiveRole>,checks:&[&Check<'a>],
    views:&mut BTreeMap<(&'a str,&'static str),bool>,memo:&mut BTreeMap<UniformKey<'a>,Decision>)->R<Vec<Decision>>{
    let keys=checks.iter().map(|c|uniform_key(g,actor,active,c,views)).collect::<Vec<_>>();
    let mut first=BTreeMap::new();
    let mut leaders=Vec::new();
    let positions=checks.iter().zip(&keys).map(|(check,key)|{
        if let Some(key)=key{
            if memo.contains_key(key){return None;}
            if let Some(i)=first.get(key){return Some(*i);}
            first.insert(key.clone(),leaders.len());
        }
        let i=leaders.len();leaders.push(*check);Some(i)
    }).collect::<Vec<_>>();
    let verdicts=visibility(g,actor,active,&leaders)?;
    keys.into_iter().zip(positions).map(|(key,position)|{
        let result=position.and_then(|i|verdicts.get(i).copied())
            .or_else(||key.as_ref().and_then(|k|memo.get(k).copied()))
            .ok_or_else(||Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"))?;
        if let Some(key)=key{memo.insert(key,result);}
        Ok(result)
    }).collect()
}

pub(super) fn collection_rows<'a,T:'a>(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,page_size:usize,
    candidates:impl Iterator<Item=R<(T,Check<'a>)>>+'a)->impl Iterator<Item=R<T>>+'a{
    page_rows(g,actor,active,page_size,candidates,true)
}

pub(super) fn rows<'a, T: 'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    candidates: impl Iterator<Item = R<(T, Check<'a>)>> + 'a,
) -> impl Iterator<Item = R<T>> + 'a {
    page_rows(g,actor,active,page_size,candidates,false)
}

fn page_rows<'a,T:'a>(g:&'a Graph,actor:&'a str,active:Option<&'a ActiveRole>,page_size:usize,
    mut candidates:impl Iterator<Item=R<(T,Check<'a>)>>+'a,allow_equivalence:bool)->impl Iterator<Item=R<T>>+'a{
    let mut views=BTreeMap::new();
    let mut memo=BTreeMap::new();
    let batch_size = page_size.saturating_add(1).clamp(16, 64);
    let mut pending = Vec::new().into_iter();
    let mut stopped = false;
    std::iter::from_fn(move || {
        while !stopped {
            if let Some(row) = pending.next() { return Some(row); }
            let chunk = match candidates.by_ref().take(batch_size).collect::<R<Vec<_>>>() {
                Ok(chunk) if chunk.is_empty() => return None,
                Ok(chunk) => chunk,
                Err(e) => { stopped = true; return Some(Err(e)); }
            };
            let checks: Vec<_> = chunk.iter().map(|(_, check)| check).collect();
            let evaluated=if allow_equivalence{
                collection_visibility(g,actor,active,&checks,&mut views,&mut memo)
            }else{visibility(g,actor,active,&checks)};
            let decisions = match evaluated {
                Ok(decisions) => decisions,
                Err(e) => { stopped = true; return Some(Err(e)); }
            };
            pending = chunk.into_iter().zip(decisions).filter_map(|((row, _), verdict)| match verdict {
                Decision::Allow => Some(Ok(row)),
                Decision::ExplicitDeny | Decision::ImplicitDeny => None,
                _ => Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE, "Policy 未能完成权限判定"))),
            }).collect::<Vec<_>>().into_iter();
        }
        None
    })
}

/// Keep the common first witness a single check, then grow bounded batches.
pub(super) fn first_witness<T>(
    mut options:impl Iterator<Item=T>,mut evaluate:impl FnMut(&[T])->R<Vec<Decision>>,
)->R<bool>{
    let mut width=1;
    loop{
        let chunk:Vec<_>=options.by_ref().take(width).collect();
        if chunk.is_empty(){return Ok(false);}
        let verdicts=evaluate(&chunk)?;
        if verdicts.len()!=chunk.len(){
            return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));
        }
        for verdict in verdicts{
            match verdict{
                Decision::Allow=>return Ok(true),
                Decision::ExplicitDeny|Decision::ImplicitDeny=>(),
                _=>return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
            }
        }
        width=if width==1{8}else{(width*4).min(64)};
    }
}

fn member_projects<'a>(g:&'a Graph,actor:&'a str,account:&'a str)->impl Iterator<Item=&'a Scope>+'a{
    // Callers already ruled out access to the parent. Therefore a direct
    // child cannot get inherited access from the parent or system here.
    g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(move |id|{
        g.scopes.get(id).filter(|s|s.kind=="project"&&s.parent==account&&g.access(actor,id))
    })
}

pub(super) fn any_readable_project(g:&Graph,actor:&str,account:&str)->R<bool>{
    first_witness(member_projects(g,actor,account).map(|p|Check::one(&p.id,IamKind::Project,g.scope_arn(p))),
        |chunk|visibility(g,actor,None,&chunk.iter().collect::<Vec<_>>()))
}

pub(super) fn any_list_workspace(g:&Graph,actor:&str,account:&str)->R<bool>{
    // Seek the actor's direct memberships in the same namespace as the
    // previous scope-index walk; an out-of-prefix historical child does
    // not become a new witness for this endpoint.
    let prefix=format!("{account}/");
    let candidates=g.members.get(actor).into_iter().flat_map(|m|{
        m.range::<str,_>((std::ops::Bound::Excluded(prefix.as_str()),std::ops::Bound::Unbounded))
    }).take_while(|(id,_)|id.starts_with(&prefix)).filter_map(|(id,_)|{
        let scope=g.scopes.get(id).filter(|s|s.parent==account&&g.access(actor,id))?;
        Some(Resource{id:g.scope_arn(scope)?,owner:id.clone(),name:String::new(),resource_type:"iam-target".into()})
    });
    first_witness(candidates,|targets|{
        // Match default_roles::require with the ordinary role set. Unlike a
        // resource metadata read, its transport also receives empty sets.
        let inputs=targets.iter().map(|target|{
            let all=g.resolve(actor,target,None);
            attachment_input(g,actor,"iam:ListWorkspace",target,&all)
        }).collect();
        run(g,actor,None,'a',inputs)
    })
}

/// Batch the two mandatory directory entry decisions for a single scope.
/// The actions and resource types remain distinct, and do not grant access
/// to any descendant or object. Role-narrowed entry continues to use the
/// existing path so its order and evaluation domain are unchanged.
pub(super) fn require_directory_workspace(g:&Graph, actor:&str, scope:&Scope)->R<()>{
    if !g.access(actor,&scope.id){return Err(forbidden());}
    let kind=match scope.kind.as_str(){
        "account"=>IamKind::Account,
        "project"=>IamKind::Project,
        _=>return default_roles::require(g,actor,&scope.id,"iam:ListWorkspace",None,None),
    };
    let mut target=Resource{id:g.scope_arn(scope).ok_or_else(forbidden)?,
        owner:scope.id.clone(),name:String::new(),resource_type:kind.segment().into()};
    let all=g.resolve(actor,&target,None);
    // Preserve the metadata read's local denial for an empty attachment set
    // or an unregistered action; a workspace decision must not replace it.
    if all.is_empty()||!g.registry_action(kind.action()){return Err(forbidden());}
    let metadata=attachment_input(g,actor,kind.action(),&target,&all);
    target.resource_type="iam-target".into();
    let list=attachment_input(g,actor,"iam:ListWorkspace",&target,&all);
    let verdicts=run(g,actor,None,'a',vec![metadata,list])?;
    if verdicts.len()!=2{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    for decision in verdicts{
        match decision{
            Decision::Allow=>(),
            Decision::Indeterminate=>return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定")),
            _=>return Err(forbidden()),
        }
    }
    Ok(())
}

/// Scope actions use the workspace target, rather than the typed metadata
/// read used for GetAccount. Callers already established structural access.
pub(super) fn workspace_actions(
    g:&Graph,actor:&str,action:&str,scopes:impl Iterator<Item=impl AsRef<str>>,
)->R<Vec<Decision>>{
    let inputs=scopes.map(|id|{
        let scope=g.scopes.get(id.as_ref()).ok_or_else(not_found)?;
        let id=g.scope_arn(scope).ok_or_else(forbidden)?;
        let target=Resource{id,owner:scope.id.clone(),name:String::new(),resource_type:"iam-target".into()};
        let all=g.resolve(actor,&target,None);
        Ok(attachment_input(g,actor,action,&target,&all))
    }).collect::<R<Vec<_>>>()?;
    run(g,actor,None,'a',inputs)
}

/// Gate actual child workspaces in ordered chunks before expanding their
/// object candidates. A None entry is a locally gated owner, not a child.
pub(super) fn project_owners<'a>(
    g: &'a Graph, actor: &'a str, read_role: Option<&'a ActiveRole>, page_size: usize,
    owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    project_owners_with_list(g,actor,read_role,page_size,"iam:ListWorkspace",owners)
}

/// One collection decision on the exact scope. Structural membership and
/// the requested role are checked before constructing its Policy input.
pub(super) fn collection_scope(g:&Graph,actor:&str,active:Option<&ActiveRole>,scope:&Scope,action:&'static str)->R<bool>{
    if !g.access(actor,&scope.id){return Ok(false);}
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    let check=Check::workspace(g,scope,action);
    let decisions=visibility(g,actor,active,&[&check])?;
    if decisions.len()!=1{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    default_roles::check_outcome(&decisions)
}

/// Authorize each structurally in-scope directory, never its individual rows.
pub(super) fn collection_owners<'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    let batch_size = page_size.saturating_add(1).clamp(16, 64);
    let mut owners = owners.peekable();
    let mut pending = Vec::new().into_iter();
    std::iter::from_fn(move || loop {
        if let Some(item) = pending.next() { return Some(Ok(item)); }
        if owners.peek().is_some_and(|(_, child)| child.is_none()) {
            return owners.next().map(|(id, _)| Ok(id));
        }
        let mut chunk = Vec::new();
        for _ in 0..batch_size {
            let Some((id, Some(child))) = owners.next_if(|(_, child)| child.is_some()) else { break; };
            chunk.push((id, child));
        }
        if chunk.is_empty() { return None; }
        let checks: Vec<_> = chunk.iter().map(|(_, p)| Check::workspace(g, p, action)).collect();
        match visibility(g, actor, active, &checks.iter().collect::<Vec<_>>()).and_then(|decisions| {
            if decisions.len()!=chunk.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
            chunk.into_iter().zip(decisions).filter_map(|((id, _), d)| match d {
                Decision::Allow => Some(Ok(id)),
                Decision::ExplicitDeny | Decision::ImplicitDeny => None,
                _ => Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"))),
            }).collect::<R<Vec<_>>>()
        }) {
            Ok(items) => pending = items.into_iter(),
            Err(error) => return Some(Err(error)),
        }
    })
}

pub(super) fn project_owners_with_list<'a>(
    g: &'a Graph, actor: &'a str, read_role: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    let batch_size = page_size.saturating_add(1).clamp(16, 64);
    let mut pending = Vec::new().into_iter();
    let mut owners = owners.peekable();
    std::iter::from_fn(move || loop {
        if let Some(item) = pending.next() { return Some(Ok(item)); }
        if owners.peek().is_some_and(|(_, project)| project.is_none()) {
            return owners.next().map(|(id, _)| Ok(id));
        }
        let chunk: Vec<_> = owners.by_ref().take(batch_size).collect();
        if chunk.is_empty() { return None; }
        let checked = (|| -> R<Vec<&str>> {
            let checks: Vec<_> = chunk.iter().filter_map(|&(id, project)| project.map(|p| {
                [Check::one(id, IamKind::Project, g.scope_arn(p)),
                    // The gate is evaluated with existing workspace roles,
                    // independent of role narrowing on project metadata.
                    Check::workspace(g, p, action).for_subject(actor)]
            })).flatten().collect();
            let inputs: Vec<_> = checks.iter().collect();
            let mut verdicts = visibility(g, actor, read_role, &inputs)?.into_iter();
            let mut out = Vec::with_capacity(chunk.len());
            for (id, project) in chunk {
                if project.is_none() { out.push(id); continue; }
                let (Some(metadata), Some(list)) = (verdicts.next(), verdicts.next()) else {
                    return Err(Fault(StatusCode::SERVICE_UNAVAILABLE, "Policy 判定不完整"));
                };
                match (metadata, list) {
                    (Decision::Allow, Decision::Allow) => out.push(id),
                    (Decision::ExplicitDeny | Decision::ImplicitDeny, _)
                    | (Decision::Allow, Decision::ExplicitDeny | Decision::ImplicitDeny) => (),
                    _ => return Err(Fault(StatusCode::SERVICE_UNAVAILABLE, "Policy 未能完成权限判定")),
                }
            }
            Ok(out)
        })();
        match checked {
            Ok(items) => pending = items.into_iter(),
            Err(e) => return Some(Err(e)),
        }
    })
}

/// Pass a failed scope gate through to the page without opening its objects.
pub(super) fn expand<T, U, I: Iterator<Item = R<U>>>(scope: R<T>, open: impl FnOnce(T) -> I) -> impl Iterator<Item = R<U>> {
    let (error, inner) = match scope {
        Ok(value) => (None, Some(open(value))),
        Err(error) => (Some(Err(error)), None),
    };
    error.into_iter().chain(inner.into_iter().flatten())
}


#[cfg(test)]
mod witness_tests {
    use super::{uniform_document as uniform_for, *};
    fn uniform_document(statements:&Value)->bool { uniform_for(statements,"iam:GetPolicy") }

    #[test]
    fn irrelevant_action_must_be_proven_by_the_policy_matcher(){
        let resource="arn:acloud:iam:::policy/one";
        let docs=|action:Value| json!({"Effect":"Deny","Action":action,"Resource":resource});
        assert!(uniform_document(&docs(json!(["iam:GetOwnSession","dns:*"]))));
        for selector in [json!("IAM:GETPOLICY"),json!("iam:GetPolic?"),json!("iam:*"),
            json!(["dns:*","iam:GetP*"]),json!([]),json!(false)] {
            assert!(!uniform_document(&docs(selector)));
        }
        assert!(!uniform_document(&json!({"Effect":"Deny","NotAction":"iam:GetOwnSession","Resource":resource})));
    }

    #[test]
    fn collection_equivalence_requires_literal_universal_resources_and_no_subject_tests(){
        assert!(uniform_document(&json!({"Effect":"Allow","Action":"iam:GetPolicy","Resource":"*"})));
        assert!(uniform_document(&json!({"Effect":"Allow","Action":"*","Resource":"*",
            "Condition":{"Null":{"acloud:workspaceaccount":"false"}}})));
        assert!(uniform_document(&json!({"Effect":"Deny","Action":"iam:GetPolicy","Resource":"*",
            "Condition":{"Null":{"acloud:workspaceproject":"false"}}})));
        for condition in [
            json!({"Null":{"acloud:resourcearn":"false"}}),
            json!({"StringEquals":{"acloud:workspaceaccount":"example"}}),
            json!({"Null":{"acloud:workspaceaccount":"${acloud:resourcearn}"}}),
            json!({"Null":{"acloud:workspaceaccount":"false"},"StringEquals":{"acloud:resourcearn":"example"}}),
        ]{
            assert!(!uniform_document(&json!({"Effect":"Allow","Action":"*","Resource":"*","Condition":condition})));
        }
        assert!(uniform_document(&json!([
            {"Effect":"Allow","NotAction":"iam:DeletePolicy","Resource":["*"]},
            {"Effect":"Deny","Action":"iam:GetPolicy","Resource":"*"}
        ])));
        for statement in [
            json!({"Effect":"Allow","Action":"iam:GetPolicy","Resource":"arn:acloud:*"}),
            json!({"Effect":"Deny","Action":"iam:GetPolicy","NotResource":"arn:acloud:iam:::policy/one"}),
            json!({"Effect":"Deny","Action":"iam:GetPolicy","Resource":"*","Condition":{"StringEquals":{"acloud:resourcearn":"one"}}}),
            json!({"Effect":"Allow","Action":"iam:GetPolicy","Resource":"*","Principal":"*"}),
            json!({"Effect":"Allow","Action":"iam:GetPolicy","Resource":["*","named"]}),
            json!([]),json!(null)
        ]{assert!(!uniform_document(&statement),"{statement}");}
    }

    #[test]
    fn witness_short_circuits_first_and_orders_terminal_decisions() {
        use Decision::*;
        let mut widths=Vec::new();
        let proof=first_witness([Allow,Indeterminate].into_iter(),|chunk|{
            widths.push(chunk.len());
            Ok(chunk.to_vec())
        });
        assert!(matches!(proof,Ok(true)));
        assert_eq!(widths,[1]);

        let proof=first_witness([ImplicitDeny,Allow,Indeterminate].into_iter(),|c|Ok(c.to_vec()));
        assert!(matches!(proof,Ok(true)));
        let proof=first_witness([ImplicitDeny,Indeterminate,Allow].into_iter(),|c|Ok(c.to_vec()));
        assert!(matches!(proof,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
        let incomplete=first_witness([Allow].into_iter(),|_|Ok(vec![]));
        assert!(matches!(incomplete,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
    }

    #[test]
    fn witness_has_no_total_scan_cap() {
        use Decision::*;
        let mut widths=Vec::new();
        let proof=first_witness((0..170).map(|i|if i==169{Allow}else{ExplicitDeny}),|chunk|{
            widths.push(chunk.len());
            Ok(chunk.to_vec())
        });
        assert!(matches!(proof,Ok(true)));
        assert_eq!(widths,[1,8,32,64,64,1]);
    }
}
