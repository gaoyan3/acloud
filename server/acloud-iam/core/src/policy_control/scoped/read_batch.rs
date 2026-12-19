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
    action: &'static str,
    resource_type: &'static str,
    arns: [Option<String>; 2],
    binding: Option<RoleBindingContext<'a>>,
    all_roles_only: bool,
}

impl<'a> Check<'a> {
    pub(super) fn one(view: &'a str, kind: IamKind, arn: Option<String>) -> Self {
        Self { view, binding: None, all_roles_only: false, action: kind.action(), resource_type: kind.segment(), arns: [arn, None] }
    }

    pub(super) fn all_roles_only(mut self)->Self{
        self.all_roles_only=true;
        self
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
        Self { view: &view.id, binding: None, all_roles_only: false, action, resource_type: "iam-target", arns: [arn, None] }
    }

    pub(super) fn target(view: &'a str, action: &'static str, arn: Option<String>) -> Self {
        Self::resource(view, action, "iam-target", arn)
    }

    pub(super) fn resource(view: &'a str, action: &'static str, resource_type: &'static str, arn: Option<String>) -> Self {
        Self { view, binding: None, all_roles_only: false, action, resource_type, arns: [arn, None] }
    }

    pub(super) fn entry(g: &Graph, view: &'a str, kind: IamKind, e: &Entry) -> Self {
        let primary = g.entry_arn(kind, e);
        let legacy = if kind == IamKind::Group && g.group_codes.contains_key(&e.id) {
            g.entry_arn_leaf(kind, e, None).filter(|v| Some(v) != primary.as_ref())
        } else { None };
        Self { view, binding: None, all_roles_only: false, action: kind.action(), resource_type: kind.segment(), arns: [primary, legacy] }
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

pub(super) fn fits_single_request(inputs:&[Value])->R<bool>{
    let mut size=JsonSize::default();
    serde_json::to_writer(&mut size,inputs).map_err(|_|bad("鉴权输入无效"))?;
    Ok(size.0<=MAX_CHECK_BYTES)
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
    let mut scopes = BTreeMap::<&str, (Vec<&str>, Option<Vec<&str>>)>::new();
    let mut initial = Vec::new();
    let mut positions = Vec::new();
    for (index, check) in checks.iter().enumerate() {
        if check.arns[0].is_none() || !g.registry_action(check.action) { continue; }
        // Role bindings and conditions are separate: bindings depend on
        // workspace, not on the object's ARN or kind.
        let (all, _) = scopes.entry(check.view).or_insert_with(|| {
            let target = Resource { id: String::new(), owner: check.view.into(), name: String::new(), resource_type: String::new() };
            let all = g.resolve(actor, &target, if selected { active } else { None });
            let positive = all.iter().any(|id| g.not_resource_allows.contains(*id)).then(|| {
                all.iter().copied().filter(|id| !g.not_resource_allows.contains(*id)).collect()
            });
            (all, positive)
        });
        if all.is_empty() { continue; }
        for arn in check.arns.iter().flatten() {
            let resource = Resource { id: arn.clone(), owner: check.view.into(), name: String::new(), resource_type: check.resource_type.into() };
            initial.push(check.input(g, actor, &resource, all));
            positions.push((index, resource));
        }
    }
    let basis = if selected { 's' } else { 'a' };
    let mut result = vec![Decision::ImplicitDeny; checks.len()];
    for ((index, _), decision) in positions.iter().zip(run(g, actor, active, basis, initial)?) {
        merge_alias_decision(&mut result[*index], decision);
    }

    // A NotResource Allow cannot be laundered via a second ARN spelling.
    // Check both aliases for deny above, then require a positive proof.
    let mut positive_inputs = Vec::new();
    let mut positive_positions = Vec::new();
    for (index, resource) in positions {
        if result[index] != Decision::Allow || checks[index].arns[1].is_none() { continue; }
        if let Some(scopes) = scopes.get(checks[index].view).and_then(|(_, p)| p.as_deref()) {
            if !scopes.is_empty() {
                positive_inputs.push(checks[index].input(g, actor, &resource, scopes));
                positive_positions.push(index);
            }
        }
    }
    for (i, check) in checks.iter().enumerate() {
        if result[i] == Decision::Allow && check.arns[1].is_some()
            && scopes.get(check.view).is_some_and(|(_, p)| p.is_some()) {
            result[i] = Decision::ImplicitDeny;
        }
    }
    for (index, decision) in positive_positions.into_iter().zip(run(g, actor, active, basis, positive_inputs)?) {
        if decision == Decision::Allow { result[index] = Decision::Allow; }
    }
    Ok(result)
}

fn merge_alias_decision(current:&mut Decision,decision:Decision){
    if *current==Decision::ExplicitDeny{return;}
    match decision{
        Decision::ExplicitDeny=>*current=decision,
        Decision::Indeterminate|Decision::Stale|Decision::Cancelled=>*current=Decision::Indeterminate,
        Decision::Allow if *current==Decision::ImplicitDeny=>*current=decision,
        _=>(),
    }
}

/// A fixed parent + collection check, independent of list size. Share the
/// pinned request across role bases without conflating the two permissions.
pub(super) fn parent_collection_visibility(g:&Graph,actor:&str,active:Option<&ActiveRole>,checks:&[&Check<'_>])->R<Vec<Decision>>{
    let Some(active)=active else{return visibility(g,actor,None,checks);};
    let mut scopes=BTreeMap::<&str,(Vec<&str>,Option<Vec<&str>>)>::new();
    let mut bases=String::new();
    let mut inputs=Vec::new();
    let mut positions=Vec::new();
    let mut narrowed=vec![false;checks.len()];
    for (i,check) in checks.iter().enumerate(){
        if check.arns[0].is_none()||!g.registry_action(check.action){continue;}
        let target=Resource{id:String::new(),owner:check.view.into(),name:String::new(),resource_type:check.resource_type.into()};
        let (all,selected)=scopes.entry(check.view).or_insert_with(||{
            let all=g.resolve(actor,&target,None);
            let selected=g.resolve(actor,&target,Some(active));
            let selected=(selected!=all).then_some(selected);
            (all,selected)
        });
        // Alias + NotResource needs an additional positive proof after the
        // alias verdicts. Preserve the existing bounded proof in that case.
        if check.arns[1].is_some()&&all.iter().any(|id|g.not_resource_allows.contains(*id)){
            return visibility(g,actor,Some(active),checks);
        }
        let selected=if check.all_roles_only{None}else{selected.as_deref()};
        narrowed[i]=selected.is_some();
        for (basis,role_scopes) in [('a',Some(all.as_slice())),('s',selected)]{
            let Some(role_scopes)=role_scopes.filter(|s|!s.is_empty()) else{continue;};
            for arn in check.arns.iter().flatten(){
                let mut resource=target.clone();
                resource.id=arn.clone();
                inputs.push(check.input(g,actor,&resource,role_scopes));
                bases.push(basis);
                positions.push((i,basis));
            }
        }
    }
    let mut all=vec![Decision::ImplicitDeny;checks.len()];
    if inputs.is_empty(){return Ok(all);}
    let mut size=JsonSize::default();
    serde_json::to_writer(&mut size,&inputs).map_err(|_|bad("鉴权输入无效"))?;
    if size.0>MAX_CHECK_BYTES||inputs.len()>256{return visibility(g,actor,Some(active),checks);}
    let results=g.evaluate_logged(inputs,g.decision_log(actor,Some(active),&bases))?;
    if results.len()!=positions.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    let mut selected=all.clone();
    for ((i,basis),decision) in positions.into_iter().zip(results){
        merge_alias_decision(if basis=='a'{&mut all[i]}else{&mut selected[i]},decision);
    }
    for (i,decision) in all.iter_mut().enumerate(){
        if narrowed[i]&&*decision==Decision::Allow{*decision=selected[i];}
    }
    Ok(all)
}

pub(super) fn visibility(g: &Graph, actor: &str, active: Option<&ActiveRole>, checks: &[&Check<'_>]) -> R<Vec<Decision>> {
    let mut all = pass(g, actor, active, false, checks)?;
    if active.is_some() {
        let allowed: Vec<_> = all.iter().zip(checks).enumerate()
            .filter_map(|(i, (d, check))| (*d == Decision::Allow && !check.all_roles_only).then_some((i, *check))).collect();
        let selected: Vec<_> = allowed.iter().map(|(_, check)| *check).collect();
        for ((index, _), decision) in allowed.into_iter().zip(pass(g, actor, active, true, &selected)?) {
            all[index] = decision;
        }
    }
    Ok(all)
}

pub(super) fn rows<'a, T: 'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    mut candidates: impl Iterator<Item = R<(T, Check<'a>)>> + 'a,
) -> impl Iterator<Item = R<T>> + 'a {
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
            let decisions = match visibility(g,actor,active,&checks) {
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
    mut options:impl Iterator<Item=T>,followup_width:usize,mut evaluate:impl FnMut(&[T])->R<Vec<Decision>>,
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
        width=followup_width.max(1);
    }
}

pub(super) fn member_projects<'a>(g:&'a Graph,actor:&'a str,account:&'a str)->impl Iterator<Item=&'a Scope>+'a{
    // Enumerate the actual direct child memberships of this person.
    g.members.get(actor).into_iter().flat_map(|m|m.keys()).filter_map(move |id|{
        g.scopes.get(id).filter(|s|s.kind=="project"&&s.parent==account&&g.access(actor,id))
    })
}

/// One collection decision on the exact scope. Structural membership and
/// the requested role are checked before constructing its Policy input.
pub(super) fn collection_scope(g:&Graph,actor:&str,active:Option<&ActiveRole>,scope:&Scope,action:&'static str)->R<bool>{
    if !g.access(actor,&scope.id){return Ok(false);}
    if let Some(role)=active{g.selected_at(actor,role,&scope.id)?;}
    let check=Check::workspace(g,scope,action);
    let Some(arn)=check.arns[0].as_ref().filter(|_|g.registry_action(action)) else{return Ok(false);};
    let target=Resource{id:arn.clone(),owner:scope.id.clone(),name:String::new(),resource_type:check.resource_type.into()};
    let all=g.resolve(actor,&target,None);
    if all.is_empty(){return Ok(false);}
    let selected=active.map(|role|g.resolve(actor,&target,Some(role))).filter(|scopes|scopes!=&all);
    let mut inputs=vec![check.input(g,actor,&target,&all)];
    if let Some(scopes)=selected.as_ref().filter(|scopes|!scopes.is_empty()){
        inputs.push(check.input(g,actor,&target,scopes));
        // Keep the original size-bounded path for unusually large inputs.
        // This check counts only when two bases share a wire envelope.
        let mut size=JsonSize::default();
        serde_json::to_writer(&mut size,&inputs).map_err(|_|bad("鉴权输入无效"))?;
        if size.0>MAX_CHECK_BYTES{
            return default_roles::check_outcome(&visibility(g,actor,active,&[&check])?);
        }
    }
    let expected=inputs.len();
    let bases=if expected==2{"as"}else{"a"};
    let decisions=g.evaluate_logged(inputs,g.decision_log(actor,active,bases))?;
    if decisions.len()!=expected{return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
    // A selected role narrows an allow; it cannot rescue a failed all-role
    // decision. An unused selected result must not change a global Deny.
    let decision=match (decisions[0],selected.as_ref()){
        (Decision::Allow,Some(scopes)) if scopes.is_empty()=>Decision::ImplicitDeny,
        (Decision::Allow,Some(_))=>decisions[1],
        (decision,_)=>decision,
    };
    default_roles::check_outcome(&[decision])
}

/// Authorize each structurally in-scope directory, never its individual rows.
pub(super) fn collection_owners<'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    collection_owners_impl(g,actor,active,page_size,action,owners,false,false)
}

/// For an admitted directory, avoid compiling overrides for projects beyond
/// the current structural window; share low-variance plans across windows.
pub(super) fn windowed_collection_owners<'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    collection_owners_impl(g,actor,active,page_size,action,owners,true,false)
}

pub(super) fn searching_collection_owners<'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    collection_owners_impl(g,actor,active,page_size,action,owners,true,true)
}

fn collection_owners_impl<'a>(
    g: &'a Graph, actor: &'a str, active: Option<&'a ActiveRole>, page_size: usize,
    action: &'static str, owners: impl Iterator<Item = (&'a str, Option<&'a Scope>)> + 'a,
    windowed:bool, grow_search:bool,
) -> impl Iterator<Item = R<&'a str>> + 'a {
    let first_batch = page_size.saturating_add(1).clamp(if windowed{32}else{16}, 64);
    let mut advanced_projects=false;
    let mut grow_search=grow_search&&active.is_none();
    let mut replay=std::collections::VecDeque::new();
    let mut owners = owners.peekable();
    let mut authority=workspace_project_authority::Authority::for_collection(g,actor,active,action);
    let mut reusable=BTreeMap::new();
    let mut pending = Vec::new().into_iter();
    std::iter::from_fn(move || loop {
        if let Some(item) = pending.next() { return Some(Ok(item)); }
        if replay.is_empty()&&owners.peek().is_some_and(|(_, child)| child.is_none()) {
            return owners.next().map(|(id, _)| Ok(id));
        }
        let Some((_,Some(first)))=replay.front().or_else(||owners.peek()) else{return None;};
        let projects=first.kind=="project";
        // Keep the first query window small. Only widen once the page needs
        // more authorized owners; no reading group labels before Policy.
        let widened=grow_search&&advanced_projects&&projects&&first_batch<64;
        let batch_size=if widened{64}else{first_batch};
        let mut chunk=Vec::new();
        for _ in 0..batch_size {
            let entry=if replay.is_empty(){owners.next_if(|(_,child)|
                child.is_some_and(|scope|(scope.kind=="project")==projects))}else{replay.pop_front()};
            let Some((id,Some(child)))=entry else{break;};
            chunk.push((id,child));
        }
        if chunk.is_empty(){return None;}
        let result=if projects{
            advanced_projects=true;
            let mut bounded=workspace_project_authority::Authority::for_collection(g,actor,active,action);
            let compiled=if windowed{
                let scopes=chunk.iter().map(|&(_,scope)|scope).collect::<Vec<_>>();
                workspace_project_authority::Authority::picker_window(&mut authority,&mut bounded,&scopes,&mut reusable)
            }else{authority.compile(chunk.iter().map(|&(_,p)|p))};
            if widened&&matches!(compiled,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,reason)) if reason!=POLICY_EDGE_ADVANCED){
                // A larger window can hit the Policy budget where the
                // original width still works. Retry in original order
                // without retaining state from the incomplete projection.
                replay.extend(chunk.into_iter().map(|(id,scope)|(id,Some(scope))));
                authority=workspace_project_authority::Authority::for_collection(g,actor,active,action);
                reusable.clear();
                grow_search=false;
                continue;
            }
            compiled.and_then(|()|{
                chunk.into_iter().filter_map(|(id,scope)|match
                    if reusable.get(scope.parent.as_str())==Some(&false){bounded.visible(scope)}
                    else{authority.visible(scope)}{
                    Ok(true)=>Some(Ok(id)),Ok(false)=>None,Err(error)=>Some(Err(error)),
                }).collect::<R<Vec<_>>>()
            })
        }else{
            // A project view may include actual account/system ancestors.
            // Their fixed scope metadata is not in any child project set.
            let checks:Vec<_>=chunk.iter().map(|(_,scope)|Check::workspace(g,scope,action)).collect();
            visibility(g,actor,active,&checks.iter().collect::<Vec<_>>()).and_then(|decisions|{
                if decisions.len()!=chunk.len(){return Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 判定不完整"));}
                chunk.into_iter().zip(decisions).filter_map(|((id,_),decision)|match decision{
                    Decision::Allow=>Some(Ok(id)),
                    Decision::ExplicitDeny|Decision::ImplicitDeny=>None,
                    _=>Some(Err(Fault(StatusCode::SERVICE_UNAVAILABLE,"Policy 未能完成权限判定"))),
                }).collect::<R<Vec<_>>>()
            })
        };
        match result {
            Ok(items) => pending = items.into_iter(),
            Err(error) => return Some(Err(error)),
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
    use super::*;

    #[test]
    fn witness_short_circuits_first_and_orders_terminal_decisions() {
        use Decision::*;
        let mut widths=Vec::new();
        let proof=first_witness([Allow,Indeterminate].into_iter(),8,|chunk|{
            widths.push(chunk.len());
            Ok(chunk.to_vec())
        });
        assert!(matches!(proof,Ok(true)));
        assert_eq!(widths,[1]);

        let proof=first_witness([ImplicitDeny,Allow,Indeterminate].into_iter(),8,|c|Ok(c.to_vec()));
        assert!(matches!(proof,Ok(true)));
        let proof=first_witness([ImplicitDeny,Indeterminate,Allow].into_iter(),8,|c|Ok(c.to_vec()));
        assert!(matches!(proof,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
        let incomplete=first_witness([Allow].into_iter(),8,|_|Ok(vec![]));
        assert!(matches!(incomplete,Err(Fault(StatusCode::SERVICE_UNAVAILABLE,_))));
    }

    #[test]
    fn witness_has_no_total_scan_cap() {
        use Decision::*;
        let mut widths=Vec::new();
        let proof=first_witness((0..170).map(|i|if i==169{Allow}else{ExplicitDeny}),64,|chunk|{
            widths.push(chunk.len());
            Ok(chunk.to_vec())
        });
        assert!(matches!(proof,Ok(true)));
        assert_eq!(widths,[1,64,64,41]);
    }
}
