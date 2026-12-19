//! Overlay bounded per-zone decisions onto the unrestricted DNS projection.
//! Never share the parent decision across different sets of role attachments.
use super::*;
const MAX_IDS: usize = 1024;
const MAX_LINKS: usize = 4096;
const MAX_BYTES: usize = 480 * 1024;
const MAX_BATCHES: usize = 32;
pub(super) const PROTOCOL: &str = "dns-collection-v2";
fn capacity() -> Fault {
    Fault(
        StatusCode::UNPROCESSABLE_ENTITY,
        "DNS 授权范围超过安全计算上限",
    )
}

type Zones<'a> = BTreeMap<u128, BTreeSet<&'a str>>;

fn candidates<'a>(g: &'a Graph, actor: &'a str, scope: &'a Scope) -> R<Zones<'a>> {
    let mut zones = Zones::new();
    let mut work = 0;
    for (role, ids) in g.limited.grants(g, actor, &scope.id, data_scope::TargetKind::DnsZone) {
        work += ids.len();
        if work > MAX_LINKS {
            return Err(capacity());
        }
        for zone in ids {
            zones.entry(*zone).or_default().insert(role);
            if zones.len() > MAX_IDS {
                return Err(capacity());
            }
        }
    }
    Ok(zones)
}

#[derive(Default)]
struct Batch {
    checks: Vec<Value>,
    bases: String,
    rows: Vec<(u128, usize, usize, usize)>,
    bytes: usize,
    calls: usize,
}

impl Batch {
    fn flush(
        &mut self,
        g: &Graph,
        actor: &str,
        selection: Option<&ActiveRole>,
        out: &mut Vec<(u128, bool)>,
    ) -> R<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        self.calls += 1;
        if self.calls > MAX_BATCHES {
            return Err(capacity());
        }
        let results = g.evaluate_logged(
            std::mem::take(&mut self.checks),
            g.decision_log(actor, selection, &self.bases),
        )?;
        if results.len() != self.bases.len() {
            return Err(Fault(StatusCode::SERVICE_UNAVAILABLE, POLICY_UNAVAILABLE));
        }
        self.bases.clear();
        self.bytes = 0;
        for (id, parent, child, width) in self.rows.drain(..) {
            let decisions = [parent, child].map(|i| {
                if results[i] == Decision::Allow {
                    results[i + width - 1]
                } else {
                    results[i]
                }
            });
            out.push((
                id,
                default_roles::check_outcome(&[combine_dns_allow(decisions)])?,
            ));
        }
        Ok(())
    }
}

fn evaluate(
    g: &Graph,
    actor: &str,
    selection: Option<&ActiveRole>,
    base: &Resource,
    zones: Zones<'_>,
) -> R<Vec<(u128, bool)>> {
    let mut out = Vec::with_capacity(zones.len());
    let mut batch = Batch::default();
    queue(g, actor, selection, base, zones, &mut batch, &mut out)?;
    batch.flush(g, actor, selection, &mut out)?;
    out.sort_unstable_by_key(|(id, _)| *id);
    Ok(out)
}

fn queue(
    g: &Graph,
    actor: &str,
    selection: Option<&ActiveRole>,
    base: &Resource,
    zones: Zones<'_>,
    batch: &mut Batch,
    out: &mut Vec<(u128, bool)>,
) -> R<()> {
    // Group only by the complete role set, including unselected denies.
    // A group reuses one parent verdict per batch; no cross-request cache.
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (id, roles) in zones {
        groups.entry(roles).or_default().push(id);
    }
    for (roles, ids) in groups {
        let (all, selected) = data_scope::policy_sets(g, actor, base, selection, &roles);
        let labels = if selected.is_some() { "as" } else { "a" };
        let width = labels.len();
        let inputs = |resource: &Resource| {
            let mut checks = vec![attachment_input(g, actor, "dns:ListZones", resource, &all)];
            if let Some(ids) = &selected {
                checks.push(attachment_input(g, actor, "dns:ListZones", resource, ids));
            }
            checks
        };
        let parent_checks = inputs(base);
        let parent_bytes = serde_json::to_vec(&parent_checks)
            .map_err(|_| capacity())?
            .len();
        // Only the ARN and its resourcearn attribute grow for a zone.
        // Measure the first child; all IDs are fixed-width lower-case hex.
        let mut size = None;
        let mut parent = None;
        for id in ids {
            let zone = Resource {
                id: format!("{}/zone/{id:032x}", base.id),
                ..base.clone()
            };
            let checks = inputs(&zone);
            let bytes = match size {
                Some(n) => n,
                None => {
                    let n = serde_json::to_vec(&checks).map_err(|_| capacity())?.len();
                    if parent_bytes + n > MAX_BYTES {
                        return Err(capacity());
                    }
                    size = Some(n);
                    n
                }
            };
            let needs_parent = usize::from(parent.is_none());
            if batch.checks.len() + width * (1 + needs_parent) > 256
                || batch.bytes + bytes + parent_bytes * needs_parent > MAX_BYTES
            {
                batch.flush(g, actor, selection, out)?;
                parent = None;
            }
            let start = *parent.get_or_insert_with(|| {
                let start = batch.checks.len();
                batch.checks.extend_from_slice(&parent_checks);
                batch.bases.push_str(labels);
                batch.bytes += parent_bytes;
                start
            });
            batch.rows.push((id, start, batch.checks.len(), width));
            batch.checks.extend(checks);
            batch.bases.push_str(labels);
            batch.bytes += bytes;
        }
    }
    Ok(())
}

// A project is discoverable if any of its concrete, restricted zones passes.
// Keep row ranges separate even when two projects have the same resource ID.
// No zone IDs or decisions escape this request or authorize another operation.
pub(super) fn navigation<'a>(
    g: &Graph,
    actor: &str,
    selection: Option<&ActiveRole>,
    projects: impl IntoIterator<Item = &'a Scope>,
) -> R<BTreeSet<&'a str>> {
    let mut visible = BTreeSet::new();
    if !g.limited.has_kind(data_scope::TargetKind::DnsZone) {
        return Ok(visible);
    }
    let mut batch = Batch::default();
    // Bound retained candidates independently of the number of projects
    // the account picker considers. All windows share the RPC budget.
    let mut pending = Vec::new();
    for scope in projects {
        if scope.kind != "project" || selection.is_some_and(|s| s.account != scope.parent) {
            continue;
        }
        let zones = candidates(g, actor, scope)?;
        if zones.is_empty() {
            continue;
        }
        let local =
            selection.is_some_and(|s| zones.values().any(|roles| roles.contains(s.role.as_str())));
        let Some(base) = dns_resource(g, actor, scope, selection.filter(|_| !local)) else {
            continue;
        };
        pending.push((scope.id.as_str(), base, zones.into_iter()));
        if pending.len() == 64 {
            witnesses(g, actor, selection, &mut batch, &mut pending, &mut visible)?;
        }
    }
    witnesses(g, actor, selection, &mut batch, &mut pending, &mut visible)?;
    Ok(visible)
}

type Pending<'a, 'g> = (
    &'a str,
    Resource,
    std::collections::btree_map::IntoIter<u128, BTreeSet<&'g str>>,
);

fn witnesses<'a>(
    g: &Graph,
    actor: &str,
    selection: Option<&ActiveRole>,
    batch: &mut Batch,
    pending: &mut Vec<Pending<'a, '_>>,
    visible: &mut BTreeSet<&'a str>,
) -> R<()> {
    // One successful concrete zone suffices. Probe one per project first,
    // then widen only for projects whose initial candidates were denied.
    let mut width = 1;
    while !pending.is_empty() {
        let mut out = Vec::new();
        let mut ranges = Vec::with_capacity(pending.len());
        for (scope, base, remaining) in pending.iter_mut() {
            let zones: Zones<'_> = remaining.by_ref().take(width).collect();
            let start = out.len() + batch.rows.len();
            ranges.push((*scope, start..start + zones.len()));
            queue(g, actor, selection, base, zones, batch, &mut out)?;
        }
        batch.flush(g, actor, selection, &mut out)?;
        for (project, range) in ranges {
            if out[range].iter().any(|(_, allow)| *allow) {
                visible.insert(project);
            }
        }
        pending.retain(|(scope, _, remaining)| remaining.len() > 0 && !visible.contains(scope));
        width = (width * 8).min(128);
    }
    Ok(())
}

pub(super) fn restricted_entry(
    g: &Graph,
    actor: &str,
    scope: &Scope,
    selection: Option<&ActiveRole>,
) -> R<bool> {
    Ok(!navigation(g, actor, selection, [scope])?.is_empty())
}

struct CollectionPlan {
    denied: DnsCoverage,
    root: String,
    display: bool,
    only: Option<BTreeSet<String>>,
}

impl CollectionPlan {
    fn includes_zone(&self, id: &str) -> bool {
        let covered = match &self.denied {
            DnsCoverage::Disjoint => true,
            DnsCoverage::Finite(ids) => !ids.contains(id),
            DnsCoverage::Whole | DnsCoverage::Unsupported => false,
        };
        covered && self.only.as_ref().is_none_or(|ids| ids.contains(id))
    }
}

/// Submit-time check for the chosen DNS zone IDs. Use the same Policy
/// projection as the DNS directory, without querying its pages or changing them.
#[allow(dead_code)] // Wired into writes only when restricted grant lifecycle is ready.
pub(super) fn require_grant_target_visibility(
    g: &Graph,
    actor: &str,
    scope: &Scope,
    selection: Option<&ActiveRole>,
    ids: &[String],
) -> R<()> {
    super::workspace_lifecycle::validate_dns_ids(ids)?;
    if scope.kind != "project" {
        return Err(forbidden());
    }
    let visible = collection_plan(g, actor, scope, selection, "dns:ListZones", None, true)?;
    if ids.iter().all(|id| visible.includes_zone(id)) {
        Ok(())
    } else {
        Err(forbidden())
    }
}

/// Return only the previously configured IDs that the operator can list.
/// Never use this filter as a write/ownership proof.
pub(super) fn visible_grant_targets(
    g:&Graph,actor:&str,scope:&Scope,selection:Option<&ActiveRole>,ids:Vec<String>,
)->R<Vec<String>>{
    super::workspace_lifecycle::validate_dns_ids(&ids)?;
    match collection_plan(g,actor,scope,selection,"dns:ListZones",None,true){
        Ok(plan)=>Ok(ids.into_iter().filter(|id|plan.includes_zone(id)).collect()),
        Err(Fault(StatusCode::FORBIDDEN,_))=>Ok(Vec::new()),
        Err(error)=>Err(error),
    }
}

pub(super) fn plan(
    g: &Graph,
    actor: &str,
    scope: &Scope,
    selection: Option<&ActiveRole>,
    action: &str,
    target: Option<DnsTarget>,
    v2: bool,
) -> R<Value> {
    let plan = collection_plan(g, actor, scope, selection, action, target, v2)?;
    let mut result = json!({"revision":g.revision,"owner":scope.public_id,"root":plan.root,
        "denied":plan.denied,"zone_name_allowed":plan.display});
    if v2 {
        result["protocol"] = json!(PROTOCOL);
        result["allowed"] = match plan.only {
            Some(ids) => json!({"kind":"only","ids":ids}),
            None => json!({"kind":"all"}),
        };
    }
    Ok(result)
}

fn collection_plan(
    g: &Graph,
    actor: &str,
    scope: &Scope,
    selection: Option<&ActiveRole>,
    action: &str,
    target: Option<DnsTarget>,
    v2: bool,
) -> R<CollectionPlan> {
    let (extra, zones) = match (action, &target) {
        ("dns:ListZones", None) => (BTreeSet::new(), candidates(g, actor, scope)?),
        ("dns:ListRecords", Some(t @ DnsTarget::Zone { .. })) => {
            (data_scope::target_roles(g, actor, scope, t)?, Zones::new())
        }
        _ => return Err(bad("无效的 DNS 列表归属")),
    };
    if !v2 && (!extra.is_empty() || !zones.is_empty()) {
        return Err(Fault(
            StatusCode::UNPROCESSABLE_ENTITY,
            "受限授权需要 DNS 列表协议 v2",
        ));
    }
    let local = selection.is_some_and(|s| {
        scope.parent == s.account
            && (extra.contains(s.role.as_str())
                || zones.values().any(|ids| ids.contains(s.role.as_str())))
    });
    let base = dns_resource(g, actor, scope, selection.filter(|_| !local)).ok_or_else(forbidden)?;
    let normal = dns_list_collection(g, actor, &base, selection, action, target, &extra);
    let (mut denied, root, display, wide) = match normal {
        Ok((d, r, v)) => (d, r, v, true),
        Err(Fault(StatusCode::FORBIDDEN, _)) if !zones.is_empty() => {
            (DnsCoverage::Disjoint, base.id.clone(), false, false)
        }
        Err(e) => return Err(e),
    };
    let mut allowed = BTreeSet::new();
    if !zones.is_empty() {
        let mut exclusions = BTreeSet::new();
        for (id, visible) in evaluate(g, actor, selection, &base, zones)? {
            if wide && !visible {
                exclusions.insert(format!("{id:032x}"));
            }
            if !wide && visible {
                allowed.insert(format!("{id:032x}"));
            }
        }
        if wide && !exclusions.is_empty() {
            match &mut denied {
                DnsCoverage::Whole => {}
                DnsCoverage::Disjoint => denied = DnsCoverage::Finite(exclusions),
                DnsCoverage::Finite(ids) => {
                    ids.extend(exclusions);
                    if ids.len() > MAX_IDS {
                        return Err(capacity());
                    }
                }
                DnsCoverage::Unsupported => return Err(capacity()),
            }
        }
        if !wide && allowed.is_empty() {
            return Err(forbidden());
        }
    }
    Ok(CollectionPlan {
        denied,
        root,
        display,
        only: (!wide).then_some(allowed),
    })
}
