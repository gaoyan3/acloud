//! Indexed AWS-shaped authorization for a private action/resource registry.
//! Authentication, stable principal identifiers and complete attachment paths
//! are supplied by the trusted gateway/control plane, not by end users.
use crate::{
    aws::{self, Clause, Cmp},
    cow_map::CowMap,
    identity::IdentityGraph,
    engine::{glob, unique, Value},
    iam_syntax::{
        self, Effect, Kind, NormalizedStatement, PrincipalKind, PrincipalMatcher, Selector,
    },
    iam_template::{Mode, Template},
};
use bigdecimal::BigDecimal;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, HashMap, HashSet},
    io::BufRead,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

type Id = usize;
type Attributes = HashMap<String, Value>;

/// Offline syntactic impact review. Does not evaluate resources, conditions,
/// caller bindings or the final Allow/Deny result.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActionImpactInput {
    actions: Vec<String>,
    #[serde(deserialize_with = "unique")]
    policies: HashMap<String, String>,
}

pub(crate) fn action_impact(input: ActionImpactInput) -> Result<serde_json::Value, String> {
    const MAX_CHECKS: usize = 8_000_000;
    const MAX_ROWS: usize = 100_000;
    if input.actions.is_empty() || input.actions.len() > 64 {
        return Err("action review requires 1..=64 actions".into());
    }
    let mut actions = BTreeMap::new();
    for name in &input.actions {
        if name.len() > 97
            || !action_name(name)
            || actions.insert(name.to_ascii_lowercase(), name).is_some()
        {
            return Err("invalid or duplicate action name".into());
        }
    }
    let attrs = Attributes::new();
    let mut checks = 0usize;
    let mut matches = Vec::new();
    let policies = input.policies.into_iter().collect::<BTreeMap<_, _>>();
    for (policy, raw) in policies {
        if !key(&policy) {
            return Err("invalid policy key in action review".into());
        }
        let doc = iam_syntax::parse(raw.as_bytes(), Kind::Identity, false)
            .map_err(|_| "invalid policy document in action review")?;
        checks = checks.saturating_add(doc.statements.len().saturating_mul(actions.len()));
        if checks > MAX_CHECKS {
            return Err("action review exceeds selector check limit".into());
        }
        let modern = doc.modern();
        for (index, statement) in doc.statements.into_iter().enumerate() {
            let selector = Patterns::build(statement.action, true, modern, false)?;
            for (action, display) in &actions {
                match selector.matches(action, &attrs) {
                    Some(false) => continue,
                    None => return Err("action selector could not be classified".into()),
                    Some(true) => {}
                }
                if matches.len() >= MAX_ROWS {
                    return Err("action review exceeds result limit".into());
                }
                let basis = if selector.inverted {
                    "not_action"
                } else if selector.items.iter().any(|p| {
                    matches!(p, Pattern::Simple(_, _)) && p.matches(action, &attrs) == Some(true)
                }) {
                    "wildcard"
                } else {
                    "exact"
                };
                matches.push(serde_json::json!({
                    "policy": policy, "statement_index": index, "action": display,
                    "statement_effect": statement.effect, "selector": basis,
                }));
            }
        }
    }
    Ok(serde_json::json!({"diagnostic_only": true, "selector_matches": matches}))
}

fn key(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
}
fn identifier(s: &str) -> bool {
    key(s) && s.bytes().all(|b| b.is_ascii_graphic())
}
fn account(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}
fn action_name(s: &str) -> bool {
    s.split_once(':').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && !b.contains(':')
            && identifier(s)
            && !s.contains(['*', '?', '$'])
    })
}
fn input_attrs(vals: &Attributes) -> bool {
    fn scalar(v: &Value) -> bool {
        match v {
            Value::Text(s) => s.len() <= 4096,
            Value::Int(_) | Value::Bool(_) => true,
            Value::Number(n) => n.to_string().len() <= 128,
            Value::List(_) => false,
        }
    }
    vals.iter().all(|(k, v)| {
        identifier(k)
            && match v {
                Value::List(v) => v.iter().all(scalar),
                _ => scalar(v),
            }
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccessMode {
    #[default]
    Union,
    RequireBoth,
    Trust,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionSpec {
    #[serde(deserialize_with = "unique")]
    resource_types: HashMap<String, String>,
    #[serde(default)]
    required_types: Vec<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    mode: AccessMode,
}
struct Action {
    // Snapshot-local action bit. Multiple actions can share a bit after 128;
    // that only weakens the subtree guard, never removes a valid candidate.
    trie_bit: u128,
    resource_types: HashMap<String, Pattern>,
    required_types: Vec<String>,
    dependencies: Vec<String>,
    mode: AccessMode,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    revision: u64,
    #[serde(deserialize_with = "unique")]
    actions: HashMap<String, ActionSpec>,
    #[serde(default)]
    required_text: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding<'a> {
    #[serde(default)]
    binding_seq: u64,
    kind: String,
    scope: String,
    #[serde(borrow)]
    policy: &'a RawValue,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CallerKind {
    User,
    Role,
    AssumedRole,
    FederatedSession,
    AccountRoot,
    Service,
    Federated,
    Anonymous,
}
impl CallerKind {
    fn iam(self) -> bool {
        matches!(
            self,
            Self::User
                | Self::Role
                | Self::AssumedRole
                | Self::FederatedSession
                | Self::AccountRoot
        )
    }
    fn direct(self) -> bool {
        matches!(
            self,
            Self::User
                | Self::AssumedRole
                | Self::FederatedSession
                | Self::Service
                | Self::Federated
                | Self::Anonymous
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Caller {
    kind: CallerKind,
    id: String,
    account: Option<String>,
    role_arn: Option<String>,
    #[serde(default)]
    identity_scopes: Vec<String>,
    boundary_scope: Option<String>,
    session_scope: Option<String>,
    #[serde(default)]
    scope_down_path: Vec<String>,
    #[serde(default)]
    scp_path: Vec<String>,
    #[serde(default)]
    canonical_ids: Vec<String>,
    #[serde(default, deserialize_with = "unique")]
    attributes: Attributes,
}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct Tuple {
    action: String,
    resource: String,
    resource_type: String,
    resource_account: Option<String>,
    resource_policy: Option<String>,
    #[serde(default)]
    via_endpoint: bool,
    endpoint_scope: Option<String>,
    #[serde(default)]
    rcp_path: Vec<String>,
    #[serde(default, deserialize_with = "unique")]
    attributes: Attributes,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub revision_floor: Option<u64>,
    action: String,
    caller: Caller,
    checks: Vec<Tuple>,
}

#[cfg(feature="scoped-policy")]
impl Request {
    pub(crate) fn scoped_log_rows(&self) -> impl Iterator<Item=(&str,&str,&str,&str)> {
        self.checks.iter().map(|target|(
            self.caller.id.as_str(),target.action.as_str(),target.resource.as_str(),target.resource_type.as_str()
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialOrd, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum KeyKind {
    Identity,
    Resource,
    Trust,
    Boundary,
    Session,
    Scp,
    Rcp,
    Endpoint,
    ScopeDown,
}
impl From<Kind> for KeyKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Identity => Self::Identity,
            Kind::Resource => Self::Resource,
            Kind::Trust => Self::Trust,
            Kind::Boundary => Self::Boundary,
            Kind::Session => Self::Session,
            Kind::Scp => Self::Scp,
            Kind::Rcp => Self::Rcp,
            Kind::Endpoint | Kind::GatewayEndpoint => Self::Endpoint,
            Kind::ScopeDown => Self::ScopeDown,
        }
    }
}
#[derive(Debug)]
enum Pattern {
    Exact(String),
    Simple(String, usize),
    Template(Template),
}
impl Pattern {
    fn compile(s: &str, action: bool, modern: bool, identity_policy: bool) -> Result<Self, String> {
        if !key(s) {
            return Err("bad selector".into());
        }
        if action {
            let s = s.to_ascii_lowercase();
            if !s.is_ascii() {
                return Err("non-ASCII action name".into());
            }
            return Ok(match s.find(['*', '?']) {
                Some(n) => Self::Simple(s, n),
                None => Self::Exact(s),
            });
        }
        if s == "*" {
            return Ok(Self::Simple(s.into(), 0));
        }
        let mut s = s.to_owned();
        if !s.starts_with("arn:") {
            return Err("Resource must use an ARN or '*'".into());
        }
        let n = s.bytes().filter(|&x| x == b':').count();
        if n < 5 {
            if !identity_policy || s.contains("${") {
                return Err("incomplete ARN is only expanded in identity policy".into());
            }
            for _ in n..5 {
                s.push_str(":*");
            }
        }
        let parts: Vec<_> = s.splitn(6, ':').collect();
        if parts.len() != 6
            || parts[1].is_empty()
            || parts[2].is_empty()
            || parts[5].is_empty()
            || parts[2].contains(['*', '?'])
        {
            return Err("invalid resource ARN or wildcard in service segment".into());
        }
        if modern && parts[..5].iter().any(|x| x.contains("${")) {
            return Err("resource variable outside ARN resource component".into());
        }
        if !s.contains(['*', '?']) && (!modern || !s.contains("${")) {
            return Ok(Self::Exact(s));
        }
        if s.is_ascii() && parts[..5].iter().all(|x| !x.contains(['*', '?'])) && !s.contains("${") {
            let prefix = s.find(['*', '?']).unwrap_or(s.len());
            return Ok(Self::Simple(s, prefix));
        }
        Ok(Self::Template(Template::parse(
            &s,
            Mode::ArnResource,
            modern,
        )?))
    }
    fn literal(&self) -> (&str, bool) {
        match self {
            Self::Exact(s) => (s, false),
            Self::Simple(s, n) => (&s[..*n], true),
            Self::Template(t) => (&t.prefix, true),
        }
    }
    fn matches(&self, value: &str, attrs: &Attributes) -> Option<bool> {
        Some(match self {
            Self::Exact(s) => s == value,
            Self::Simple(s, n) => {
                if !value.starts_with(&s[..*n]) {
                    return Some(false);
                }
                let rest = &s[*n..];
                if rest == "*" {
                    true
                } else if value.is_ascii() {
                    glob(rest.as_bytes(), &value.as_bytes()[*n..])
                } else {
                    Template::parse(rest, Mode::Like, false).ok()?.is_match(
                        &value[*n..],
                        attrs,
                        false,
                    )?
                }
            }
            Self::Template(p) => {
                if !value.starts_with(&p.prefix) {
                    return Some(false);
                }
                p.is_match(value, attrs, false)?
            }
        })
    }
}
#[derive(Debug)]
struct Patterns {
    items: Vec<Pattern>,
    inverted: bool,
}
impl Patterns {
    fn build(
        v: Selector,
        action: bool,
        modern: bool,
        identity_policy: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            items: v
                .values
                .iter()
                .map(|s| Pattern::compile(s, action, modern, identity_policy))
                .collect::<Result<_, _>>()?,
            inverted: v.inverted,
        })
    }
    fn matches(&self, v: &str, a: &Attributes) -> Option<bool> {
        let mut unknown = false;
        for p in &self.items {
            match p.matches(v, a) {
                Some(true) => return Some(!self.inverted),
                None => unknown = true,
                _ => (),
            }
        }
        if unknown {
            None
        } else {
            Some(self.inverted)
        }
    }
    fn anchors(&self, action: bool) -> Option<Vec<Anchor>> {
        if self.inverted {
            return None;
        }
        let mut v: Vec<_> = self.items.iter().map(Pattern::literal).collect();
        if v.iter().any(|(v, _)| v.is_empty()) {
            return None;
        }
        v.sort_unstable_by_key(|(s, p)| (s.len(), !*p));
        let mut reduced = Vec::<(&str, bool)>::new();
        for (s, p) in v {
            if !reduced
                .iter()
                .any(|(r, prefix)| (*prefix && s.starts_with(r)) || (*r == s && *prefix == p))
            {
                reduced.push((s, p));
            }
        }
        Some(
            reduced
                .into_iter()
                .map(|(v, p)| {
                    if action {
                        Anchor::Action(v.into(), p)
                    } else {
                        Anchor::Resource(v.into(), p)
                    }
                })
                .collect(),
        )
    }
}
// Each 8-byte gram is a necessary, not sufficient, condition of a static
// glob. Byte windows preserve UTF-8 literal equality without changing '?' semantics.
#[cfg(feature="scoped-policy")]
pub(crate) mod dns_collection_projection;
#[cfg(feature="scoped-policy")]
pub(crate) mod kube_collection_projection;
#[cfg(feature="scoped-policy")]
pub(crate) mod account_collection_projection;


const GRAM_BYTES: usize = 8;
fn gram(v: &[u8]) -> u64 {
    u64::from_le_bytes(v.try_into().expect("8-byte literal window"))
}
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum GramSource {
    Action,
    Resource,
    Context(String),
}
fn gram_options(pattern: &str, from: GramSource, out: &mut Vec<Vec<Anchor>>) {
    let mut seen = HashSet::new();
    for literal in pattern.as_bytes().split(|&x| x == b'*' || x == b'?') {
        let Some(end) = literal.len().checked_sub(GRAM_BYTES) else { continue };
        // Bound build amplification per literal, not rule count. All sampled
        // substrings are mandatory; popularity chooses one for the whole rule.
        for off in [0, end / 2, end] {
            let word = gram(&literal[off..off + GRAM_BYTES]);
            if seen.insert(word) {
                out.push(vec![Anchor::Gram(from.clone(), word)]);
            }
        }
    }
}
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Anchor {
    Action(String, bool),
    Resource(String, bool),
    RequiredText(String, String),
    FixedTail(String, String, usize),
    Gram(GramSource, u64),
}
#[derive(Clone)]
struct Rule {
    binding_seq: u64,
    effect: Effect,
    action: Arc<Patterns>,
    resource: Option<Arc<Patterns>>,
    conditions: std::sync::Arc<[Clause]>,
    principal: Option<Box<PrincipalMatcher>>,
    sid: Option<Box<str>>,
    principal_arn_guard: bool,
    complex_resource: bool,
}
type ConditionPool = HashMap<(bool, Vec<u8>), std::sync::Arc<[Clause]>>;
#[derive(Eq, PartialEq, Hash)]
struct SelectorKey {
    action: bool,
    modern: bool,
    identity: bool,
    inverted: bool,
    values: Vec<String>,
}
#[derive(Default)]
struct SelectorPool(HashMap<SelectorKey, Arc<Patterns>>);
impl SelectorPool {
    fn get(
        &mut self,
        v: Selector,
        action: bool,
        modern: bool,
        identity: bool,
    ) -> Result<Arc<Patterns>, String> {
        let key = SelectorKey {
            action,
            modern,
            identity,
            inverted: v.inverted,
            values: v.values,
        };
        if let Some(x) = self.0.get(&key) {
            return Ok(Arc::clone(x));
        }
        let out = Arc::new(Patterns::build(
            Selector {
                inverted: key.inverted,
                values: key.values.clone(),
            },
            action,
            modern,
            identity,
        )?);
        if self.0.len() < 65_536 {
            self.0.insert(key, Arc::clone(&out));
        }
        Ok(out)
    }
}
impl Rule {
    fn build(
        s: NormalizedStatement,
        kind: Kind,
        modern: bool,
        pool: &mut ConditionPool,
        selectors: &mut SelectorPool,
        glob_pool: &mut HashMap<String, Arc<String>>,
    ) -> Result<Self, String> {
        let action = selectors.get(s.action, true, modern, false)?;
        let resource = s
            .resource
            .map(|x| {
                selectors.get(
                    x,
                    false,
                    modern,
                    matches!(kind, Kind::Identity | Kind::Boundary | Kind::ScopeDown),
                )
            })
            .transpose()?;
        let canonical = (
            modern,
            serde_json::to_vec(&s.conditions).map_err(|e| e.to_string())?,
        );
        let conditions = if let Some(existing) = pool.get(&canonical) {
            std::sync::Arc::clone(existing)
        } else {
            let mut compiled = Vec::new();
            for (op, keys) in s.conditions {
                for (k, v) in keys {
                    let mut clause = Clause::compile_document(&op, k, v, modern)?;
                    clause.share_static_like(glob_pool);
                    compiled.push(clause);
                }
            }
            let compiled: std::sync::Arc<[Clause]> = compiled.into();
            // Limit retained keys/rare predicates; cache is build-only. A cap
            // avoids making every unique large operand live twice.
            if pool.len() < 4096 && canonical.1.len() <= 512 {
                pool.insert(canonical, std::sync::Arc::clone(&compiled));
            }
            compiled
        };
        let principal_arn_guard = conditions.iter().any(Clause::principal_arn_guard);
        let complex_resource=resource.as_ref().is_some_and(|selector| selector.items.len()>1
            || selector.items.iter().any(|p| match p {
                Pattern::Template(_) => true,
                Pattern::Simple(s,n) => &s[*n..] != "*",
                Pattern::Exact(_) => false,
            }));

        Ok(Self {
            binding_seq: 0,
            effect: s.effect,
            action,
            resource,
            conditions,
            principal: s.principal.map(Box::new),
            sid: s.sid.map(String::into_boxed_str),
            principal_arn_guard,
            complex_resource,
        })
    }
    fn paired(&self) -> Option<(&str, bool, &str)> {
        let resource = self.resource.as_ref()?;
        if self.action.inverted || resource.inverted {
            return None;
        }
        let [a] = self.action.items.as_slice() else {
            return None;
        };
        let [Pattern::Exact(r)] = resource.items.as_slice() else {
            return None;
        };
        let (prefix, glob) = a.literal();
        (!prefix.is_empty()).then_some((prefix, glob, r))
    }
    fn explain_statement(&self) -> serde_json::Value {
        use serde_json::{json, Map, Value as J};
        let selector = |v: &Patterns| -> J {
            json!(v
                .items
                .iter()
                .map(|p| match p {
                    Pattern::Exact(s) | Pattern::Simple(s, _) => s.as_str(),
                    Pattern::Template(t) => t.source.as_str(),
                })
                .collect::<Vec<_>>())
        };
        let mut row = Map::new();
        row.insert("Effect".into(), json!(self.effect));
        if let Some(id) = &self.sid {
            row.insert("Sid".into(), json!(id));
        }
        row.insert(
            if self.action.inverted {
                "NotAction"
            } else {
                "Action"
            }
            .into(),
            selector(&self.action),
        );
        if let Some(r) = &self.resource {
            row.insert(
                if r.inverted {
                    "NotResource"
                } else {
                    "Resource"
                }
                .into(),
                selector(r),
            );
        }
        if let Some(p) = &self.principal {
            let value = if p.all {
                json!("*")
            } else {
                let mut by_kind = std::collections::BTreeMap::<&str, Vec<&str>>::new();
                for (k, v) in &p.terms {
                    let k = match k {
                        PrincipalKind::Aws => "AWS",
                        PrincipalKind::Service => "Service",
                        PrincipalKind::Federated => "Federated",
                        PrincipalKind::CanonicalUser => "CanonicalUser",
                    };
                    by_kind.entry(k).or_default().push(v);
                }
                json!(by_kind)
            };
            row.insert(
                if p.inverted {
                    "NotPrincipal"
                } else {
                    "Principal"
                }
                .into(),
                value,
            );
        }
        if !self.conditions.is_empty() {
            let mut c =
                std::collections::BTreeMap::<String, std::collections::BTreeMap<&str, J>>::new();
            for clause in self.conditions.iter() {
                let (op, key, values) = clause.explain();
                c.entry(op).or_default().insert(key, values);
            }
            row.insert("Condition".into(), json!(c));
        }
        J::Object(row)
    }
    fn options(&self, required: &[String]) -> Vec<Vec<Anchor>> {
        let mut opts = Vec::new();
        opts.extend(self.action.anchors(true));
        opts.extend(self.resource.as_ref().and_then(|x| x.anchors(false)));
        for c in self.conditions.iter() {
            if let Some((literal, n)) = c.fixed_tail_literal() {
                opts.push(vec![Anchor::FixedTail(c.key.clone(), literal.into(), n)]);
            }

            if required.contains(&c.key) {
                if let Some(v) = c.exact_required_text() {
                    let mut v: Vec<_> = v.into_iter().map(|s| s.to_owned()).collect();
                    v.sort_unstable();
                    v.dedup();
                    opts.push(
                        v.into_iter()
                            .map(|v| Anchor::RequiredText(c.key.clone(), v))
                            .collect(),
                    );
                }
            }
        }
        // Preserve existing exact, prefix, suffix and paired choices on ties.
        // Inverted selectors, alternative arrays and dynamic templates are
        // left to existing indexing/evaluation. A single eligible clause can
        // still narrow any of those rules because all clauses are AND'ed.
        if !self.action.inverted {
            if let [Pattern::Simple(p, _)] = self.action.items.as_slice() {
                gram_options(p, GramSource::Action, &mut opts);
            }
        }
        if let Some(resource) = &self.resource {
            if !resource.inverted {
                if let [Pattern::Simple(p, n)] = resource.items.as_slice() {
                    // An existing non-ASCII input can invoke Template::parse
                    // on the tail; keep any pattern that could exceed its
                    // token limit off this index, preserving indeterminate.
                    if p.len() - n <= 512 {
                        gram_options(p, GramSource::Resource, &mut opts);
                    }
                }
            }
        }
        for c in self.conditions.iter() {
            if let Some(p) = c.static_like_pattern() {
                gram_options(p, GramSource::Context(c.key.clone()), &mut opts);
            }
        }
        opts
    }
    fn ordered_refinement(&self, actions: &HashMap<String, Action>) -> Option<Refinement> {
        // Only positive, static, scalar StringLike for now. All selected runs
        // must occur in order, but gaps/anchoring are still the glob's job.
        self.conditions.iter().filter_map(|c| {
            let pattern = c.static_like_pattern()?;
            let fragments: Vec<_> = pattern.split(['*', '?']).filter(|s| !s.is_empty()).collect();
            let singletons = fragments.iter().filter(|x| x.chars().count() == 1).count();
            (singletons >= 4 && pattern.bytes().filter(|&x| x == b'*').count() >= 2)
                .then_some((singletons, c.key.as_str(), fragments))
        }).max_by_key(|(singletons, _, _)| *singletons)
            .map(|(_, key, fragments)| Refinement::Ordered {
                key: key.into(),
                fragments: fragments.into_iter().map(Box::<str>::from).collect(),
                action_bits: if self.action.inverted {
                    u128::MAX
                } else {
                    self.action.items.iter().fold(0, |bits, pattern| match pattern {
                        Pattern::Exact(p) => bits | actions.get(p).map_or(0, |a| a.trie_bit),
                        _ => u128::MAX,
                    })
                },
            })
    }
    fn shared_body_key(&self) -> (usize, usize, usize, bool) {
        (Arc::as_ptr(&self.action) as usize,
         self.resource.as_ref().map_or(0, |r| Arc::as_ptr(r) as usize),
         Arc::as_ptr(&self.conditions) as *const Clause as usize,
         self.effect == Effect::Deny)
    }
    fn general_tail(&self) -> Option<(Box<str>, Box<str>, usize)> {
        self.conditions.iter().filter_map(|c| {
            let (lit, tail) = c.general_anchored_tail()?;
            Some((c.key.as_str(), lit, tail))
        }).max_by_key(|(_, lit, tail)| (lit.len(), Reverse(*tail)))
          .map(|(key, lit, tail)| (key.into(), lit.into(), tail))
    }
    fn gate_options(&self) -> impl Iterator<Item = (usize, GateKey)> + '_ {
        // Only group work worth sharing. Fast paired selectors are not moved.
        let expensive = self.conditions.iter().any(|c| c.static_like_pattern().is_some())
            || self.resource.as_ref().is_some_and(|p| p.items.iter().any(|x| match x {
                Pattern::Simple(s, _) => s != "*",
                Pattern::Template(_) => true,
                _ => false,
            }));
        self.conditions.iter().enumerate().filter_map(move |(i, c)| {
            if !expensive { return None; }
            if let Some((key,text,negated,if_exists))=c.static_text_gate() {
                Some((i,GateKey::Text {key:key.into(),text:text.into(),negated,if_exists}))
            } else {
                let (key,template,negated,if_exists)=c.dynamic_text_gate()?;
                Some((i,GateKey::DynamicText {key:key.into(),template:Arc::new(template.clone()),negated,if_exists}))
            }
        })
    }
    fn general_gate_options(&self) -> impl Iterator<Item = (usize, &Clause)> {
        self.conditions.iter().enumerate().filter(|(_, c)| {
            // Keep existing selective routes, and avoid competing with the
            // cheap specialized gates or literal wildcard filters.
            c.static_text_gate().is_none() && c.dynamic_text_gate().is_none()
                && !matches!(c.positive_index(), Some(aws::PositiveIndex::Text(_) | aws::PositiveIndex::Number(..)
                    | aws::PositiveIndex::Date(..) | aws::PositiveIndex::Ip(_))) && c.static_like_pattern().is_none()
        })
    }
    fn block_options(&self) -> impl Iterator<Item = GateKey> + '_ {
        self.conditions.iter().filter_map(|c| {
            let pattern=c.static_like_pattern()?;
            if !pattern.contains('*') { return None; }
            Some((c,pattern))
        }).flat_map(|(c,pattern)| {
            let blocks=pattern.split('*').collect::<Vec<_>>();
            let last=blocks.len()-1;
            blocks.into_iter().enumerate().filter_map(move |(i,block)| {
                let (before,after)=block.split_once('?')?;
                // Target fixed gaps between literals. Simple terminal ? runs
                // are already handled by the ordinary anchored-tail index.
                if before.is_empty() || !after.chars().any(|ch| ch!='?') { return None; }
                let position=if i==0 { BlockPosition::Prefix } else if i==last { BlockPosition::Suffix } else { BlockPosition::Anywhere };
                Some(GateKey::Block { key:c.key.as_str().into(), block:block.into(), position })
            })
        })
    }
    fn native_anchors(&self) -> impl Iterator<Item=(Box<str>,NativeAnchor)> + '_ {
        self.conditions.iter().filter_map(|c| {
            let index=match c.positive_index()? {
                aws::PositiveIndex::Text(s) => NativeAnchor::Text(s.into()),
                aws::PositiveIndex::Number(op,n) => NativeAnchor::Number(numeric_slot(op),n.clone()),
                aws::PositiveIndex::Date(op,n) => NativeAnchor::Date(numeric_slot(op),n),
                aws::PositiveIndex::Ip(ip) => NativeAnchor::Ip(ip),
                aws::PositiveIndex::IgnoreCase(s) => NativeAnchor::Exact(ExactKind::Folded, ExactValue::Text(s.to_ascii_lowercase())),
                aws::PositiveIndex::Bool(b) => NativeAnchor::Exact(ExactKind::Bool, ExactValue::Flag(b)),
                aws::PositiveIndex::Binary(b) => NativeAnchor::Exact(ExactKind::Binary, ExactValue::Bytes(b.to_vec())),
                aws::PositiveIndex::Presence(empty) => NativeAnchor::Exact(ExactKind::Presence, ExactValue::Flag(empty)),
                aws::PositiveIndex::Arn(s) => NativeAnchor::Exact(ExactKind::Arn, ExactValue::Text(s.to_owned())),
                aws::PositiveIndex::ArnPart(part,s) => NativeAnchor::Exact(ExactKind::ArnPart(part,s.len()), ExactValue::Text(s.to_owned())),
                aws::PositiveIndex::TextPrefix(s) => NativeAnchor::Exact(ExactKind::TextPrefix(s.len()), ExactValue::Text(s.to_owned())),
            };
            Some((c.key.as_str().into(),index))
        })
    }
    fn native_refinement(&self) -> Option<Refinement> {
        self.native_anchors().next().map(|(key,index)| Refinement::Native {key,index,alternate:None})
    }
    fn combo_refinement(&self) -> Option<Refinement> {
        let mut options=self.native_anchors();
        let (a_key,x)=options.next()?;
        let (b_key,y)=options.find(|(k,_)| k!=&a_key)?;
        Some(Refinement::Combo {key:ComboKey {a_key,a_kind:x.kind(),b_key,b_kind:y.kind()},x,y})
    }
    fn applies(&self, s: &Subject<'_>, tuple: &Tuple, a: &Attributes, memo: &mut EvalMemo, gate_result: Option<(usize,Option<bool>)>, work: &mut WorkStats) -> (Option<bool>, Match) {
        let principal = match &self.principal {
            None => Match::Constrained,
            Some(p) => match_principal(p, s, self.principal_arn_guard, self.effect),
        };
        if principal == Match::No || self.action.matches(&tuple.action, a) != Some(true) {
            return (Some(false), principal);
        }
        let mut missing = false;
        if let Some(r) = &self.resource {
            let checked = if self.complex_resource && Arc::strong_count(r)>1 {
                let key=Arc::as_ptr(r) as usize;
                if let Some(v)=memo.resources.get(key) { v } else {
                    work.resource_checks+=1;
                    let v=r.matches(&tuple.resource,a);
                    memo.resources.insert(key,v);
                    v
                }
            } else {
                work.resource_checks+=1;
                r.matches(&tuple.resource,a)
            };
            match checked {
                Some(false) => return (Some(false), principal),
                None => missing = true,
                _ => (),
            }
        }
        if self.conditions.is_empty() { return ((!missing).then_some(true), principal); }
        let mut evaluate = |typed: &mut aws::TypedMemo| {
            let mut unknown = false;
            for (i,c) in self.conditions.iter().enumerate() {
                let verdict = match gate_result { Some((at, result)) if at == i => result,
                    _ => c.eval_counted(a, typed, &mut work.condition_checks) };
                match verdict {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    _ => (),
                }
            }
            (!unknown).then_some(true)
        };
        let condition = if Arc::strong_count(&self.conditions) > 1 {
            let key = Arc::as_ptr(&self.conditions) as *const Clause as usize;
            if let Some(v) = memo.conditions.get(key) { v }
            else {
                let v = evaluate(&mut memo.typed);
                memo.conditions.insert(key, v);
                v
            }
        } else { evaluate(&mut memo.typed) };
        if condition == Some(false) { return (Some(false), principal); }
        ((!missing && condition.is_some()).then_some(true), principal)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Match {
    No,
    Delegated,
    Constrained,
    Direct,
}
struct Subject<'a> {
    caller: &'a Caller,
}
struct InlineMemo<V> {
    first: Option<(usize, V)>,
    extra: HashMap<usize, V>,
}
impl<V> Default for InlineMemo<V> {
    fn default() -> Self { Self { first: None, extra: HashMap::new() } }
}
impl<V: Copy> InlineMemo<V> {
    fn get(&self, k: usize) -> Option<V> {
        match self.first { Some((key,v)) if key == k => Some(v), _ => self.extra.get(&k).copied() }
    }
    fn insert(&mut self, k: usize, v: V) {
        if self.first.is_none() { self.first = Some((k,v)); }
        else { self.extra.insert(k,v); }
    }
}
#[derive(Default)]
struct EvalMemo {
    gates: InlineMemo<Option<bool>>,
    resources: InlineMemo<Option<bool>>,
    deny_unknown: bool,
    typed: aws::TypedMemo,
    conditions: InlineMemo<Option<bool>>,
    body: InlineMemo<(Option<bool>, Match)>,
}

fn root_account(s: &str) -> Option<&str> {
    if account(s) {
        return Some(s);
    }
    let p: Vec<_> = s.splitn(6, ':').collect();
    if p.len() == 6
        && p[0] == "arn"
        && p[2] == "iam"
        && p[3].is_empty()
        && account(p[4])
        && p[5] == "root"
    {
        Some(p[4])
    } else {
        None
    }
}
fn match_principal(
    p: &PrincipalMatcher,
    s: &Subject<'_>,
    arn_guard: bool,
    effect: Effect,
) -> Match {
    let c = s.caller;
    if p.inverted && effect == Effect::Deny && c.kind.iam() && c.boundary_scope.is_some() {
        return Match::Constrained;
    }
    let broad = if !c.kind.iam()
        || (arn_guard
            && matches!(
                c.kind,
                CallerKind::User | CallerKind::Role | CallerKind::AssumedRole
            )) {
        Match::Direct
    } else {
        Match::Constrained
    };
    let mut found = if p.all { broad } else { Match::No };
    for (kind, name) in &p.terms {
        let x = match kind {
            PrincipalKind::Aws if c.kind.iam() => {
                if name == "*" {
                    broad
                } else if c.id == *name {
                    if c.kind.direct() {
                        Match::Direct
                    } else {
                        Match::Constrained
                    }
                } else if c.role_arn.as_deref() == Some(name) {
                    Match::Constrained
                } else if root_account(name).is_some_and(|x| {
                    c.account.as_deref() == Some(x)
                        && (account(name) || name.split(':').nth(1) == c.id.split(':').nth(1))
                }) {
                    Match::Delegated
                } else {
                    Match::No
                }
            }
            PrincipalKind::Service if c.kind == CallerKind::Service && c.id == *name => {
                Match::Direct
            }
            PrincipalKind::Federated if c.kind == CallerKind::Federated && c.id == *name => {
                Match::Direct
            }
            PrincipalKind::CanonicalUser if c.canonical_ids.contains(name) => Match::Constrained,
            _ => Match::No,
        };
        match x {
            Match::Direct => return if p.inverted { Match::No } else { x },
            Match::Constrained => found = x,
            Match::Delegated if found == Match::No => found = x,
            _ => (),
        }
    }
    if p.inverted {
        if found == Match::No {
            Match::Constrained
        } else {
            Match::No
        }
    } else {
        found
    }
}

#[derive(Default)]
struct TextIndex {
    exact: HashMap<String, Bucket>,
    prefixes: HashMap<String, Bucket>,
    lengths: Vec<usize>,
}
impl TextIndex {
    fn push(&mut self, s: String, p: bool, id: Id, refinement: Option<Refinement>) {
        if p {
            if !self.lengths.contains(&s.len()) {
                self.lengths.push(s.len());
            }
            self.prefixes.entry(s).or_default().insert(id, refinement);
        } else {
            self.exact.entry(s).or_default().insert(id, refinement);
        }
    }
    fn collect<'a>(&'a self, v: &str, visit: &mut impl FnMut(&'a Bucket)) {
        if let Some(xs) = self.exact.get(v) {
            visit(xs);
        }
        for &n in &self.lengths {
            if let Some(k) = v.get(..n) {
                if let Some(xs) = self.prefixes.get(k) {
                    visit(xs);
                }
            }
        }
    }
}
#[derive(Default)]
struct PairBucket {
    entries: Vec<(Id, Id)>,
    resource_ids: Vec<Id>,
    statement_ids: Vec<Id>,
}
impl PairBucket {
    fn finish(&mut self) {
        let mut entries = std::mem::take(&mut self.entries);
        entries.sort_unstable();
        (self.resource_ids, self.statement_ids) = entries.into_iter().unzip();
    }
    fn find(&self, resource: Id) -> &[Id] {
        let start = self.resource_ids.partition_point(|&x| x < resource);
        let end = start + self.resource_ids[start..].partition_point(|&x| x == resource);
        &self.statement_ids[start..end]
    }
}
#[derive(Default)]
struct PairIndex {
    resources: HashMap<String, Id>,
    exact: HashMap<String, PairBucket>,
    prefixes: HashMap<String, PairBucket>,
    lengths: Vec<usize>,
    baseline: Vec<Vec<Id>>,
}
impl PairIndex {
    fn add(&mut self, a: &str, prefix: bool, r: &str, id: Id) {
        let resource = if let Some(&r) = self.resources.get(r) {
            r
        } else {
            let n = self.baseline.len();
            self.resources.insert(r.to_owned(), n);
            self.baseline.push(Vec::new());
            n
        };
        self.baseline[resource].push(id);
        let map = if prefix {
            if !self.lengths.contains(&a.len()) {
                self.lengths.push(a.len());
            }
            &mut self.prefixes
        } else {
            &mut self.exact
        };
        if let Some(bucket) = map.get_mut(a) {
            bucket.entries.push((resource, id));
        } else {
            map.insert(
                a.to_owned(),
                PairBucket {
                    entries: vec![(resource, id)],
                    ..Default::default()
                },
            );
        }
    }
    fn finish(&mut self) {
        for x in self.exact.values_mut().chain(self.prefixes.values_mut()) {
            x.finish();
        }
    }
    fn lookup<'a>(&'a self, q: &Tuple, paired: bool, add: &mut impl FnMut(&'a [Id])) {
        let Some(&id) = self.resources.get(&q.resource) else {
            return;
        };
        if !paired {
            add(&self.baseline[id]);
            return;
        }
        let mut collect = |bucket: &'a PairBucket| {
            let rows = bucket.find(id);
            if !rows.is_empty() {
                add(rows);
            }
        };
        if let Some(b) = self.exact.get(&q.action) {
            collect(b);
        }
        for n in &self.lengths {
            if let Some(b) = q.action.get(..*n).and_then(|a| self.prefixes.get(a)) {
                collect(b);
            }
        }
    }
}
// For a predicate x op bound, sort bound and find the correct contiguous slice.
#[derive(Default)]
struct NumericRows {
    build: Vec<(Arc<BigDecimal>, Id)>,
    bounds: Vec<Arc<BigDecimal>>,
    ids: Vec<Id>,
}
impl NumericRows {
    fn finish(&mut self) {
        let mut rows = std::mem::take(&mut self.build);
        rows.sort_unstable_by(|(a, i), (b, j)| a.cmp(b).then(i.cmp(j)));
        (self.bounds, self.ids) = rows.into_iter().unzip();
    }
    fn get(&self, slot: usize, value: &BigDecimal) -> &[Id] {
        if self.ids.is_empty() {
            return &[];
        }
        let less = || self.bounds.partition_point(|p| p.as_ref() < value);
        let le = || self.bounds.partition_point(|p| p.as_ref() <= value);
        match slot {
            0 => &self.ids[less()..le()], // Equals
            1 => &self.ids[le()..],       // LessThan
            2 => &self.ids[less()..],     // LessThanEquals
            3 => &self.ids[..less()],     // GreaterThan
            _ => &self.ids[..le()],       // GreaterThanEquals
        }
    }
}
fn numeric_slot(c: Cmp) -> usize {
    match c {
        Cmp::Eq => 0,
        Cmp::Lt => 1,
        Cmp::Le => 2,
        Cmp::Gt => 3,
        Cmp::Ge => 4,
    }
}
#[derive(Default)]
struct TailBucket {
    plain: Vec<Id>,
    numeric: Option<Box<HashMap<String, [NumericRows; 5]>>>,
    baseline: Option<Vec<Id>>,
    stable: bool,
}
impl TailBucket {
    fn add(
        &mut self,
        id: Id,
        anchor: Option<(&str, Cmp, Arc<BigDecimal>)>,
        bench: bool,
        stable: bool,
    ) {
        self.stable = stable;
        if stable || bench {
            self.baseline.get_or_insert_with(Vec::new).push(id);
        }
        if let Some((key, cmp, bound)) = anchor {
            let buckets = self.numeric.get_or_insert_with(Default::default);
            if !buckets.contains_key(key) {
                buckets.insert(key.to_owned(), Default::default());
            }
            buckets.get_mut(key).unwrap()[numeric_slot(cmp)]
                .build
                .push((bound, id));
        } else {
            self.plain.push(id);
        }
    }
    fn lookup<'a>(&'a self, attrs: &Attributes, numeric: bool, add: &mut impl FnMut(&'a [Id])) {
        if !numeric {
            if let Some(ids) = &self.baseline {
                add(ids);
                return;
            }
        }
        if let Some(buckets) = &self.numeric {
            for (key, by_op) in buckets.iter() {
                let v = attrs.get(key);
                // Missing/empty is false for exactly this eligible operator subset.
                if numeric && v.is_none_or(|v| matches!(v, Value::List(xs) if xs.is_empty())) {
                    continue;
                }
                // Wrong type must survive: an applicable Deny could be indeterminate.
                let parsed = if numeric {
                    v.and_then(aws::number)
                } else {
                    None
                };
                for (slot, rows) in by_op.iter().enumerate() {
                    let ids = parsed
                        .as_ref()
                        .map_or(rows.ids.as_slice(), |n| rows.get(slot, n));
                    if !ids.is_empty() {
                        // The evaluator can stop at the first Allow. Preserve its
                        // original rule order when some numeric candidates survive.
                        if self.stable {
                            if let Some(all) = &self.baseline {
                                add(all);
                            }
                            return;
                        }
                        add(ids);
                    }
                }
            }
        }
        if !self.plain.is_empty() {
            add(&self.plain);
        }
    }
}
type TailLengths = HashMap<usize, HashMap<usize, HashMap<String, TailBucket>>>;
#[derive(Default)]
struct TailIndex {
    keys: TailLengths,
    all: Vec<Id>,
}
impl TailIndex {
    fn add(
        &mut self,
        literal: String,
        tail: usize,
        id: Id,
        anchor: Option<(&str, Cmp, Arc<BigDecimal>)>,
        bench: bool,
        stable: bool,
    ) {
        self.keys
            .entry(tail)
            .or_default()
            .entry(literal.len())
            .or_default()
            .entry(literal)
            .or_default()
            .add(id, anchor, bench, stable);
        self.all.push(id);
    }
    fn finish(&mut self) {
        for widths in self.keys.values_mut() {
            for words in widths.values_mut() {
                for bucket in words.values_mut() {
                    if let Some(keys) = bucket.numeric.as_mut() {
                        for rows in keys.values_mut().flatten() {
                            rows.finish();
                        }
                    }
                }
            }
        }
    }
    fn lookup<'a>(
        &'a self,
        value: Option<&Value>,
        attrs: &Attributes,
        numeric: bool,
        add: &mut impl FnMut(&'a [Id]),
    ) {
        let value = match value {
            None => return,
            Some(Value::List(v)) if v.is_empty() => return,
            Some(Value::Text(v)) => v,
            Some(_) => {
                add(&self.all);
                return;
            }
        };
        for (tail, lengths) in &self.keys {
            let end = if *tail == 0 {
                Some(value.len())
            } else if value.is_ascii() {
                value.len().checked_sub(*tail)
            } else {
                value.char_indices().rev().nth(*tail - 1).map(|(n, _)| n)
            };
            if let Some(end) = end {
                for (n, keys) in lengths {
                    if let Some(bucket) = end
                        .checked_sub(*n)
                        .and_then(|k| value.get(k..end))
                        .and_then(|word| keys.get(word))
                    {
                        bucket.lookup(attrs, numeric, add);
                    }
                }
            }
        }
    }
}
#[derive(Default)]
struct GramPostings {
    by_word: HashMap<u64, Vec<Id>>,
    // Used for diagnostic/reference and for potentially indeterminate context values.
    all: Vec<Id>,
}
impl GramPostings {
    fn insert(&mut self, word: u64, id: Id) {
        self.by_word.entry(word).or_default().push(id);
        self.all.push(id);
    }
    fn lookup<'a>(&'a self, value: &str, add: &mut impl FnMut(&'a [Id])) {
        let mut first = None;
        let mut more = HashSet::new(); // no allocation for zero/one matching gram
        for window in value.as_bytes().windows(GRAM_BYTES) {
            let g = gram(window);
            if first == Some(g) {
                continue;
            }
            if let Some(ids) = self.by_word.get(&g) {
                if first.is_none() {
                    first = Some(g);
                    add(ids);
                } else if more.insert(g) {
                    add(ids);
                }
            }
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum BlockPosition { Prefix, Suffix, Anywhere }
#[derive(Clone, Eq, PartialEq, Hash)]
enum GateKey {
    Predicate(Clause),
    Text { key: Box<str>, text: Box<str>, negated: bool, if_exists: bool },
    DynamicText { key: Box<str>, template: Arc<Template>, negated: bool, if_exists: bool },
    Block { key: Box<str>, block: Box<str>, position: BlockPosition },
}
impl GateKey {
    fn negated_text(&self) -> bool { matches!(self,Self::Text { negated:true,.. } | Self::DynamicText { negated:true,.. }) }
    fn check(&self, attrs: &Attributes) -> Option<bool> {
        match self {
            Self::Predicate(clause) => clause.eval(attrs),
            Self::Text{key,text,negated,if_exists} => match attrs.get(key.as_ref()) {
                None => Some(*negated || *if_exists),
                Some(Value::List(v)) if v.is_empty() => Some(*negated || *if_exists),
                Some(Value::Text(v)) => Some((v == text.as_ref()) != *negated),
                _ => None,
            },
            Self::DynamicText{key,template,negated,if_exists}=>match attrs.get(key.as_ref()) {
                None=>Some(*negated||*if_exists),
                Some(Value::List(v)) if v.is_empty()=>Some(*negated||*if_exists),
                Some(Value::Text(v))=>template.is_match(v,attrs,false).map(|matched| matched!=*negated),
                _=>None,
            },
            Self::Block{key,block,position} => match attrs.get(key.as_ref()) {
                None => Some(false),
                Some(Value::List(xs)) if xs.is_empty() => Some(false),
                Some(Value::Text(v)) => Some(block_matches(v,block,*position)),
                _ => None,
            },
        }
    }
}
fn block_matches(value: &str, block: &str, position: BlockPosition) -> bool {
    fn fits(mut value: impl Iterator<Item=char>, mut pattern: impl Iterator<Item=char>) -> bool {
        pattern.all(|p| value.next().is_some_and(|v| p=='?' || p==v))
    }
    match position {
        BlockPosition::Prefix => fits(value.chars(),block.chars()),
        BlockPosition::Suffix => fits(value.chars().rev(),block.chars().rev()),
        BlockPosition::Anywhere => {
            // Consider non-overlapping and overlapping occurrences alike.
            // A fixed-block plan is never allowed to assume a unique prefix.
            let first=block.split('?').next().unwrap_or("");
            value.char_indices().any(|(start,_)| {
                let suffix=&value[start..];
                suffix.starts_with(first) && fits(suffix.chars(),block.chars())
            })
        }
    }
}
struct GroupGate {
    id: usize,
    key: Arc<GateKey>,
    child: Bucket,
}
enum GateAccess<'a> {
    Prime(&'a mut InlineMemo<Option<bool>>, &'a mut usize, &'a mut usize),
}
impl GateAccess<'_> {
    fn keep(&mut self, gate: &GroupGate, attrs: &Attributes) -> bool {
        let Self::Prime(memo,checks,_)=self;
        let result=match memo.get(gate.id) {
            Some(v)=>v,
            None=>{
                **checks+=1;
                let v=gate.key.check(attrs);
                memo.insert(gate.id,v);
                v
            },
        };
        result!=Some(false)
    }
    fn words(&mut self,n:usize){let Self::Prime(_,_,words)=self;**words+=n;}
}
#[derive(Clone,Copy,Eq,PartialEq,Hash)]
enum ExactKind { Folded, Bool, Binary, Presence, Arn, ArnPart(usize,usize), TextPrefix(usize) }
#[derive(Eq,PartialEq,Hash)]
enum ExactValue { Flag(bool), Text(String), Bytes(Vec<u8>) }
impl ExactKind {
    // Err is unknown; Ok(None) is safely false. Null checks existence
    // without imposing a type constraint, including nonempty arrays.
    fn project(self, value: Option<&Value>) -> Result<Option<ExactValue>,()> {
        let absent = value.is_none_or(|v| matches!(v,Value::List(xs) if xs.is_empty()));
        if self==Self::Presence {return Ok(Some(ExactValue::Flag(absent)));}
        if absent {return Ok(None);}
        let v=value.ok_or(())?;
        let text=|| if let Value::Text(t)=v {Ok(t.as_str())} else {Err(())};
        Ok(match self {
            Self::Folded => Some(ExactValue::Text(text()?.to_ascii_lowercase())),
            Self::Bool => Some(ExactValue::Flag(aws::boolean(v).ok_or(())?)),
            Self::Binary => Some(ExactValue::Bytes(aws::binary(v).ok_or(())?)),
            Self::Arn => {
                let t=text()?;
                aws::arn_parts(t).ok_or(())?;
                Some(ExactValue::Text(t.to_owned()))
            },
            Self::ArnPart(i,n) => aws::arn_parts(text()?).ok_or(())?[i].get(..n).map(|t|ExactValue::Text(t.to_owned())),
            Self::TextPrefix(n) => text()?.get(..n).map(|t|ExactValue::Text(t.to_owned())),
            Self::Presence => unreachable!(),
        })
    }
}
enum NativeAnchor { Text(Box<str>), Number(usize,BigDecimal), Date(usize,i128), Ip(ipnet::IpNet), Exact(ExactKind,ExactValue) }
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum NativeKind { Text, Number(usize), Date(usize), Ip, Exact(ExactKind) }
enum NativeIndex {
    Exact(ExactKind,HashMap<ExactValue,Vec<Id>>),
    Text(HashMap<Box<str>,Vec<Id>>),
    Number(usize,BTreeMap<BigDecimal,Vec<Id>>),
    Date(usize,BTreeMap<i128,Vec<Id>>),
    Ip(IpPostings),
}
struct NativeRows {
    index: NativeIndex,
    all: Vec<Id>,
    // Only materialize an alternate posting when there is a competing
    // selective wildcard route. Both contain the same rule ordinals.
    alternate: Option<Box<Bucket>>,
}
#[derive(Default)]
struct IpPostings {
    entries: HashMap<(usize,u8,u128),Vec<Id>>,
    sizes: [Vec<u8>;2],
}
fn ip_bits(ip: std::net::IpAddr) -> (usize,u128,u8) {
    match ip {
        std::net::IpAddr::V4(p)=>(0,u32::from(p) as u128,32),
        std::net::IpAddr::V6(p)=>(1,u128::from(p),128),
    }
}
fn mask_ip(v:u128,width:u8,bits:u8)->u128 {
    if bits==0 {0} else {let host=width-bits; (v>>host)<<host}
}
impl IpPostings {
    fn add(&mut self, n:ipnet::IpNet, id:Id) {
        let (family,network,_)=ip_bits(n.network());
        let p=n.prefix_len();
        if !self.sizes[family].contains(&p){self.sizes[family].push(p);}
        self.entries.entry((family,p,network)).or_default().push(id);
    }
    fn visit<'a>(&'a self, ip:std::net::IpAddr, add:&mut impl FnMut(&'a[Id])) {
        let (f,n,width)=ip_bits(ip);
        for &p in &self.sizes[f] {
            if let Some(rows)=self.entries.get(&(f,p,mask_ip(n,width,p))){add(rows);}
        }
    }
}
impl NativeAnchor {
    fn kind(&self)->NativeKind {
        match self { Self::Text(_)=>NativeKind::Text, Self::Number(op,_)=>NativeKind::Number(*op),
            Self::Date(op,_)=>NativeKind::Date(*op), Self::Ip(_)=>NativeKind::Ip, Self::Exact(k,_)=>NativeKind::Exact(*k) }
    }
}
impl NativeRows {
    fn new(kind:NativeKind)->Self {
        Self{all:Vec::new(),alternate:None,index:match kind {
            NativeKind::Exact(k)=>NativeIndex::Exact(k,HashMap::new()),
            NativeKind::Text=>NativeIndex::Text(HashMap::new()),
            NativeKind::Number(op)=>NativeIndex::Number(op,BTreeMap::new()),
            NativeKind::Date(op)=>NativeIndex::Date(op,BTreeMap::new()),
            NativeKind::Ip=>NativeIndex::Ip(IpPostings::default()),
        }}
    }
    fn insert(&mut self,bound:NativeAnchor,id:Id,alternate:Option<Box<Refinement>>) {
        if alternate.is_some() && self.alternate.is_none() {
            self.alternate=Some(Box::new(Bucket {plain:self.all.clone(),..Bucket::default()}));
        }
        if let Some(other)=&mut self.alternate {
            other.insert(id,alternate.map(|a| *a));
        }
        self.all.push(id);
        match (&mut self.index,bound) {
            (NativeIndex::Exact(_,m),NativeAnchor::Exact(_,v))=>m.entry(v).or_default().push(id),
            (NativeIndex::Text(m),NativeAnchor::Text(v))=>m.entry(v).or_default().push(id),
            (NativeIndex::Number(_,m),NativeAnchor::Number(_,v))=>m.entry(v).or_default().push(id),
            (NativeIndex::Date(_,m),NativeAnchor::Date(_,v))=>m.entry(v).or_default().push(id),
            (NativeIndex::Ip(m),NativeAnchor::Ip(v))=>m.add(v,id),
            _=>unreachable!("native kind per posting"),
        }
    }
    fn try_visit<'a>(&'a self, value:Option<&Value>, add:&mut impl FnMut(&'a [Id])) -> bool {
        if let NativeIndex::Exact(kind,map)=&self.index {
            return match kind.project(value) {
                Ok(Some(v)) => {
                    if let Some(ids)=map.get(&v) {
                        if self.alternate.is_some() && ids.len()>self.all.len().div_ceil(8).saturating_add(32) {return false;}
                        add(ids);
                    }
                    true
                },
                Ok(None)=>true,
                Err(())=>false,
            };
        }
        let Some(value)=value else{return true;};
        if matches!(value,Value::List(xs) if xs.is_empty()){return true;}
        let dense = |n| n>self.all.len().div_ceil(8).saturating_add(32);
        match &self.index {
            NativeIndex::Exact(..)=>unreachable!(),
            NativeIndex::Text(m)=>match value {
                Value::Text(v)=>{
                    if let Some(ids)=m.get(v.as_str()){
                        if self.alternate.is_some() && dense(ids.len()) { return false; }
                        add(ids);
                    }
                    true
                },
                _=>false,
            },
            NativeIndex::Number(op,m)=>aws::number(value).is_some_and(|n| range_visit(*op,m,&n,&self.all,add)),
            NativeIndex::Date(op,m)=>aws::date(value).is_some_and(|n| range_visit(*op,m,&n,&self.all,add)),
            NativeIndex::Ip(m)=>match value {
                Value::Text(v)=>if let Ok(ip)=v.parse() {
                    if self.alternate.is_none() { m.visit(ip,add); return true; }
                    let mut pieces=Vec::new();
                    let mut n=0;
                    m.visit(ip,&mut |ids| {n+=ids.len();pieces.push(ids);});
                    if dense(n) {return false;}
                    for ids in pieces {add(ids);}
                    true
                } else { false },
                _=>false,
            },
        }
    }
}
fn range_visit<'a,T: Ord>(slot:usize,m:&'a BTreeMap<T,Vec<Id>>, value:&T, all:&'a [Id],
                         add:&mut impl FnMut(&'a [Id])) -> bool {
    use std::ops::Bound::{Excluded,Included,Unbounded};
    // For a predicate x op pivot, the index is ordered by pivot, not x.
    let selected=match slot {
        0=>(Included(value),Included(value)),
        1=>(Excluded(value),Unbounded),
        2=>(Included(value),Unbounded),
        3=>(Unbounded,Excluded(value)),
        4=>(Unbounded,Included(value)),
        _=>unreachable!(),
    };
    let mut first=None;
    let mut extra=Vec::new();
    let mut n=0;
    for (_,ids) in m.range(selected) {
        n+=ids.len();
        // If the filter is dense, a full stable posting is cheaper than a
        // many-way merge. This is only a plan choice, not a rule-scan limit.
        if n>all.len().div_ceil(8).saturating_add(32) { return false; }
        if first.is_none() { first=Some(ids.as_slice()); }
        else { extra.push(ids.as_slice()); }
    }
    if let Some(ids)=first { add(ids); }
    for ids in extra { add(ids); }
    true
}
// Both axes cover exactly the same local ordinal universe. Unindexable
// rules are left in other postings, so an axis never excludes a rule that
// lacks its predicate. Unknown scalar inputs select the whole axis.
#[derive(Eq,PartialEq,Hash)]
struct ComboKey {
    a_key: Box<str>,
    a_kind: NativeKind,
    b_key: Box<str>,
    b_kind: NativeKind,
}
// Each immutable bitmap shares the exact same local ordinal universe. A
// posting is dense only if a full bitmap costs no more than its ID array.
type Words = Arc<[u64]>;
type BitmapPool = HashSet<Words>;
fn intern_words(pool: &mut BitmapPool, bits: &[u64]) -> Words {
    if let Some(found) = pool.get(bits) {
        return Arc::clone(found);
    }
    let bits: Words = Arc::from(bits);
    pool.insert(Arc::clone(&bits));
    bits
}
fn set_words(bits: &mut [u64], ids: &[Id]) {
    for &id in ids {
        bits[id / 64] |= 1 << (id % 64);
    }
}
enum PackedPosting {
    Sparse(Box<[Id]>),
    Dense { words: Words, len: usize },
}
impl PackedPosting {
    fn new(ids: Vec<Id>, width: usize, pool: &mut BitmapPool) -> Self {
        if ids.len() < width || ids.len() < 64 {
            return Self::Sparse(ids.into_boxed_slice());
        }
        let mut words = vec![0; width];
        set_words(&mut words, &ids);
        Self::Dense { words: intern_words(pool, &words), len: ids.len() }
    }
}
struct RangePostings<T> {
    thresholds: Vec<(T, usize)>,
    ordinals: Vec<Id>,
    // Cumulative masks spaced by at least one bitmap's worth of IDs.
    // There are at most N/width masks; memory remains linear even if every
    // rule has a different threshold. The final partial block stays sparse.
    checkpoints: Vec<(usize, Words)>,
}
impl<T: Ord> RangePostings<T> {
    fn build(op: usize, raw: BTreeMap<T, Vec<Id>>, width: usize, n: usize, pool: &mut BitmapPool) -> Self {
        let mut out = Self {
            thresholds: Vec::with_capacity(raw.len()),
            ordinals: Vec::with_capacity(n),
            checkpoints: Vec::new(),
        };
        let mut cumulative = vec![0; width];
        let mut prior = 0;
        let mut add = |(threshold, ids): (T, Vec<Id>)| {
            out.ordinals.extend(ids);
            let end = out.ordinals.len();
            out.thresholds.push((threshold, end));
            if end != n && end - prior >= width.max(64) {
                set_words(&mut cumulative, &out.ordinals[prior..end]);
                out.checkpoints.push((end, intern_words(pool, &cumulative)));
                prior = end;
            }
        };
        if matches!(op, 1 | 2) { raw.into_iter().rev().for_each(&mut add); }
        else { raw.into_iter().for_each(&mut add); }
        out
    }
    fn lookup(&self, op: usize, value: &T) -> Axis<'_> {
        let pos = self.thresholds.partition_point(|(pivot, _)| match op {
            1 => pivot > value,
            2 => pivot >= value,
            3 => pivot < value,
            4 => pivot <= value,
            _ => unreachable!(),
        });
        let end = if pos == 0 { 0 } else { self.thresholds[pos - 1].1 };
        if end == self.ordinals.len() { return Axis::All; }
        let mut out = AxisParts::default();
        let checkpoint = self.checkpoints.partition_point(|(count, _)| *count <= end);
        let start = if checkpoint != 0 {
            let (count, words) = &self.checkpoints[checkpoint - 1];
            out.add_dense(words, *count);
            *count
        } else { 0 };
        out.add_sparse(&self.ordinals[start..end], false);
        Axis::Parts(out)
    }
}
enum CompiledRange<T> {
    Equal(BTreeMap<T, PackedPosting>),
    Threshold(usize, RangePostings<T>),
}
impl<T: Ord> CompiledRange<T> {
    fn new(op: usize, raw: BTreeMap<T, Vec<Id>>, width: usize, n: usize, pool: &mut BitmapPool) -> Self {
        if op == 0 {
            Self::Equal(raw.into_iter().map(|(k, ids)| (k, PackedPosting::new(ids, width, pool))).collect())
        } else {
            Self::Threshold(op, RangePostings::build(op, raw, width, n, pool))
        }
    }
    fn lookup(&self, value: &T) -> Axis<'_> {
        match self {
            Self::Equal(m) => Axis::posting(m.get(value)),
            Self::Threshold(op, r) => r.lookup(*op, value),
        }
    }
}
enum CompiledAxis {
    Exact(ExactKind,HashMap<ExactValue,PackedPosting>),
    Text(HashMap<Box<str>, PackedPosting>),
    Number(CompiledRange<BigDecimal>),
    Date(CompiledRange<i128>),
    Ip(HashMap<(usize,u8,u128), PackedPosting>, [Vec<u8>;2]),
}
impl CompiledAxis {
    fn new(raw: NativeIndex, n: usize, pool: &mut BitmapPool) -> Self {
        let width = n.div_ceil(64);
        match raw {
            NativeIndex::Exact(k,m)=>Self::Exact(k,m.into_iter().map(|(v,ids)|(v,PackedPosting::new(ids,width,pool))).collect()),
            NativeIndex::Text(m) => Self::Text(m.into_iter().map(|(v, ids)| (v, PackedPosting::new(ids, width, pool))).collect()),
            NativeIndex::Number(op,m) => Self::Number(CompiledRange::new(op, m, width, n, pool)),
            NativeIndex::Date(op,m) => Self::Date(CompiledRange::new(op, m, width, n, pool)),
            NativeIndex::Ip(m) => Self::Ip(m.entries.into_iter().map(|(k, ids)| (k, PackedPosting::new(ids, width, pool))).collect(), m.sizes),
        }
    }
    fn axis(&self, value: Option<&Value>, n: usize) -> Axis<'_> {
        if let Self::Exact(kind,map)=self {
            return match kind.project(value) {
                Ok(Some(v))=> {
                    let out=Axis::posting(map.get(&v));
                    if matches!(&out,Axis::Parts(p) if p.len==n) {Axis::All} else {out}
                },
                Ok(None)=>Axis::empty(),
                Err(())=>Axis::All,
            };
        }
        let Some(value) = value else { return Axis::empty(); };
        // Only enabled positive scalar predicates use this index. Wrong
        // shape/type must remain possible (and can be Indeterminate).
        if matches!(value, Value::List(xs) if xs.is_empty()) { return Axis::empty(); }
        let out = match self {
            Self::Exact(..)=>unreachable!(),
            Self::Text(m) => match value {
                Value::Text(v) => Axis::posting(m.get(v.as_str())),
                _ => Axis::All,
            },
            Self::Number(m) => aws::number(value).map_or(Axis::All, |v| m.lookup(&v)),
            Self::Date(m) => aws::date(value).map_or(Axis::All, |v| m.lookup(&v)),
            Self::Ip(m, sizes) => {
                let Value::Text(v) = value else { return Axis::All; };
                let Ok(ip) = v.parse() else { return Axis::All; };
                let (f, addr, width) = ip_bits(ip);
                let mut parts = AxisParts::default();
                for &p in &sizes[f] {
                    if let Some(rows) = m.get(&(f, p, mask_ip(addr, width, p))) {
                        parts.add(rows);
                    }
                }
                Axis::Parts(parts)
            }
        };
        if matches!(&out, Axis::Parts(p) if p.len == n) { Axis::All } else { out }
    }
}
#[derive(Default)]
struct AxisParts<'a> {
    dense: Option<&'a Words>,
    more_dense: Vec<&'a Words>,
    sparse: Option<&'a [Id]>,
    more_sparse: Vec<&'a [Id]>,
    sparse_unsorted: bool,
    len: usize,
}
impl<'a> AxisParts<'a> {
    fn add(&mut self, p: &'a PackedPosting) {
        match p {
            PackedPosting::Sparse(ids) => self.add_sparse(ids, true),
            PackedPosting::Dense {words,len} => self.add_dense(words, *len),
        }
    }
    fn add_dense(&mut self, words: &'a Words, count: usize) {
        if self.dense.is_none() { self.dense = Some(words); }
        else { self.more_dense.push(words); }
        self.len += count;
    }
    fn add_sparse(&mut self, ids: &'a [Id], sorted: bool) {
        if ids.is_empty() { return; }
        if self.sparse.is_none() { self.sparse = Some(ids); }
        else { self.more_sparse.push(ids); }
        self.sparse_unsorted |= !sorted;
        self.len += ids.len();
    }
    fn word(&self, k: usize) -> u64 {
        self.more_dense.iter().fold(self.dense.map_or(0, |w| w[k]), |u, w| u | w[k])
    }
    fn contains_dense(&self, id: Id) -> bool {
        self.word(id / 64) & (1 << (id % 64)) != 0
    }
    fn sorted_sparse(&self) -> std::borrow::Cow<'a, [Id]> {
        let first = self.sparse.unwrap_or(&[]);
        if self.more_sparse.is_empty() && !self.sparse_unsorted {
            return std::borrow::Cow::Borrowed(first);
        }
        let mut ids: Vec<_> = first.iter().chain(self.more_sparse.iter().flat_map(|ids| ids.iter())).copied().collect();
        ids.sort_unstable();
        std::borrow::Cow::Owned(ids)
    }
}
enum Axis<'a> { All, Parts(AxisParts<'a>) }
impl<'a> Axis<'a> {
    fn empty() -> Self { Self::Parts(AxisParts::default()) }
    fn posting(p: Option<&'a PackedPosting>) -> Self {
        let mut out = AxisParts::default();
        if let Some(p) = p { out.add(p); }
        Self::Parts(out)
    }
}
enum ComboAxes {
    Loading(Box<(NativeRows, NativeRows)>),
    Ready(Box<(CompiledAxis, CompiledAxis)>),
}
struct ComboRows {
    all: Vec<Id>,
    axes: Option<ComboAxes>,
}
impl ComboRows {
    fn new(key: &ComboKey) -> Self {
        Self { all: Vec::new(), axes: Some(ComboAxes::Loading(Box::new((NativeRows::new(key.a_kind), NativeRows::new(key.b_kind))))) }
    }
    fn insert(&mut self, id: Id, x: NativeAnchor, y: NativeAnchor) {
        let local = self.all.len();
        self.all.push(id);
        let Some(ComboAxes::Loading(raw)) = &mut self.axes else { unreachable!("published combination"); };
        raw.0.insert(x, local, None);
        raw.1.insert(y, local, None);
    }
    fn finish(&mut self) {
        let Some(ComboAxes::Loading(raw)) = self.axes.take() else { unreachable!("already finalized"); };
        let (x, y) = *raw;
        let mut pool = BitmapPool::new();
        self.axes = Some(ComboAxes::Ready(Box::new((
            CompiledAxis::new(x.index, self.all.len(), &mut pool),
            CompiledAxis::new(y.index, self.all.len(), &mut pool),
        ))));
    }
    fn intersect(&self, key: &ComboKey, attrs: &Attributes, gate: &mut GateAccess<'_>) -> PostPart<'_> {
        let Some(ComboAxes::Ready(axes)) = &self.axes else { unreachable!("combination not finalized"); };
        let n = self.all.len();
        // Fallback always preserves a full superset. It limits planner work,
        // not the number of policies considered by the precise evaluator.
        let crossover = n.div_ceil(4).saturating_add(32);
        let x = axes.0.axis(attrs.get(key.a_key.as_ref()), n);
        if matches!(&x, Axis::Parts(p) if p.len == 0) { return PostPart::Borrowed(&[]); }
        let y = axes.1.axis(attrs.get(key.b_key.as_ref()), n);
        if matches!(&y, Axis::Parts(p) if p.len == 0) { return PostPart::Borrowed(&[]); }
        let mut out = Vec::new();
        match (x, y) {
            (Axis::All, Axis::All) => return PostPart::Borrowed(&self.all),
            (Axis::Parts(p), Axis::All) | (Axis::All, Axis::Parts(p)) => {
                if p.len > crossover { return PostPart::Borrowed(&self.all); }
                out.extend_from_slice(&p.sorted_sparse());
                if p.dense.is_some() {
                    for k in 0..n.div_ceil(64) { append_bits(&mut out, k, p.word(k)); }
                }
            }
            (Axis::Parts(a), Axis::Parts(b)) => {
                if a.len.saturating_add(b.len).saturating_sub(n) > crossover {
                    return PostPart::Borrowed(&self.all);
                }
                // Exact equality is checked at build-time by content interning.
                if a.len == b.len && a.len > crossover && a.sparse.is_none() && b.sparse.is_none()
                    && a.more_dense.is_empty() && b.more_dense.is_empty()
                    && a.dense.zip(b.dense).is_some_and(|(x,y)| Arc::ptr_eq(x, y)) {
                    return PostPart::Borrowed(&self.all);
                }
                if a.dense.is_some() && b.dense.is_some() {
                    let mut words = 0;
                    let (ax, bx) = (a.dense.unwrap(), b.dense.unwrap());
                    let mut push = |k, hits: u64| {
                        words += 1;
                        if hits != 0 {
                            if out.len() + hits.count_ones() as usize > crossover { return false; }
                            append_bits(&mut out, k, hits);
                        }
                        true
                    };
                    let complete = if a.more_dense.is_empty() && b.more_dense.is_empty() {
                        ax.iter().zip(bx.iter()).enumerate().all(|(k, (&x, &y))| push(k, x & y))
                    } else {
                        (0..n.div_ceil(64)).all(|k| push(k, a.word(k) & b.word(k)))
                    };
                    gate.words(words);
                    if !complete { return PostPart::Borrowed(&self.all); }
                }
                if a.sparse.is_some() || b.sparse.is_some() {
                    let xs = a.sorted_sparse();
                    let ys = b.sorted_sparse();
                    for &id in xs.iter() {
                        if b.contains_dense(id) || ys.binary_search(&id).is_ok() { out.push(id); }
                    }
                    // Sparse and dense pieces are disjoint on each axis.
                    for &id in ys.iter() {
                        if a.contains_dense(id) { out.push(id); }
                    }
                    if out.len() > crossover { return PostPart::Borrowed(&self.all); }
                }
            }
        }
        out.sort_unstable();
        for id in &mut out { *id = self.all[*id]; }
        PostPart::Owned(out)
    }
}
fn append_bits(ids: &mut Vec<Id>, word: usize, mut bits: u64) {
    while bits != 0 {
        ids.push(word * 64 + bits.trailing_zeros() as usize);
        bits &= bits - 1;
    }
}

enum Refinement {
    Combo {key:ComboKey,x:NativeAnchor,y:NativeAnchor},
    Native { key:Box<str>, index:NativeAnchor, alternate:Option<Box<Refinement>> },
    Gram(GramSource, u64),
    Ordered { key: Box<str>, fragments: Vec<Box<str>>, action_bits: u128 },
    Tail { key: Box<str>, word: Box<str>, length_after: usize, inner: Option<Box<Refinement>> },
    Gate { id: usize, key: Arc<GateKey>, inner: Option<Box<Refinement>> },
}
#[derive(Default)]
struct OrderNode {
    action_bits: u128,
    children: Vec<(Box<str>, usize)>,
    ids: Vec<Id>,
}
struct OrderedPostings {
    nodes: Vec<OrderNode>,
    all: Vec<Id>,
    // Wildcard-only postings cannot benefit from any action guard.
    all_unprunable: bool,
}
impl Default for OrderedPostings {
    fn default() -> Self {
        Self { nodes: vec![OrderNode::default()], all: Vec::new(), all_unprunable: true }
    }
}
impl OrderedPostings {
    fn insert(&mut self, fragments: Vec<Box<str>>, id: Id, action_bits: u128) {
        let mut at = 0;
        self.all_unprunable &= action_bits == u128::MAX;
        for frag in fragments {
            self.nodes[at].action_bits |= action_bits;
            if let Some((_, child)) = self.nodes[at].children.iter().find(|(s, _)| *s == frag) {
                at = *child;
            } else {
                let child = self.nodes.len();
                self.nodes.push(OrderNode::default());
                self.nodes[at].children.push((frag, child));
                at = child;
            }
        }
        self.nodes[at].action_bits |= action_bits;
        self.nodes[at].ids.push(id);
        self.all.push(id);
    }
    fn visit<'a>(&'a self, value: &str, action_bit: Option<u128>, add: &mut impl FnMut(&'a [Id])) {
        let guard = action_bit.filter(|_| !self.all_unprunable);
        if guard.is_some_and(|bit| self.nodes[0].action_bits & bit == 0) {
            return;
        }
        if let Some(bit) = guard {
            self.walk::<true>(value, bit, add);
        } else {
            self.walk::<false>(value, 0, add);
        }
    }
    fn walk<'a, const MASKED: bool>(&'a self, value: &str, action_bit: u128, add: &mut impl FnMut(&'a [Id])) {
        // Along each path, taking the earliest end of a literal run is complete
        // for the necessary subsequence test: it can only leave more suffix
        // for all subsequent runs. Byte offsets are UTF-8 boundaries.
        let mut stack = vec![(0, 0)];
        let mut selected = Vec::new();
        let mut found = 0usize;
        let mut probes = 0usize;
        while let Some((node, from)) = stack.pop() {
            let node = &self.nodes[node];
            if !node.ids.is_empty() {
                found += node.ids.len();
                // Selectivity crossover, not a cap on evaluation. For a dense
                // hit, a merge of thousands of tiny postings costs more than
                // the existing sorted posting. Do not emit a partial subset.
                if found > self.all.len().div_ceil(32).saturating_add(8) {
                    add(&self.all);
                    return;
                }
                selected.push(node.ids.as_slice());
            }
            for (frag, child) in &node.children {
                // Work accounting includes visited edges even when the cheap
                // guard eliminates them; only surviving branches scan text.
                probes += 1;
                // Fall back before trie walking becomes an appreciable
                // fraction of walking the original posting. The small
                // intercept leaves room for sparse paths with many
                // siblings. This does not bound verdict work.
                if probes > self.all.len().div_ceil(64).saturating_add(512) {
                    add(&self.all);
                    return;
                }
                if MASKED && self.nodes[*child].action_bits & action_bit == 0 {
                    continue;
                }
                if let Some(n) = value[from..].find(frag.as_ref()) {
                    stack.push((*child, from + n + frag.len()));
                }
            }
        }
        for ids in selected { add(ids); }
    }
}
#[derive(Default)]
struct RefinedPostings {
    grams: HashMap<GramSource, GramPostings>,
    ordered: HashMap<Box<str>, OrderedPostings>,
    tails: HashMap<Box<str>, TailShapes>,
    gates: HashMap<usize, GroupGate>,
    native: HashMap<(Box<str>,NativeKind),NativeRows>,
    combos: HashMap<ComboKey,ComboRows>,
}
type TailShapes = HashMap<usize, HashMap<usize, HashMap<Box<str>, Bucket>>>;
#[derive(Default)]
struct Bucket {
    plain: Vec<Id>,
    refined: Option<Box<RefinedPostings>>,
}
impl Bucket {
    fn insert(&mut self, id: Id, selected: Option<Refinement>) {
        match selected {
            Some(Refinement::Combo {key,x,y}) => {
                let combos=&mut self.refined.get_or_insert_with(Default::default).combos;
                if let Some(row)=combos.get_mut(&key) {row.insert(id,x,y);}
                else {let mut row=ComboRows::new(&key);row.insert(id,x,y);combos.insert(key,row);}
            }
            Some(Refinement::Native {key,index,alternate}) => {
                let k=index.kind();
                self.refined.get_or_insert_with(Default::default).native.entry((key,k))
                    .or_insert_with(|| NativeRows::new(k)).insert(index,id,alternate);
            }
            Some(Refinement::Gram(source, word)) => self.refined.get_or_insert_with(Default::default)
                .grams.entry(source).or_default().insert(word, id),
            Some(Refinement::Ordered {key, fragments, action_bits}) => self.refined.get_or_insert_with(Default::default)
                .ordered.entry(key).or_default().insert(fragments, id, action_bits),
            Some(Refinement::Tail {key, word, length_after, inner}) => self.refined.get_or_insert_with(Default::default)
                .tails.entry(key).or_default().entry(length_after).or_default()
                .entry(word.len()).or_default().entry(word).or_default().insert(id, inner.map(|v| *v)),
            Some(Refinement::Gate {id: gate_id, key, inner}) => self.refined.get_or_insert_with(Default::default)
                .gates.entry(gate_id).or_insert_with(|| GroupGate { id:gate_id, key, child:Bucket::default() })
                .child.insert(id, inner.map(|v| *v)),
            None => self.plain.push(id),
        }
    }
    fn finish(&mut self) {
        let Some(r) = &mut self.refined else { return; };
        for combo in r.combos.values_mut() { combo.finish(); }
        for gate in r.gates.values_mut() { gate.child.finish(); }
        for native in r.native.values_mut() {
            if let Some(child) = &mut native.alternate { child.finish(); }
        }
        for widths in r.tails.values_mut() {
            for buckets in widths.values_mut() {
                for words in buckets.values_mut() {
                    for bucket in words.values_mut() { bucket.finish(); }
                }
            }
        }
    }
    // Filter inside the original posting, not between postings. If several
    // lists survive, merge by statement ID to preserve baseline traversal.
    fn visit<'a>(&'a self, tuple: &Tuple, attrs: &Attributes, enabled: bool, action_bit: Option<u128>,
                 gates: &mut GateAccess<'_>, add: &mut impl FnMut(Posting<'a>)) {
        if self.refined.is_none() {
            if !self.plain.is_empty() { add(Posting::Single(&self.plain)); }
            return;
        }
        let mut first:Option<PostPart<'a>> = None;
        let mut rest = Vec::new();
        let mut collect = |part:PostPart<'a>| {
            if part.len()==0 { return; }
            if let Some(initial)=first.take() {rest.push(initial);}
            if rest.is_empty(){first=Some(part);}else{rest.push(part);}
        };
        self.collect_into(tuple, attrs, enabled, action_bit, gates, &mut collect);
        if !rest.is_empty() { add(Posting::Merge(rest)); }
        else if let Some(initial)=first {
            add(match initial {PostPart::Borrowed(ids)=>Posting::Single(ids),PostPart::Owned(ids)=>Posting::Owned(ids)});
        }
    }
    fn collect_into<'a>(&'a self, tuple: &Tuple, attrs: &Attributes, enabled: bool,
                       action_bit: Option<u128>, gates: &mut GateAccess<'_>, collect: &mut impl FnMut(PostPart<'a>)) {
        let Some(refined) = &self.refined else { collect(PostPart::Borrowed(&self.plain)); return; };
        collect(PostPart::Borrowed(&self.plain));
        for (source, postings) in &refined.grams {
            if !enabled {
                collect(PostPart::Borrowed(&postings.all));
                continue;
            }
            match source {
                GramSource::Action => postings.lookup(&tuple.action, &mut |v|collect(PostPart::Borrowed(v))),
                GramSource::Resource => postings.lookup(&tuple.resource, &mut |v|collect(PostPart::Borrowed(v))),
                GramSource::Context(key) => match attrs.get(key) {
                    Some(Value::Text(s)) => postings.lookup(s, &mut |v|collect(PostPart::Borrowed(v))),
                    None => (),
                    Some(Value::List(v)) if v.is_empty() => (),
                    Some(_) => collect(PostPart::Borrowed(&postings.all)),
                },
            }
        }
        for (key, postings) in &refined.ordered {
            if !enabled {
                collect(PostPart::Borrowed(&postings.all));
                continue;
            }
            match attrs.get(key.as_ref()) {
                Some(Value::Text(s)) => postings.visit(s, action_bit, &mut |v|collect(PostPart::Borrowed(v))),
                None => (),
                Some(Value::List(v)) if v.is_empty() => (),
                // Wrong-typed scalar input can make a rule indeterminate.
                // It must use the full original postings, never prune it.
                Some(_) => collect(PostPart::Borrowed(&postings.all)),
            }
        }
        for (key, shapes) in &refined.tails {
            match (enabled, attrs.get(key.as_ref())) {
                (true, None) => (),
                (true, Some(Value::List(v))) if v.is_empty() => (),
                (true, Some(Value::Text(value))) => {
                    for (tail, widths) in shapes {
                        let end = if *tail == 0 { Some(value.len()) }
                            else if value.is_ascii() { value.len().checked_sub(*tail) }
                            else { value.char_indices().rev().nth(*tail - 1).map(|(end, _)| end) };
                        if let Some(end) = end {
                            for (n, choices) in widths {
                                if let Some(bucket) = end.checked_sub(*n).and_then(|k| value.get(k..end))
                                    .and_then(|s| choices.get(s)) {
                                    bucket.collect_into(tuple, attrs, enabled, action_bit, gates, collect);
                                }
                            }
                        }
                    }
                }
                _ => {
                    // Wrong type is not proven false; retain all possible
                    // indeterminate witnesses and preserve their order.
                    for widths in shapes.values() {
                        for choices in widths.values() {
                            for bucket in choices.values() {
                                bucket.collect_into(tuple, attrs, enabled, action_bit, gates, collect);
                            }
                        }
                    }
                }
            }
        }
        for ((key,_),rows) in &refined.native {
            if !enabled { collect(PostPart::Borrowed(&rows.all)); continue; }
            if !rows.try_visit(attrs.get(key.as_ref()),&mut |v|collect(PostPart::Borrowed(v))) {
                if let Some(other)=&rows.alternate {
                    other.collect_into(tuple,attrs,enabled,action_bit,gates,collect);
                } else {
                    collect(PostPart::Borrowed(&rows.all));
                }
            }
        }
        for (key,rows) in &refined.combos {
            if !enabled {collect(PostPart::Borrowed(&rows.all));}
            else {collect(rows.intersect(key,attrs,gates));}
        }
        for gate in refined.gates.values() {
            if !enabled || gates.keep(gate,attrs) {
                gate.child.collect_into(tuple, attrs, enabled, action_bit, gates, collect);
            }
        }

    }
}

#[derive(Default)]
struct Index {
    paired: PairIndex,
    suffix: HashMap<String, TailIndex>,
    reference: Option<Box<Index>>,
    actions: TextIndex,
    resources: TextIndex,
    args: HashMap<String, HashMap<String, Vec<Id>>>,
    fallback: Bucket,
    total: usize,
}
impl Index {
    fn add(&mut self, anchors: Option<Vec<Anchor>>, id: Id) {
        self.add_bucket(anchors, id, None);
    }
    fn add_bucket(&mut self, anchors: Option<Vec<Anchor>>, id: Id, mut refinement: Option<Refinement>) {
        self.total += 1;
        debug_assert!(refinement.is_none() || matches!(anchors.as_deref(), None | Some([Anchor::Action(..) | Anchor::Resource(..)])));
        if let Some(anchors) = anchors {
            for k in anchors {
                match k {
                    Anchor::Action(s, p) => self.actions.push(s, p, id, refinement.take()),
                    Anchor::Resource(s, p) => self.resources.push(s, p, id, refinement.take()),
                    Anchor::FixedTail(..) | Anchor::Gram(..) => unreachable!("specialized anchor"),
                    Anchor::RequiredText(k, v) => self
                        .args
                        .entry(k)
                        .or_default()
                        .entry(v)
                        .or_default()
                        .push(id),
                }
            }
        } else {
            self.fallback.insert(id, refinement);
        }
    }
    fn lookup<'a>(
        &'a self, t: &Tuple, a: &Attributes, paired: bool, suffix: bool, numeric: bool,
        action_bit: Option<u128>, gates: &mut GateAccess<'_>, add: &mut impl FnMut(Posting<'a>),
    ) {
        if suffix {
            for (k, index) in &self.suffix {
                index.lookup(a.get(k), a, numeric, &mut |ids| add(Posting::Single(ids)));
            }
        } else if let Some(reference) = &self.reference {
            reference.lookup(t, a, paired, false, false, action_bit, gates, add);
        }
        self.paired.lookup(t, paired, &mut |ids| add(Posting::Single(ids)));
        self.actions.collect(&t.action, &mut |b| b.visit(t, a, suffix, action_bit, gates, add));
        self.resources.collect(&t.resource, &mut |b| b.visit(t, a, suffix, action_bit, gates, add));
        for (k, index) in &self.args {
            if let Some(Value::Text(v)) = a.get(k) {
                if let Some(ids) = index.get(v) { add(Posting::Single(ids)); }
            }
        }
        self.fallback.visit(t, a, suffix, action_bit, gates, add);
    }
}
#[derive(Default)]
struct Group {
    deny: Index,
    allow: Index,
}
// A native usize ordinal addresses an immutable, snapshot-local bit.
// No 32-bit statement ID cap and no request-size/backend dispatch.
#[derive(Default)]
struct ActionBits {
    always_visit: Vec<u64>,
    exact: HashMap<String, HashMap<usize, u64>>,
}
#[derive(Clone, Copy)]
struct ActionMask<'a> {
    always_visit: &'a [u64],
    exact: Option<&'a HashMap<usize, u64>>,
}
impl ActionBits {
    fn build(rules: &[Rule]) -> Self {
        let mut out = Self {
            always_visit: vec![0; rules.len().div_ceil(64)],
            exact: HashMap::new(),
        };
        for (id, rule) in rules.iter().enumerate() {
            let (word, bit) = (id / 64, 1u64 << (id % 64));
            if rule.action.inverted
                || rule
                    .action
                    .items
                    .iter()
                    .any(|p| !matches!(p, Pattern::Exact(_)))
            {
                out.always_visit[word] |= bit;
            } else {
                for pattern in &rule.action.items {
                    if let Pattern::Exact(action) = pattern {
                        if !out.exact.contains_key(action) {
                            out.exact.insert(action.clone(), HashMap::new());
                        }
                        *out.exact.get_mut(action).unwrap().entry(word).or_default() |= bit;
                    }
                }
            }
        }
        out
    }
    fn mask(&self, action: &str) -> ActionMask<'_> {
        ActionMask {
            always_visit: &self.always_visit,
            exact: self.exact.get(action),
        }
    }
}
impl ActionMask<'_> {
    fn word(&self, word: usize) -> u64 {
        self.always_visit[word] | self.exact.and_then(|m| m.get(&word)).copied().unwrap_or(0)
    }
}

// Stream posting ranges through one wordwise AND interface. A posting is normally
// sorted, but a numeric threshold slice may be arbitrarily ordered by ordinal.
// Flush before a repeated or decreasing bit to preserve exact evaluator order.
struct BitmapPosting<'a> {
    ids: &'a [Id],
    mask: ActionMask<'a>,
    word: usize,
    bits: u64,
}
impl<'a> BitmapPosting<'a> {
    fn new(ids: &'a [Id], mask: ActionMask<'a>) -> Self {
        Self {
            ids,
            mask,
            word: 0,
            bits: 0,
        }
    }
}
impl Iterator for BitmapPosting<'_> {
    type Item = Id;
    fn next(&mut self) -> Option<Id> {
        loop {
            if self.bits != 0 {
                let bit = self.bits.trailing_zeros() as usize;
                self.bits &= self.bits - 1;
                return Some(self.word * 64 + bit);
            }
            let (&id, mut rest) = self.ids.split_first()?;
            let word = id / 64;
            let mut last = id % 64;
            let mut bits = 1 << last;
            while let Some((&next, tail)) = rest.split_first() {
                let bit = next % 64;
                if next / 64 != word || bit <= last {
                    break;
                }
                bits |= 1 << bit;
                last = bit;
                rest = tail;
            }
            self.ids = rest;
            self.word = word;
            self.bits = bits & self.mask.word(word);
        }
    }
}
enum CandidateIter<'a> {
    Owned(std::vec::IntoIter<Id>,Option<ActionMask<'a>>),
    Bitmap(BitmapPosting<'a>),
    List(std::iter::Copied<std::slice::Iter<'a, Id>>),
}
impl Iterator for CandidateIter<'_> {
    type Item = Id;
    fn next(&mut self) -> Option<Id> {
        match self {
            Self::Bitmap(it) => it.next(),
            Self::List(it) => it.next(),
            Self::Owned(it,mask)=>it.find(|&id| mask.is_none_or(|m| (m.word(id/64)&(1u64<<(id%64)))!=0)),
        }
    }
}
fn candidates<'a>(ids: &'a [Id], action: Option<ActionMask<'a>>) -> CandidateIter<'a> {
    match action {
        Some(m) => CandidateIter::Bitmap(BitmapPosting::new(ids, m)),
        None => CandidateIter::List(ids.iter().copied()), // Diagnostic A/B only.
    }
}
#[cfg(feature="scoped-policy")]
const LARGE_SCOPED_SHARD_COUNT: usize = 64;
#[cfg(feature="scoped-policy")]
fn scoped_shard_count(documents:usize,previous_width:Option<usize>)->usize{
    // Keep a promoted layout near the threshold to avoid rebuilding every
    // shard when a small edit oscillates around 60,000 documents. A much
    // smaller snapshot can safely return to the original layout.
    if documents>=60_000 || (documents>=32_000 && previous_width==Some(LARGE_SCOPED_SHARD_COUNT)){
        LARGE_SCOPED_SHARD_COUNT
    }else{32}
}

struct ScopedShards {
    width: usize,
    hash: std::collections::hash_map::RandomState,
    owners: Vec<Arc<Snapshot>>,
}
impl ScopedShards {
    fn slot(&self, name: &str) -> usize {
        use std::hash::BuildHasher;
        (self.hash.hash_one(name) as usize) % self.width
    }
    fn identity<'a>(&'a self, name: &str) -> Option<PageRef<'a>> {
        let owner = &self.owners[self.slot(name)];
        let group = owner.groups.get(&KeyKind::Identity)?.get(name)?;
        Some(PageRef { owner, group })
    }
}

pub struct Snapshot {
    action_bits: ActionBits,
    body_alias: HashMap<Id, Id>,
    rule_gate: HashMap<Id, (usize,usize)>,
    revision: u64,
    actions: Arc<HashMap<String, Action>>,
    required: Arc<Vec<String>>,
    groups: HashMap<KeyKind, HashMap<String, Group>>,
    rules: Vec<Rule>,
    // Only populated for bounded scoped-edge bundles. Spans refer to this
    // snapshot's rules, never to positional IDs in a different generation.
    scoped_spans: Option<HashMap<String, std::ops::Range<usize>>>,
    scoped_shards: Option<Box<ScopedShards>>,
    // Only populated by scoped bundle compilation, for statements relevant
    // to a typed DNS collection. Unknown Allow can also block a child.
    #[cfg(feature="scoped-policy")]
    dns_collection_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    kube_collection_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    account_collection_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    relation_collection_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    fixed_user_account_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    group_source_projection_rules: Option<HashMap<String,Vec<Id>>>,
    #[cfg(feature="scoped-policy")]
    workspace_project_rules: Option<HashMap<String,Vec<Id>>>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    ExplicitDeny,
    ImplicitDeny,
    Indeterminate,
    Stale,
    Cancelled,
}
#[derive(Debug, Default, Serialize)]
pub struct WorkStats {
    pub deny_lookups: usize,
    pub allow_lookups: usize,
    pub body_checks: usize,
    pub resource_checks: usize,
    pub condition_checks: usize,
    pub gate_checks: usize,
    pub bitmap_words: usize,
}
#[derive(Debug, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    pub revision: u64,
    pub candidates: usize,
    pub evaluated: usize,
    #[serde(flatten)]
    pub work: WorkStats,
    #[serde(skip)]
    pub(crate) index_ns: u128,
}
// Dynamic bindings are compiled into immutable, deliberately small pages.
// One binding belongs to exactly one route/page; never duplicate a statement
// across routes (including multi-resource documents and Explain).
#[derive(Clone,Debug,Eq,Ord,PartialEq,PartialOrd)]
pub(crate) enum Route { General, Exact(String), Prefix(String) }

pub(crate) fn route_for(doc:&iam_syntax::Document)->Result<Route,String> {
    let mut common:Option<String>=None;
    let mut exact=true;
    for stmt in &doc.statements {
        let Some(res)=&stmt.resource else {return Ok(Route::General);};
        if res.inverted{return Ok(Route::General);}
        for value in &res.values {
            let p=Pattern::compile(value,false,doc.modern(),
                matches!(doc.kind, Kind::Identity|Kind::Boundary|Kind::ScopeDown))?;
            let (lit,glob)=p.literal();
            exact &= !glob;
            match &mut common{
                None=>common=Some(lit.to_owned()),
                Some(prefix)=>{
                    exact &= prefix==lit;
                    let mut n=prefix.bytes().zip(lit.bytes()).take_while(|(a,b)|a==b).count();
                    while !prefix.is_char_boundary(n){n-=1;}
                    prefix.truncate(n);
                }
            }
        }
    }
    Ok(match common{
        Some(v) if !v.is_empty()=>if exact{Route::Exact(v)}else{Route::Prefix(v)},
        _=>Route::General,
    })
}
type Pages=CowMap<u64,Arc<Snapshot>>;
#[derive(Clone,Default)]
struct ScopePages {
    general:Pages,
    exact:CowMap<String,Pages>,
    prefix:CowMap<String,Pages>,
    prefix_lengths:CowMap<usize,(usize,usize)>,
}
#[derive(Clone,Default)]
pub(crate) struct DeltaDirectory(CowMap<(KeyKind,String),ScopePages>);
impl DeltaDirectory {
    pub fn ensure(&mut self,kind:KeyKind,scope:&str) {
        if self.scope(kind,scope).is_none(){self.0.put((kind,scope.into()),ScopePages::default());}
    }
    fn scope(&self,kind:KeyKind,scope:&str)->Option<&ScopePages>{
        self.0.get_by(|(k,s)|kind.cmp(k).then_with(||scope.cmp(s)))
    }
    pub fn page(&mut self,kind:KeyKind,scope:&str,route:&Route,id:u64,index:Option<Arc<Snapshot>>) {
        let mut s=self.scope(kind,scope).cloned().unwrap_or_default();
        let put=|p:&mut Pages|if let Some(index)=index{p.put(id,index)}else{p.remove(&id)};
        match route {
            Route::General=>put(&mut s.general),
            Route::Exact(k)|Route::Prefix(k)=>{
                let prefix=matches!(route,Route::Prefix(_));
                let m=if prefix{&mut s.prefix}else{&mut s.exact};
                let existing=m.get(k);
                let mut p=existing.cloned().unwrap_or_default();
                put(&mut p);
                if prefix && existing.is_some()!=!p.is_empty(){
                    let len=k.len();
                    let count=s.prefix_lengths.get(&len).map_or(0,|&(_,n)|n);
                    let count=if p.is_empty(){count-1}else{count+1};
                    if count==0{s.prefix_lengths.remove(&len);}else{s.prefix_lengths.put(len,(len,count));}
                }
                if p.is_empty(){m.remove(k);}else{m.put(k.clone(),p);}
            }
        }
        self.0.put((kind,scope.into()),s);
    }
}
#[derive(Clone, Copy)]
struct PageRef<'a> { owner:&'a Snapshot, group:&'a Group }
struct GroupRef<'a> {
    group: Option<&'a Group>,
    pages: Vec<PageRef<'a>>,
    shard: Option<PageRef<'a>>,
    kind: KeyKind,
    scope: &'a str,
}
impl<'a> GroupRef<'a> {
    fn sources<'p>(&'p self,base:&'a Snapshot)->impl Iterator<Item=PageRef<'a>>+'p where 'a:'p {
        self.group.into_iter().map(move |group|PageRef{owner:base,group}).chain(self.shard).chain(self.pages.iter().copied())
    }
}
struct TuplePlan<'a> {
    action_bit: Option<u128>,
    action_mask: Option<ActionMask<'a>>,
    tuple: &'a Tuple,
    groups: Vec<GroupRef<'a>>,
    attrs: Attributes,
    mode: AccessMode,
}
#[derive(Clone, Copy)]
struct Overlay<'a> {
    delta: &'a DeltaDirectory,
    dead: &'a CowMap<u64,()>,
    revision: u64,
}
pub(crate) struct LiveSnapshot {
    pub base: Arc<Snapshot>,
    pub identity: IdentityGraph,
    pub delta: DeltaDirectory,
    pub dead: CowMap<u64,()>,
    pub revision: u64,
    pub statements: usize,
}
impl LiveSnapshot {
    pub fn from_base(base: Snapshot) -> Self {
        Self {revision:base.revision(),statements:base.len(),base:Arc::new(base),identity:Default::default(),delta:Default::default(),dead:Default::default()}
    }
    pub(crate) fn resolve_local_user(&self,q:&mut Request)->Result<bool,String>{
        if q.caller.kind!=CallerKind::User || !q.caller.identity_scopes.is_empty() || q.caller.role_arn.is_some() {
            return Err("local identity requires an authenticated user and forbids identity scope or role override".into());
        }
        let account=q.caller.account.as_deref().filter(|a| crate::iam_runtime::account(a))
            .ok_or("local identity requires the authenticated account")?;
        let Some(scopes)=self.identity.resolve(&q.caller.id,account) else {return Ok(false);};
        q.caller.identity_scopes=scopes.into_iter().filter(|scope|
            self.base.groups.get(&KeyKind::Identity).is_some_and(|g|g.contains_key(*scope))
            || self.delta.scope(KeyKind::Identity,scope).is_some()
        ).map(str::to_owned).collect();
        Ok(true)
    }
    pub fn revision(&self)->u64 {self.revision}
    pub fn len(&self)->usize {self.statements}
    pub(crate) fn prepare_inner<'a,const TUNED:bool,const MEASURE:bool>(
        &'a self,q:&'a mut Request,paired:bool,suffix:bool,numeric:bool,bitmap:bool,time:&mut u128,
    )->Result<Plan<'a>,String>{
        self.base.prepare_overlay::<TUNED,MEASURE>(q,paired,suffix,numeric,bitmap,time,
            (self.revision!=self.base.revision()).then_some(Overlay{delta:&self.delta,dead:&self.dead,revision:self.revision}))
    }
    pub fn prepare<'a>(&'a self,q:&'a mut Request)->Result<Plan<'a>,String> {
        self.prepare_mode(q,true)
    }
    pub fn prepare_mode<'a>(&'a self,q:&'a mut Request,paired:bool)->Result<Plan<'a>,String>{
        self.prepare_inner::<true,false>(q,paired,true,true,true,&mut 0)
    }
}
pub struct Plan<'a> {
    snapshot: &'a Snapshot,
    revision:u64,
    overlay: Option<Overlay<'a>>,
    caller: &'a Caller,
    tuples: Vec<TuplePlan<'a>>,
    measure: bool,
    paired: bool,
    suffix: bool,
    numeric: bool,
}
struct Eval<'a> {
    done: usize,
    candidates: usize,
    index_ns: u128,
    work: WorkStats,
    cancel: Option<&'a AtomicBool>,
}
impl Eval<'_> {
    fn charge(&mut self) -> Result<(), Decision> {
        if self.done % 64 == 0 && self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(Decision::Cancelled);
        }
        // No budget based on the number of statements read or evaluated.
        self.done += 1;
        Ok(())
    }
}

// Zero and one surviving slice need no heap; a k-way merge keeps the
// baseline order without touching any eliminated rules or copying rule IDs.
enum PostPart<'a>{Borrowed(&'a [Id]),Owned(Vec<Id>)}
impl<'a> PostPart<'a>{
    fn len(&self)->usize {match self{Self::Borrowed(v)=>v.len(),Self::Owned(v)=>v.len()}}
    fn ids(self,mask:Option<ActionMask<'a>>)->CandidateIter<'a> {
        match self {Self::Borrowed(v)=>candidates(v,mask),Self::Owned(v)=>CandidateIter::Owned(v.into_iter(),mask)}
    }
}
enum Posting<'a> {
    Single(&'a [Id]),
    Owned(Vec<Id>),
    Merge(Vec<PostPart<'a>>),
}
impl<'a> Posting<'a> {
    fn len(&self) -> usize {
        match self {
            Self::Single(ids) => ids.len(),
            Self::Owned(ids)=>ids.len(),
            Self::Merge(parts) => parts.iter().map(|p| p.len()).sum(),
        }
    }
    fn ids(self, mask: Option<ActionMask<'a>>) -> PostingIter<'a> {
        match self {
            Self::Single(ids) => PostingIter::Single(candidates(ids, mask)),
            Self::Owned(ids)=>PostingIter::Single(CandidateIter::Owned(ids.into_iter(),mask)),
            Self::Merge(parts) => {
                let mut iters: Vec<_> = parts.into_iter().map(|p| p.ids(mask)).collect();
                let heap = iters.iter_mut().enumerate().filter_map(|(i, it)| it.next().map(|id| Reverse((id, i)))).collect();
                PostingIter::Merge { iters, heap }
            }
        }
    }
}
enum PostingIter<'a> {
    Single(CandidateIter<'a>),
    Merge { iters: Vec<CandidateIter<'a>>, heap: BinaryHeap<Reverse<(Id, usize)>> },
}
impl Iterator for PostingIter<'_> {
    type Item = Id;
    fn next(&mut self) -> Option<Id> {
        match self {
            Self::Single(it) => it.next(),
            Self::Merge { iters, heap } => {
                let Reverse((id, i)) = heap.pop()?;
                if let Some(next) = iters[i].next() {
                    heap.push(Reverse((next, i)));
                }
                Some(id)
            }
        }
    }
}
// Borrow query-selected posting lists. Most groups use one inline slice.
#[derive(Default)]
struct PostingLists<'a> {
    inline: [Option<Posting<'a>>; 4],
    used: usize,
    overflow: Vec<Posting<'a>>,
}
impl<'a> PostingLists<'a> {
    fn push(&mut self, posting: Posting<'a>) {
        if let Some(slot) = self.inline.get_mut(self.used) {
            *slot = Some(posting);
            self.used += 1;
        } else {
            self.overflow.push(posting);
        }
    }
    fn ids(self, mask: Option<ActionMask<'a>>) -> impl Iterator<Item = Id> + 'a {
        self.inline.into_iter().flatten().chain(self.overflow)
            .flat_map(move |posting| posting.ids(mask))
    }
}
pub(crate) const COOPERATIVE_BATCH: usize = 256;

fn line(r: &mut impl BufRead, b: &mut Vec<u8>) -> Result<bool, String> {
    // Administratively provided local snapshot, not an HTTP request body.
    b.clear();
    r.read_until(b'\n', b)
        .map(|n| n != 0)
        .map_err(|e| e.to_string())
}
pub(crate) trait ScopedSource {
    fn body(&self, name:&str)->Option<&str>;
    #[cfg(feature="scoped-policy")]
    fn complete_ordered(&self)->Option<&BTreeMap<String,String>>{None}
}
impl ScopedSource for BTreeMap<String,String> {
    fn body(&self,name:&str)->Option<&str>{self.get(name).map(String::as_str)}
    #[cfg(feature="scoped-policy")]
    fn complete_ordered(&self)->Option<&BTreeMap<String,String>>{Some(self)}
}

#[cfg(feature="scoped-policy")]
pub(crate) struct CompactScopedSource {
    bytes:Box<str>,
    rows:Box<[(u32,u32)]>,
}
#[cfg(feature="scoped-policy")]
impl ScopedSource for CompactScopedSource {
    fn body(&self,name:&str)->Option<&str>{
        let i=self.rows.binary_search_by(|&(start,body)|
            self.bytes[start as usize..body as usize].cmp(name)).ok()?;
        let (_,body)=self.rows[i];
        let end=self.rows.get(i+1).map_or(self.bytes.len(),|(start,_)|*start as usize);
        Some(&self.bytes[body as usize..end])
    }
}

type ScopedPrevious<'a> = (&'a dyn ScopedSource, &'a Snapshot);
enum BindingInput<'a,R>{
    JsonLines(R),
    #[cfg_attr(not(feature="scoped-policy"),allow(dead_code))]
    Scoped {
        rows: Box<dyn Iterator<Item = (&'a String, &'a String)> + 'a>,
        keep_spans: bool,
        previous: Option<ScopedPrevious<'a>>,
    },
}
struct BuildRow<'a>{
    kind:Kind,
    scope:String,
    doc:&'a str,
    binding_seq:u64,
    compiled: Option<&'a [Rule]>,
}
impl<R:BufRead> BindingInput<'_,R>{
    fn next<'a>(&'a mut self,buf:&'a mut Vec<u8>,l:usize)->Result<Option<BuildRow<'a>>,String>{
        match self{
            Self::JsonLines(reader)=>{
                if !line(reader,buf)?{return Ok(None);}
                let binding:Binding=serde_json::from_slice(buf).map_err(|e|format!("line {l}: {e}"))?;
                if !identifier(&binding.scope){return Err(format!("line {l}: invalid policy scope"));}
                let kind=Kind::parse(&binding.kind)?;
                Ok(Some(BuildRow{kind,scope:binding.scope,doc:binding.policy.get(),binding_seq:binding.binding_seq,compiled:None}))
            }
            Self::Scoped{rows,previous,..}=>{
                let Some((scope,doc))=rows.next() else{return Ok(None);};
                if !identifier(scope){return Err(format!("line {l}: invalid policy scope"));}
                let compiled = previous.and_then(|(old, snapshot)| {
                    if old.body(scope)? != doc { return None; }
                    let span = snapshot.scoped_spans.as_ref()?.get(scope)?.clone();
                    snapshot.rules.get(span)
                });
                Ok(Some(BuildRow{kind:Kind::Identity,scope:scope.clone(),doc,binding_seq:0,compiled}))
            }
        }
    }
}
impl Snapshot {
    #[cfg(feature="control")]
    pub(crate) fn has_review_action(&self, action:&str)->bool {
        self.actions.contains_key(&action.to_ascii_lowercase())
    }
    pub fn load(mut r: impl BufRead) -> Result<Self, String> {
        let build_started = Instant::now();
        let instrument = std::env::var("IAM_BENCH_PHASES").as_deref() == Ok("1");
        let mut b = Vec::new();
        if !line(&mut r, &mut b)? {
            return Err("empty IAM bundle".into());
        }
        let h: Header = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
        Self::load_header(BindingInput::JsonLines(r),h,build_started,instrument)
    }
    #[cfg(feature="scoped-policy")]
    pub(crate) fn load_scoped(header:serde_json::Value, policies:&BTreeMap<String,String>)->Result<Self,String>{
        Self::load_scoped_cached(header, policies, false, None)
    }

    #[cfg(feature="scoped-policy")]
    pub(crate) fn load_scoped_cached(
        header: serde_json::Value,
        policies: &BTreeMap<String, String>,
        keep_spans: bool,
        previous: Option<ScopedPrevious<'_>>,
    ) -> Result<Self, String> {
        let build_started=Instant::now();
        let instrument=std::env::var("IAM_BENCH_PHASES").as_deref()==Ok("1");
        let h:Header=serde_json::from_value(header).map_err(|e|e.to_string())?;
        let source: BindingInput<'_, std::io::Empty> = BindingInput::Scoped {
            rows: Box::new(policies.iter()), keep_spans, previous,
        };
        Self::load_header(source, h, build_started, instrument)
    }
    #[cfg(feature="scoped-policy")]
    pub(crate) fn load_scoped_sharded(
        header: serde_json::Value,
        policies: &BTreeMap<String, String>,
        previous: Option<ScopedPrevious<'_>>,
    ) -> Result<Self, String> {
        let previous_width=previous.and_then(|(_,snapshot)|snapshot.scoped_shards.as_ref()).map(|shards|shards.width);
        Self::load_scoped_sharded_with_width(header,policies,previous,scoped_shard_count(policies.len(),previous_width))
    }

    #[cfg(feature="scoped-policy")]
    fn changed_scoped_slots(shards:&ScopedShards, old:&BTreeMap<String,String>,
                            next:&BTreeMap<String,String>)->u64{
        use std::cmp::Ordering;
        let mut left=old.iter().peekable();
        let mut right=next.iter().peekable();
        let mut changed=0;
        loop{
            let name=match (left.peek(),right.peek()){
                (Some((a, before)),Some((b, after)))=>match a.cmp(b){
                    Ordering::Less=>left.next().map(|(name,_)|name),
                    Ordering::Greater=>right.next().map(|(name,_)|name),
                    Ordering::Equal=>{
                        let name=(*before!=*after).then_some(*a);
                        left.next();
                        right.next();
                        name
                    }
                },
                (Some(_),None)=>left.next().map(|(name,_)|name),
                (None,Some(_))=>right.next().map(|(name,_)|name),
                (None,None)=>break,
            };
            if let Some(name)=name{changed|=1u64<<shards.slot(name);}
        }
        changed
    }

    #[cfg(feature="scoped-policy")]
    fn load_scoped_sharded_with_width(
        header:serde_json::Value,
        policies:&BTreeMap<String,String>,
        previous:Option<ScopedPrevious<'_>>,
        width:usize,
    )->Result<Self,String>{
        let old=previous.and_then(|(old,snapshot)|{
            let shards=snapshot.scoped_shards.as_ref()?;
            // A slot only proves unchanged membership within the same layout.
            (shards.width==width).then_some((old,shards))
        });
        let empty = BTreeMap::new();
        let mut base = Self::load_scoped_cached(header, &empty, false, None)?;
        let instrument = std::env::var_os("IAM_BENCH_PHASES").is_some_and(|v| v != "0");
        let started = Instant::now();
        let mut shards = ScopedShards {
            width,
            hash: old.map(|(_, s)| s.hash.clone()).unwrap_or_default(),
            owners: Vec::with_capacity(width),
        };
        let mut partitions: [_; LARGE_SCOPED_SHARD_COUNT] = std::array::from_fn(|_| Vec::new());
        for row in policies {
            partitions[shards.slot(row.0)].push(row);
        }
        let partition_us = instrument.then(|| started.elapsed().as_micros()).unwrap_or(0);
        let comparing = instrument.then(Instant::now);
        // With a complete verified predecessor, compare both sorted maps
        // exactly in one pass. Partial retained inputs still need per-slot
        // proof; never infer reuse for omitted documents or from a hash alone.
        let changed_slots = if width==LARGE_SCOPED_SHARD_COUNT {
            old.and_then(|(source,_)| source.complete_ordered())
               .map(|docs|Self::changed_scoped_slots(&shards,docs,policies))
        }else{None};
        let mut compare_us = comparing.map_or(0,|start|start.elapsed().as_micros());
        let mut rebuild_us = 0;
        let mut rebuilt = 0;
        for (slot, rows) in partitions.into_iter().take(width).enumerate() {
            let prior = old.map(|(old, s)| (old, &s.owners[slot]));
            let comparing = instrument.then(Instant::now);
            let reusable = prior.filter(|(docs, owner)| {
                owner.scoped_spans.as_ref().is_some_and(|spans| spans.len() == rows.len())
                    && changed_slots.map_or_else(
                        || rows.iter().all(|(id, body)| docs.body(id) == Some(body.as_str())),
                        |slots| slots&(1u64<<slot)==0,
                    )
            });
            if let Some(started) = comparing { compare_us += started.elapsed().as_micros(); }
            if let Some((_, owner)) = reusable {
                shards.owners.push(owner.clone());
                continue;
            }
            let rebuilding = instrument.then(Instant::now);
            rebuilt += 1;
            let source: BindingInput<'_, std::io::Empty> = BindingInput::Scoped {
                rows: Box::new(rows.into_iter()),
                keep_spans: true,
                previous: prior.map(|(docs, owner)| (docs, owner.as_ref())),
            };
            shards.owners.push(Arc::new(Self::load_rows(source, base.revision,
                base.actions.clone(), base.required.clone(), Instant::now(), instrument)?));
            if let Some(started) = rebuilding { rebuild_us += started.elapsed().as_micros(); }
        }
        if instrument {
            eprintln!("scoped_shards_rebuilt={rebuilt} shard_count={width} partition_us={partition_us} compare_us={compare_us} rebuild_us={rebuild_us} elapsed_us={}", started.elapsed().as_micros());
        }
        base.scoped_shards = Some(Box::new(shards));
        Ok(base)
    }

    // Pack whole retained shards using one exact UTF-8 arena and fixed-size indexes.
    #[cfg(feature="scoped-policy")]
    pub(crate) fn compact_scoped_shard_inputs(
        &self,docs:&BTreeMap<String,String>,byte_limit:usize,
    )->Option<CompactScopedSource>{
        let shards=self.scoped_shards.as_ref()?;
        let row_bytes=std::mem::size_of::<(u32,u32)>();
        let mut costs=[(0usize,0usize);LARGE_SCOPED_SHARD_COUNT];
        for (id,doc) in docs{
            let cost=&mut costs[shards.slot(id)];
            cost.0=cost.0.saturating_add(id.len()).saturating_add(doc.len());
            cost.1=cost.1.saturating_add(1);
        }
        let mut order:[usize;LARGE_SCOPED_SHARD_COUNT]=std::array::from_fn(|i|i);
        order[..shards.width].sort_unstable_by_key(|&i|(costs[i],i));
        let (mut bytes,mut rows)=(0usize,0usize);
        let mut retain=[false;LARGE_SCOPED_SHARD_COUNT];
        for i in order.into_iter().take(shards.width){
            let next_bytes=bytes.saturating_add(costs[i].0);
            let next_rows=rows.saturating_add(costs[i].1);
            if next_bytes.saturating_add(next_rows.saturating_mul(row_bytes))<=byte_limit
                && next_bytes<=u32::MAX as usize {
                (bytes,rows)=(next_bytes,next_rows);
                retain[i]=true;
            }
        }
        if rows==0{return None;}
        let (mut arena,mut entries)=(String::with_capacity(bytes),Vec::with_capacity(rows));
        for (id,body) in docs{
            if retain[shards.slot(id)]{
                let start=arena.len() as u32;
                arena.push_str(id);
                let doc=arena.len() as u32;
                arena.push_str(body);
                entries.push((start,doc));
            }
        }
        Some(CompactScopedSource {bytes:arena.into_boxed_str(),rows:entries.into_boxed_slice()})
    }

    #[cfg(feature="scoped-policy")]
    pub(crate) fn prepare_scoped_at<'a>(&'a self,q:&'a mut Request,revision:u64)->Result<Plan<'a>,String>{
        // Only the exact installed edge revision may be passed by the
        // authenticated handler, after checking its wire fingerprint.
        if revision<self.revision{return Err("compiled scoped revision is newer than activation".into());}
        let mut plan=self.prepare(q)?;
        plan.revision=revision;
        Ok(plan)
    }
    fn load_header<R:BufRead>(source:BindingInput<'_,R>,h:Header,build_started:Instant,instrument:bool)->Result<Self,String>{
        let (revision,actions,required)=Self::checked_header(h)?;
        Self::load_rows(source,revision,Arc::new(actions),Arc::new(required),build_started,instrument)
    }

    fn checked_header(h:Header)->Result<(u64,HashMap<String,Action>,Vec<String>),String>{
        if h.revision == 0 || h.actions.is_empty() {
            return Err("invalid IAM bundle header".into());
        }
        let required: Vec<_> = h
            .required_text
            .iter()
            .map(|x| x.to_ascii_lowercase())
            .collect();
        if !required.iter().all(|x| identifier(x)) {
            return Err("invalid required context key".into());
        }
        let mut actions = HashMap::new();
        for (name, spec) in h.actions {
            let name = name.to_ascii_lowercase();
            if !action_name(&name)
                || spec.resource_types.is_empty()
                || !spec
                    .required_types
                    .iter()
                    .all(|x| spec.resource_types.contains_key(x))
            {
                return Err("invalid action registry entry".into());
            }
            let resource_types = spec
                .resource_types
                .into_iter()
                .map(|(k, p)| Pattern::compile(&p, false, false, false).map(|p| (k, p)))
                .collect::<Result<_, _>>()?;
            let trie_bit = 1u128 << (actions.len() % 128);
            if actions
                .insert(
                    name,
                    Action {
                        trie_bit,
                        resource_types,
                        dependencies: spec
                            .dependencies
                            .into_iter()
                            .map(|x| x.to_ascii_lowercase())
                            .collect(),
                        required_types: spec.required_types,
                        mode: spec.mode,
                    },
                )
                .is_some()
            {
                return Err("duplicate case-insensitive action entry".into());
            }
        }
        for (name, spec) in &actions {
            if spec
                .dependencies
                .iter()
                .any(|x| x == name || !actions.contains_key(x))
            {
                return Err("unknown or self-referential dependent action".into());
            }
        }
        Ok((h.revision,actions,required))
    }
    fn compile_binding_rules(
        document:&str,kind:Kind,binding_seq:u64,line:usize,conditions:&mut ConditionPool,selectors:&mut SelectorPool,
        globs:&mut HashMap<String,Arc<String>>,mut push:impl FnMut(Rule),
    )->Result<(),String>{
        let doc=iam_syntax::parse(document.as_bytes(),kind,false).map_err(|e|format!("line {line}: {e}"))?;
        let modern=doc.modern();
        for statement in doc.statements {
            let mut rule=Rule::build(statement,kind,modern,conditions,selectors,globs)
                .map_err(|e|format!("line {line}: {e}"))?;
            rule.binding_seq=binding_seq;
            push(rule);
        }
        Ok(())
    }

    #[cfg(feature="control")]
    pub(crate) fn validate_scoped<'a,'p>(header:serde_json::Value,policies:impl Iterator<Item=(&'a String,&'a String)>+'a,
                                  prior_document:impl Fn(&str)->Option<&'p str>)->Result<(),String>{
        let h:Header=serde_json::from_value(header).map_err(|e|e.to_string())?;
        Self::checked_header(h)?;
        // A scoped map contributes one Identity document per unique scope.
        // Use the same scope and statement validation as the full loader.
        let mut source:BindingInput<'_,std::io::Empty>=BindingInput::Scoped{
            rows:Box::new(policies),keep_spans:false,previous:None,
        };
        let mut buffer=Vec::new();
        let mut conditions=ConditionPool::new();
        let mut selectors=SelectorPool::default();
        let mut globs=HashMap::new();
        let mut line=2;
        while let Some(row)=source.next(&mut buffer,line)? {
            if prior_document(&row.scope)!=Some(row.doc) {
                Self::compile_binding_rules(row.doc,row.kind,row.binding_seq,line,&mut conditions,&mut selectors,&mut globs, |_|{})?;
            }
            line+=1;
        }
        Ok(())
    }

    pub(crate) fn load_page(&self,r:impl BufRead,revision:u64)->Result<Self,String>{
        Self::load_rows(BindingInput::JsonLines(r),revision,self.actions.clone(),self.required.clone(),Instant::now(),false)
    }
    fn load_rows(mut source:BindingInput<'_,impl BufRead>,revision:u64,actions:Arc<HashMap<String,Action>>,
                 required:Arc<Vec<String>>,build_started:Instant,instrument:bool)->Result<Self,String>{
        let mut b=Vec::new();
        let mut rules = Vec::new();
        let mut scopes = Vec::<usize>::new();
        let mut scope_ids = HashMap::<(KeyKind, String), usize>::new();
        let mut frequencies = HashMap::<(usize, Anchor), usize>::new();
        let mut l = 2;
        let mut condition_pool = ConditionPool::new();
        let mut selector_pool = SelectorPool::default();
        let mut glob_pool = HashMap::new();
        #[cfg(feature="scoped-policy")]
        let mut dns_group_rules = matches!(&source, BindingInput::Scoped { .. })
            .then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut kube_group_rules = matches!(&source, BindingInput::Scoped { .. })
            .then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut account_group_rules = matches!(&source, BindingInput::Scoped { .. })
            .then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut fixed_user_group_rules=matches!(&source,BindingInput::Scoped{..}).then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut group_source_rules=matches!(&source,BindingInput::Scoped{..}).then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut workspace_project_rules=matches!(&source,BindingInput::Scoped{..}).then(HashMap::<usize,Vec<Id>>::new);
        #[cfg(feature="scoped-policy")]
        let mut relation_scope_rules=matches!(&source,BindingInput::Scoped{..}).then(HashMap::<usize,Vec<Id>>::new);

        let mut scoped_spans = matches!(&source, BindingInput::Scoped { keep_spans: true, .. })
            .then(HashMap::new);
        let mut parsed_docs = 0;
        let mut reused_docs = 0;
        while let Some(binding)=source.next(&mut b,l)? {
            let kind=binding.kind;
            if matches!(
                kind,
                Kind::Endpoint | Kind::GatewayEndpoint | Kind::ScopeDown
            ) && scope_ids.contains_key(&(kind.into(), binding.scope.clone()))
            {
                return Err(format!(
                    "line {l}: endpoint or scope-down layer accepts exactly one policy document"
                ));
            }
            let n = scope_ids.len();
            let span_key = scoped_spans.as_ref().map(|_| binding.scope.clone());
            let group = *scope_ids.entry((kind.into(), binding.scope)).or_insert(n);
            let first = rules.len();
            if let Some(compiled) = binding.compiled {
                reused_docs += 1;
                rules.extend_from_slice(compiled);
            } else {
                parsed_docs += 1;
                Self::compile_binding_rules(binding.doc, kind, binding.binding_seq, l, &mut condition_pool, &mut selector_pool, &mut glob_pool,
                    |rule| rules.push(rule))?;
            }
            if let Some((spans, key)) = scoped_spans.as_mut().zip(span_key) {
                spans.insert(key, first..rules.len());
            }
            for rule in &rules[first..] {
                if rule.paired().is_none() {
                    for a in rule.options(&required).into_iter().flatten() {
                        *frequencies.entry((group, a)).or_default() += 1;
                    }
                }
                scopes.push(group);
            }
            l += 1;
        }
        if instrument {
            eprintln!(
                "compile_elapsed_ms={} statements={} parsed_docs={parsed_docs} reused_docs={reused_docs}",
                build_started.elapsed().as_millis(),
                rules.len()
            );
        }
        let index_started = Instant::now();
        drop(condition_pool);
        drop(selector_pool);
        drop(glob_pool);
        let mut groups_by_id: Vec<_> = (0..scope_ids.len()).map(|_| Group::default()).collect();
        let mut bounds = HashSet::<Arc<BigDecimal>>::new();
        let mut identity_groups = vec![false; scope_ids.len()];
        for ((kind, _), &g) in &scope_ids { identity_groups[g] = *kind == KeyKind::Identity; }
        let mut body_rows: Vec<_> = scopes.iter().enumerate()
            .filter(|(i,g)| identity_groups[**g] && rules[*i].principal.is_none())
            .map(|(i,_)| i).collect();
        body_rows.sort_unstable_by_key(|&i| rules[i].shared_body_key());
        let mut body_alias = HashMap::new();
        for same in body_rows.chunk_by(|&a,&b| rules[a].shared_body_key() == rules[b].shared_body_key()) {
            if same.len() < 2 { continue; }
            for &id in same { body_alias.insert(id, same[0]); }
        }
        drop(body_rows);
        const MIN_SHARED: usize = 64; // Optimization crossover, not a rule limit.
        let mut scope_sizes = vec![0usize; scope_ids.len()];
        for &g in &scopes { scope_sizes[g] += 1; }
        let mut predicate_freq: HashMap<(usize,bool,&Clause),usize> = HashMap::new();
        let mut gate_freq: HashMap<(usize,bool,GateKey),usize> = HashMap::new();
        for (id,&g) in scopes.iter().enumerate() {
            let r = &rules[id];
            if scope_sizes[g] >= MIN_SHARED && r.paired().is_none() {
                for (_,clause) in r.general_gate_options() {
                    *predicate_freq.entry((g,r.effect==Effect::Deny,clause)).or_default() += 1;
                }
                for (_,key) in r.gate_options() {
                    *gate_freq.entry((g, r.effect == Effect::Deny, key)).or_default() += 1;
                }
                for key in r.block_options().collect::<HashSet<_>>() {
                    *gate_freq.entry((g, r.effect == Effect::Deny, key)).or_default() += 1;
                }
            }
        }
        let mut gate_ids: HashMap<GateKey,(usize,Arc<GateKey>)> = HashMap::new();
        let mut rule_gate = HashMap::new();
        let mut predicate_ids: HashMap<&Clause,(usize,Arc<GateKey>)> = HashMap::new();
        for (i, g) in scopes.into_iter().enumerate() {
            let r = &rules[i];
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=dns_group_rules.as_mut() {
                if identity_groups[g] && dns_collection_projection::relevant_rule(r) {
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=kube_group_rules.as_mut() {
                if identity_groups[g] && kube_collection_projection::relevant_rule(r) {
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=account_group_rules.as_mut() {
                if identity_groups[g]&&account_collection_projection::relevant_rule(r){
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=fixed_user_group_rules.as_mut(){
                if identity_groups[g]&&account_collection_projection::relevant_fixed_user_rule(r){
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=group_source_rules.as_mut(){
                if identity_groups[g]&&r.action.matches("iam:getgroup",&Attributes::new())==Some(true){
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=workspace_project_rules.as_mut(){
                if identity_groups[g]&&["iam:getproject","dns:listzones"].iter()
                    .any(|action|r.action.matches(action,&Attributes::new())==Some(true)){
                    groups.entry(g).or_default().push(i);
                }
            }
            #[cfg(feature="scoped-policy")]
            if let Some(groups)=relation_scope_rules.as_mut(){
                if identity_groups[g]&&["iam:listgroups","iam:listroles","iam:listpolicies","iam:viewentitlements","iam:getpolicy","iam:listscoperolegrants","iam:listrolegrants","iam:listusers","iam:listrolesubjects"].iter()
                    .any(|action|r.action.matches(action,&Attributes::new())==Some(true)){
                    groups.entry(g).or_default().push(i);
                }
            }
            let index = if r.effect == Effect::Deny {
                &mut groups_by_id[g].deny
            } else {
                &mut groups_by_id[g].allow
            };
            if let Some((a, p, res)) = r.paired() {
                index.total += 1;
                index.paired.add(a, p, res, i);
                continue;
            }
            let mut options = r.options(&required);
            let cost = |a: &Vec<Anchor>| {
                (
                    a.iter().map(|x| frequencies[&(g, x.clone())]).sum::<usize>(),
                    a.len(),
                )
            };
            let mut grams = Vec::new();
            options.retain(|option| {
                if let [Anchor::Gram(source, word)] = option.as_slice() {
                    grams.push((frequencies[&(g, option[0].clone())], source.clone(), *word));
                    false
                } else {
                    true
                }
            });
            let best = options.iter().enumerate().min_by_key(|(_, a)| cost(a)).map(|(i, _)| i);
            let selected = best.map(|i| options.swap_remove(i));
            let eligible = matches!(selected.as_deref(), None | Some([Anchor::Action(..) | Anchor::Resource(..)]));
            if eligible {
                let legacy_freq = selected.as_ref().map_or(scope_sizes[g], |old| cost(old).0);
                let inner = grams.into_iter().min_by_key(|x| x.0)
                    .filter(|x| x.0 < legacy_freq)
                    .map(|(_, source, word)| Refinement::Gram(source, word))
                    .or_else(|| r.ordered_refinement(&actions));
                let refinement = if let Some((key, word, length_after)) = r.general_tail() {
                    Some(Refinement::Tail { key, word, length_after, inner: inner.map(Box::new) })
                } else { inner };
                let combo=if refinement.is_none() && legacy_freq>=64 {r.combo_refinement()} else {None};
                let native=if combo.is_none(){r.native_refinement()}else{None};
                let refinement=match (native,refinement) {
                    (Some(Refinement::Native{key,index,..}),Some(old)) if legacy_freq>=64 && !matches!(index,NativeAnchor::Text(_))=>{
                        Some(Refinement::Native{key,index,alternate:Some(Box::new(old))})
                    }
                    (_,Some(old))=>Some(old),
                    (native,None)=>native.or(combo),
                };
                // Minimum observed coverage before adding an optional index.
                // This does not limit loaded policies or skip a verdict.
                let block = if legacy_freq >= MIN_SHARED {
                    r.block_options().filter_map(|key| {
                        let n=gate_freq.get(&(g,r.effect==Effect::Deny,key.clone())).copied()?;
                        (n>=MIN_SHARED).then_some((n,key))
                    }).max_by_key(|(n,key)| (*n,matches!(key,GateKey::Block{position:BlockPosition::Suffix,..})))
                } else { None };
                let refinement = if let Some((_,key))=block {
                    let fresh=gate_ids.len()+predicate_ids.len();
                    let (id,spec)=gate_ids.entry(key.clone()).or_insert_with(|| (fresh,Arc::new(key)));
                    // This is only a necessary fragment. Never set a full
                    // predicate memo result for a fragment that matched.
                    Some(Refinement::Gate{id:*id,key:Arc::clone(spec),inner:refinement.map(Box::new)})
                } else { refinement };
                let gate = if legacy_freq >= MIN_SHARED {
                    r.gate_options().filter_map(|(clause,key)| {
                        let n = gate_freq.get(&(g,r.effect == Effect::Deny,key.clone())).copied()?;
                        (n >= MIN_SHARED).then_some((n,clause,key))
                    }).max_by_key(|(n, _, key)| (*n,key.negated_text()))
                } else { None };
                let refinement = if let Some((_,clause,key)) = gate {
                    let fresh = gate_ids.len();
                    let (id, shared) = gate_ids.entry(key.clone()).or_insert_with(|| (fresh,Arc::new(key)));
                    rule_gate.insert(i,(*id,clause));
                    Some(Refinement::Gate {id:*id,key:Arc::clone(shared),inner:refinement.map(Box::new)})
                } else if legacy_freq >= MIN_SHARED {
                    if let Some((_, clause, pred)) = r.general_gate_options().filter_map(|(clause,pred)| {
                        let n=predicate_freq.get(&(g,r.effect==Effect::Deny,pred)).copied()?;
                        (n>=MIN_SHARED).then_some((n,clause,pred))
                    }).max_by_key(|(n,_,_)| *n) {
                        let fresh=gate_ids.len()+predicate_ids.len();
                        let (id,key)=predicate_ids.entry(pred).or_insert_with(||
                            (fresh,Arc::new(GateKey::Predicate(pred.clone()))));
                        rule_gate.insert(i,(*id,clause));
                        Some(Refinement::Gate{id:*id,key:Arc::clone(key),inner:refinement.map(Box::new)})
                    } else { refinement }
                } else { refinement };
                if let Some(refinement) = refinement {
                    index.add_bucket(selected, i, Some(refinement));
                    continue;
                }
            }
            if let Some(selected) = selected {
                if let [Anchor::FixedTail(key, word, tail)] = selected.as_slice() {
                    // Bound the number of shape combinations per attribute.
                    let permitted = index.suffix.get(key).is_none_or(|x| {
                        x.keys
                            .get(tail)
                            .is_some_and(|y| y.contains_key(&word.len()))
                            || x.keys.values().map(HashMap::len).sum::<usize>() < 64
                    });
                    options.retain(|a| !a.iter().any(|k| matches!(k, Anchor::FixedTail(..) | Anchor::Gram(..))));
                    let legacy = options.into_iter().min_by_key(cost);
                    if permitted {
                        index
                            .reference
                            .get_or_insert_with(Default::default)
                            .add(legacy, i);
                    } else {
                        index.add(legacy, i);
                        continue;
                    }
                    let number = r
                        .conditions
                        .iter()
                        .find_map(|c| {
                            c.positive_numeric_anchor()
                                .map(|(op, n)| (c.key.as_str(), op, n))
                        })
                        .map(|(key, op, n)| {
                            let bound = if let Some(old) = bounds.get(n) {
                                Arc::clone(old)
                            } else {
                                let bound = Arc::new(n.clone());
                                bounds.insert(Arc::clone(&bound));
                                bound
                            };
                            (key, op, bound)
                        });
                    index.total += 1;
                    let [Anchor::FixedTail(key, word, tail)]: [Anchor; 1] =
                        selected.try_into().ok().expect("one tail anchor")
                    else {
                        unreachable!()
                    };
                    index.suffix.entry(key).or_default().add(
                        word,
                        tail,
                        i,
                        number,
                        instrument,
                        r.effect == Effect::Allow,
                    );
                    continue;
                }
                index.add(Some(selected), i);
            } else {
                index.add(None, i);
            }
        }
        drop(frequencies);
        drop(predicate_freq);
        drop(predicate_ids);
        drop(gate_freq);
        drop(gate_ids);
        for g in &mut groups_by_id {
            for index in [&mut g.deny, &mut g.allow] {
                index.fallback.finish();
                for bucket in index.actions.exact.values_mut().chain(index.actions.prefixes.values_mut())
                    .chain(index.resources.exact.values_mut()).chain(index.resources.prefixes.values_mut()) {
                    bucket.finish();
                }
                index.paired.finish();
                for tail in index.suffix.values_mut() {
                    tail.finish();
                }
            }
        }
        let mut slots: Vec<_> = groups_by_id.into_iter().map(Some).collect();
        let mut groups: HashMap<KeyKind, HashMap<String, Group>> = HashMap::new();
        #[cfg(feature="scoped-policy")]
        let mut dns_collection_rules = dns_group_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut kube_collection_rules = kube_group_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut account_collection_rules=account_group_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut fixed_user_account_rules=fixed_user_group_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut group_source_projection_rules=group_source_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut project_projection=workspace_project_rules.as_ref().map(|_|HashMap::new());
        #[cfg(feature="scoped-policy")]
        let mut relation_collection_rules=relation_scope_rules.as_ref().map(|_|HashMap::new());
        for ((kind, name), i) in scope_ids {
            #[cfg(feature="scoped-policy")]
            if let Some((rows,denies))=dns_group_rules.as_mut().zip(dns_collection_rules.as_mut()) {
                if let Some(ids)=rows.remove(&i) {denies.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows, index))=kube_group_rules.as_mut().zip(kube_collection_rules.as_mut()) {
                if let Some(ids)=rows.remove(&i) {index.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows,index))=account_group_rules.as_mut().zip(account_collection_rules.as_mut()){
                if let Some(ids)=rows.remove(&i){index.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows,index))=fixed_user_group_rules.as_mut().zip(fixed_user_account_rules.as_mut()){
                if let Some(ids)=rows.remove(&i){index.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows,index))=group_source_rules.as_mut().zip(group_source_projection_rules.as_mut()){
                if let Some(ids)=rows.remove(&i){index.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows,index))=workspace_project_rules.as_mut().zip(project_projection.as_mut()){
                if let Some(ids)=rows.remove(&i){index.insert(name.clone(),ids);}
            }
            #[cfg(feature="scoped-policy")]
            if let Some((rows,index))=relation_scope_rules.as_mut().zip(relation_collection_rules.as_mut()){
                if let Some(ids)=rows.remove(&i){index.insert(name.clone(),ids);}
            }
            groups
                .entry(kind)
                .or_default()
                .insert(name, slots[i].take().unwrap());
        }
        if instrument {
            eprintln!(
                "index_elapsed_ms={} total_elapsed_ms={}",
                index_started.elapsed().as_millis(),
                build_started.elapsed().as_millis()
            );
        }
        let bits_started = instrument.then(Instant::now);
        let action_bits = ActionBits::build(&rules);
        if let Some(started) = bits_started {
            eprintln!("action_bits_elapsed_us={}", started.elapsed().as_micros());
        }
        Ok(Self {
            action_bits,
            body_alias,
            rule_gate,
            revision,
            actions,
            required,
            groups,
            rules,
            scoped_spans,
            scoped_shards: None,
            #[cfg(feature="scoped-policy")]
            dns_collection_rules,
            #[cfg(feature="scoped-policy")]
            kube_collection_rules,
            #[cfg(feature="scoped-policy")]
            account_collection_rules,
            #[cfg(feature="scoped-policy")]
            relation_collection_rules,
            #[cfg(feature="scoped-policy")]
            fixed_user_account_rules,
            #[cfg(feature="scoped-policy")]
            group_source_projection_rules,
            #[cfg(feature="scoped-policy")]
            workspace_project_rules:project_projection,
        })
    }
    fn rule_applies(&self, id: Id, subject: &Subject<'_>, t: &TuplePlan<'_>, memo: &mut EvalMemo, work: &mut WorkStats) -> (Option<bool>,Match) {
        let gate_result = if memo.gates.first.is_none() { None } else {
            self.rule_gate.get(&id).and_then(|&(id,clause)| memo.gates.get(id).map(|v| (clause,v)))
        };
        if let Some(&alias) = self.body_alias.get(&id) {
            if let Some(v) = memo.body.get(alias) { return v; }
            work.body_checks+=1;
            let v = self.rules[id].applies(subject, t.tuple, &t.attrs, memo, gate_result, work);
            memo.body.insert(alias,v);
            v
        } else {
            work.body_checks+=1;
            self.rules[id].applies(subject, t.tuple, &t.attrs, memo, gate_result, work)
        }
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn len(&self) -> usize {
        self.scoped_shards.as_ref().map_or_else(|| self.rules.len(), |s| s.owners.iter().map(|o|o.rules.len()).sum())
    }
    pub(crate) fn ensure_scope(&mut self, kind:&str, scope:&str)->Result<(),String> {
        if !identifier(scope) { return Err("invalid policy scope".into()); }
        self.groups.entry(Kind::parse(kind)?.into()).or_default().entry(scope.into()).or_default();
        Ok(())
    }
    pub fn prepare<'a>(&'a self, q: &'a mut Request) -> Result<Plan<'a>, String> {
        self.prepare_mode(q, true)
    }
    pub fn prepare_mode<'a>(
        &'a self,
        q: &'a mut Request,
        paired: bool,
    ) -> Result<Plan<'a>, String> {
        self.prepare_strategy(q, paired, true)
    }
    pub fn prepare_strategy<'a>(
        &'a self,
        q: &'a mut Request,
        paired: bool,
        suffix: bool,
    ) -> Result<Plan<'a>, String> {
        self.prepare_inner::<true, false>(q, paired, suffix, true, true, &mut 0)
    }
    pub(crate) fn prepare_inner<'a, const TUNED: bool, const MEASURE: bool>(
        &'a self,
        q: &'a mut Request,
        paired: bool,
        suffix: bool,
        numeric: bool,
        bitmap: bool,
        _pre_index_ns: &mut u128,
    ) -> Result<Plan<'a>, String> {
        self.prepare_overlay::<TUNED,MEASURE>(q,paired,suffix,numeric,bitmap,_pre_index_ns,None)
    }
    fn prepare_overlay<'a,const TUNED:bool,const MEASURE:bool>(
        &'a self,q:&'a mut Request,paired:bool,suffix:bool,numeric:bool,bitmap:bool,
        _pre_index_ns:&mut u128,overlay:Option<Overlay<'a>>,
    )->Result<Plan<'a>,String>{
        fn arn_owner(id: &str) -> Option<&str> {
            id.split(':').nth(4).filter(|x| account(x))
        }
        if q.checks.is_empty()
            || !identifier(&q.caller.id)
            || !input_attrs(&q.caller.attributes)
            || q.caller.kind.iam() && !q.caller.account.as_deref().is_some_and(account)
            || q.caller.kind == CallerKind::AssumedRole && q.caller.role_arn.is_none()
        {
            return Err("invalid request shape, caller identity or attachment context".into());
        }
        if q.caller.kind.iam()
            && [Some(q.caller.id.as_str()), q.caller.role_arn.as_deref()]
                .into_iter()
                .flatten()
                .any(|id| {
                    id.starts_with("arn:")
                        && if TUNED {
                            arn_owner(id) != q.caller.account.as_deref()
                        } else {
                            arn_owner(id).map(str::to_owned) != q.caller.account
                        }
                })
        {
            return Err("caller ARN account does not match trusted account".into());
        }
        if !q.caller.kind.iam()
            && (!q.caller.identity_scopes.is_empty()
                || q.caller.session_scope.is_some()
                || !q.caller.scope_down_path.is_empty()
                || q.caller.boundary_scope.is_some()
                || !q.caller.scp_path.is_empty())
        {
            return Err("non-IAM caller cannot use IAM attachment scopes".into());
        }
        q.action.make_ascii_lowercase();
        for t in &mut q.checks {
            t.action.make_ascii_lowercase();
        }
        // One tuple with no dependent action needs neither a graph walk nor a set.
        let single = if TUNED && q.checks.len() == 1 && q.checks[0].action == q.action {
            let action = self.actions.get(&q.action).ok_or("unregistered action")?;
            action.dependencies.is_empty().then_some(action)
        } else {
            None
        };
        let mut needed = HashSet::new();
        if single.is_none() {
            let present: HashSet<_> = q.checks.iter().map(|t| t.action.as_str()).collect();
            if !present.contains(q.action.as_str()) {
                return Err("primary action has no resource tuple".into());
            }
            let mut queue = vec![q.action.as_str()];
            while let Some(x) = queue.pop() {
                if needed.insert(x) {
                    let a = self.actions.get(x).ok_or("unregistered action")?;
                    queue.extend(a.dependencies.iter().map(String::as_str));
                }
            }
            if needed != present {
                return Err("dependent action tuples incomplete or extraneous".into());
            }
        }
        let mut tuples = Vec::new();
        for t in &q.checks {
            if !key(&t.resource)
                || !input_attrs(&t.attributes)
                || t.resource_account.as_deref().is_some_and(|a| !account(a))
                || q.caller.kind.iam() && t.resource_account.is_none()
            {
                return Err("invalid resource tuple or context".into());
            }
            let owner_mismatch = if TUNED {
                arn_owner(&t.resource).is_some_and(|x| t.resource_account.as_deref() != Some(x))
            } else {
                arn_owner(&t.resource)
                    .map(str::to_owned)
                    .is_some_and(|x| t.resource_account.as_deref() != Some(&x))
            };
            if owner_mismatch {
                return Err("resource ARN account does not match trusted owner".into());
            }
            let a = single.unwrap_or_else(|| &self.actions[&t.action]);
            let matcher = a
                .resource_types
                .get(&t.resource_type)
                .ok_or("action not applicable to resource type")?;
            let mut attrs = if TUNED {
                Attributes::with_capacity(q.caller.attributes.len() + t.attributes.len() + 4)
            } else {
                Attributes::new()
            };
            for src in [&q.caller.attributes, &t.attributes] {
                for (k, v) in src {
                    if attrs.insert(k.to_ascii_lowercase(), v.clone()).is_some() {
                        return Err("ambiguous context key".into());
                    }
                }
            }
            let mut insert_system = |name: &str, v: &str| -> Result<(), String> {
                if TUNED {
                    match attrs.entry(name.into()) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert(Value::Text(v.to_owned()));
                        }
                        std::collections::hash_map::Entry::Occupied(e) => {
                            if !matches!(e.get(), Value::Text(old) if old == v) {
                                return Err(format!(
                                    "trusted context conflicts with derived key {name}"
                                ));
                            }
                        }
                    }
                } else {
                    let new = Value::Text(v.to_owned());
                    if let Some(old) = attrs.insert(name.into(), new.clone()) {
                        if old != new {
                            return Err(format!(
                                "trusted context conflicts with derived key {name}"
                            ));
                        }
                    }
                }
                Ok(())
            };
            if q.caller.kind.iam() {
                if let Some(account) = &q.caller.account {
                    insert_system("aws:principalaccount", account)?;
                }
                let arn = q.caller.role_arn.as_deref().unwrap_or(&q.caller.id);
                if arn.starts_with("arn:") {
                    insert_system("aws:principalarn", arn)?;
                }
                if q.caller.kind == CallerKind::User {
                    if let Some(resource) = q
                        .caller
                        .id
                        .splitn(6, ':')
                        .nth(5)
                        .and_then(|x| x.strip_prefix("user/"))
                    {
                        if let Some(name) = resource.rsplit('/').next() {
                            insert_system("aws:username", name)?;
                        }
                    }
                }
            }
            if let Some(acct) = &t.resource_account {
                insert_system("aws:resourceaccount", acct)?;
            }
            if !self
                .required
                .iter()
                .all(|k| matches!(attrs.get(k), Some(Value::Text(_))))
            {
                return Err("missing required scalar text context".into());
            }
            if matcher.matches(&t.resource, &attrs) != Some(true) {
                return Err("resource ARN does not match the action registry".into());
            }
            if t.via_endpoint != t.endpoint_scope.is_some() {
                return Err("a traversed endpoint requires its explicitly resolved policy, including default Full Access".into());
            }
            if q.caller.scope_down_path.len() > 3 || !scopes::<TUNED>(&q.caller.scope_down_path) {
                return Err(
                    "invalid scope-down path: expected at most three unique independent layers"
                        .into(),
                );
            }
            let mut bindings = Vec::new();
            let mut add = |kind: KeyKind, name: &'a str| -> Result<(), String> {
                let from=self.groups.get(&kind).and_then(|g|g.get(name));
                let changed=overlay.and_then(|o|o.delta.scope(kind,name));
                let shard = if kind == KeyKind::Identity {
                    self.scoped_shards.as_ref().and_then(|store| store.identity(name))
                } else { None };
                if from.is_none() && changed.is_none() && shard.is_none() {
                    return Err(format!("active policy scope missing: {kind:?}/{name}"));
                }
                let mut pages=Vec::new();
                if let Some(change)=changed{
                    let mut collect=|owner:&'a Arc<Snapshot>|{
                        let group=&owner.groups[&kind][name];
                        pages.push(PageRef{owner,group});
                    };
                    if let Some(p)=change.exact.get(t.resource.as_str()){p.values(&mut collect);}
                    change.prefix_lengths.values(|&(n,_)|{
                        if let Some(prefix)=t.resource.get(..n){
                            if let Some(p)=change.prefix.get(prefix){p.values(&mut collect);}
                        }
                    });
                    change.general.values(&mut collect);
                }
                bindings.push(GroupRef{group:from,pages,shard,kind,scope:name});
                Ok(())
            };
            fn scopes<const TUNED: bool>(xs: &[String]) -> bool {
                if TUNED && xs.len() <= 1 {
                    return true;
                }
                xs.iter().collect::<HashSet<_>>().len() == xs.len()
            }
            if !scopes::<TUNED>(&q.caller.identity_scopes)
                || !scopes::<TUNED>(&q.caller.scp_path)
                || !scopes::<TUNED>(&t.rcp_path)
            {
                return Err("duplicate attachment scopes".into());
            }
            for x in &q.caller.identity_scopes {
                add(KeyKind::Identity, x)?;
            }
            for x in &q.caller.scp_path {
                add(KeyKind::Scp, x)?;
            }
            for x in &t.rcp_path {
                add(KeyKind::Rcp, x)?;
            }
            if let Some(x) = &q.caller.boundary_scope {
                add(KeyKind::Boundary, x)?;
            }
            for x in &q.caller.scope_down_path {
                add(KeyKind::ScopeDown, x)?;
            }
            if let Some(x) = &t.endpoint_scope {
                add(KeyKind::Endpoint, x)?;
            }
            if let Some(x) = &q.caller.session_scope {
                add(KeyKind::Session, x)?;
            }
            if let Some(x) = &t.resource_policy {
                add(
                    if a.mode == AccessMode::Trust {
                        KeyKind::Trust
                    } else {
                        KeyKind::Resource
                    },
                    x,
                )?;
            }
            let action_bit = bitmap.then_some(a.trie_bit);
            tuples.push(TuplePlan {
                action_bit,
                action_mask: bitmap.then(|| self.action_bits.mask(&t.action)),
                tuple: t,
                groups: bindings,
                attrs,
                mode: a.mode,
            });
        }
        if let Some(a) = single {
            if a.required_types
                .iter()
                .any(|r| r != &q.checks[0].resource_type)
            {
                return Err("required resource type missing".into());
            }
        }
        for x in &needed {
            for r in &self.actions[*x].required_types {
                if !q
                    .checks
                    .iter()
                    .any(|t| t.action == *x && t.resource_type == *r)
                {
                    return Err("required resource type missing".into());
                }
            }
        }
        Ok(Plan {
            snapshot: self,
            revision:overlay.map_or(self.revision,|o|o.revision),
            overlay,
            caller: &q.caller,
            tuples,
            measure:MEASURE,
            paired,
            suffix,
            numeric,
        })
    }
}
// Definite false < unresolved < definite true. All requested resources
// must grant access, while alternative permissions within a layer are ORed.
#[derive(Clone,Copy,Eq,PartialEq,Ord,PartialOrd)]
enum Truth { False, Unknown, True }
impl Truth {
    fn and(self,o:Self)->Self { self.min(o) }
    fn or(self,o:Self)->Self { self.max(o) }
}
struct Matches {
    allow: Truth,
    direct: Truth,
    constrained: Truth,
    delegated: Truth,
}
impl Matches {
    fn empty() -> Self {
        Self { allow:Truth::False,direct:Truth::False,constrained:Truth::False,delegated:Truth::False }
    }
}
impl<'a> Plan<'a> {
    fn candidates_for(&self, t: &TuplePlan<'a>, owner: &'a Snapshot, index: &'a Index, deny: bool,
                      memo: &mut EvalMemo, e: &mut Eval<'_>) -> PostingLists<'a> {
        if deny { e.work.deny_lookups+=1; } else { e.work.allow_lookups+=1; }
        let begin=self.measure.then(Instant::now);
        let mut lists=PostingLists::default();
        let mut count=0usize;
        let action_bit = if std::ptr::eq(owner, self.snapshot) {
            t.action_bit
        } else {
            t.action_bit.and_then(|_| owner.actions.get(&t.tuple.action).map(|a| a.trie_bit))
        };
        index.lookup(t.tuple,&t.attrs,self.paired,self.suffix,self.numeric,action_bit,
            &mut GateAccess::Prime(&mut memo.gates,&mut e.work.gate_checks,&mut e.work.bitmap_words),
            &mut |posting| { count+=posting.len();lists.push(posting); });
        e.candidates+=count;
        if let Some(t)=begin { e.index_ns+=t.elapsed().as_nanos(); }
        lists
    }
    fn mask(&self,t:&TuplePlan<'a>,owner:&'a Snapshot,delta:bool)->Option<ActionMask<'a>>{
        if delta {t.action_mask.map(|_|owner.action_bits.mask(&t.tuple.action))} else {t.action_mask}
    }
    pub fn evaluate(&self) -> Verdict { self.evaluate_with_cancel(None) }
    pub fn evaluate_with_cancel(&self, cancel: Option<&AtomicBool>) -> Verdict {
        use futures_util::FutureExt;
        self.evaluate_inner::<false>(cancel).now_or_never().expect("synchronous evaluation never yields")
    }
    pub async fn evaluate_cooperatively(&self) -> Verdict { self.evaluate_inner::<true>(None).await }
    async fn evaluate_inner<const COOPERATIVE:bool>(&self,cancel:Option<&AtomicBool>)->Verdict {
        let mut e=Eval {done:0,candidates:0,index_ns:0,work:WorkStats::default(),cancel};
        let decision=self.eval::<COOPERATIVE>(&mut e).await.unwrap_or_else(|x|x);
        Verdict {decision, revision:self.active_revision(), candidates:e.candidates,
            evaluated:e.done, work:e.work, index_ns:e.index_ns}
    }

    fn active_revision(&self)->u64 { self.revision }
    fn viable(&self, delta:bool, id:Id)->bool {
        delta || self.overlay.is_none_or(|o|o.dead.is_empty() || o.dead.get(&self.snapshot.rules[id].binding_seq).is_none())
    }
    /// The dedicated Explain traversal enumerates all matches on the
    /// pinned snapshot, even if the ordinary decision can stop early.
    pub fn trace_all(&self,cancel:Option<&AtomicBool>,mut send:impl FnMut(serde_json::Value)->bool)->Option<(usize,usize)> {
        let subject=Subject {caller:self.caller};
        let (mut matched,mut uncertain)=(0,0);
        let mut e=Eval {done:0,candidates:0,index_ns:0,work:WorkStats::default(),cancel};
        for t in &self.tuples {
            let mut base_memo=EvalMemo::default();
            for b in &t.groups {
                for deny in [true,false] {
                    for PageRef{owner,group:g} in b.sources(self.snapshot) {
                        let delta=!std::ptr::eq(owner,self.snapshot);
                        let mut local=EvalMemo::default();
                        let memo=if delta{&mut local}else{&mut base_memo};
                        let idx=if deny{&g.deny}else{&g.allow};
                        if cancel.is_some_and(|c|c.load(Ordering::Relaxed)){return None;}
                        let lists=self.candidates_for(t,owner,idx,deny,memo,&mut e);
                        for id in lists.ids(self.mask(t,owner,delta)) {
                            if cancel.is_some_and(|c|c.load(Ordering::Relaxed)){return None;}
                            if !self.viable(delta,id){continue;}
                            let rule=&owner.rules[id];
                            let applied=owner.rule_applies(id,&subject,t,memo,&mut e.work).0;
                            let record=match applied {
                                Some(true)=>{matched+=1;"match"},
                                None if rule.effect==Effect::Deny=>{uncertain+=1;"uncertain_deny"},
                                _=>continue,
                            };
                            let mut msg=serde_json::json!({"record":record,"revision":self.active_revision(),
                                "statement_id":id,"policy_kind":b.kind,"scope":b.scope,
                                "action":t.tuple.action,"resource":t.tuple.resource,
                                "statement":rule.explain_statement()});
                            if rule.binding_seq!=0 {
                                msg["binding_version"]=rule.binding_seq.into();
                                msg["storage"]=if delta{"delta".into()}else{"base".into()};
                            }
                            if !send(msg){return None;}
                        }
                    }
                }
            }
        }
        Some((matched,uncertain))
    }

    async fn eval<const COOPERATIVE: bool>(&self, e: &mut Eval<'_>) -> Result<Decision, Decision> {
        let s=Subject {caller:self.caller};
        let mut first=EvalMemo::default();
        let mut more:Vec<_>=(1..self.tuples.len()).map(|_|EvalMemo::default()).collect();
        // One immutable directory is pinned across all resources and both effects.
        for (i,t) in self.tuples.iter().enumerate() {
            let memo=if i==0 {&mut first}else{&mut more[i-1]};
            for b in &t.groups {
                for PageRef{owner,group:g} in b.sources(self.snapshot) {
                    let delta=!std::ptr::eq(owner,self.snapshot);
                    let mut local=EvalMemo::default();
                    let m=if delta{&mut local}else{&mut *memo};
                    let lists=self.candidates_for(t,owner,&g.deny,true,m,e);
                    for id in lists.ids(self.mask(t,owner,delta)) {
                        if !self.viable(delta,id){continue;}
                        if COOPERATIVE && e.done!=0 && e.done%COOPERATIVE_BATCH==0 {tokio::task::yield_now().await;}
                        e.charge()?;
                        match owner.rule_applies(id,&s,t,m,&mut e.work).0 {
                            Some(true)=>return Ok(Decision::ExplicitDeny),
                            None=>m.deny_unknown=true,
                            _=>(),
                        }
                    }
                    if delta && local.deny_unknown {memo.deny_unknown=true;}
                }
            }
        }
        let mut combined=Truth::True;
        for (i,t) in self.tuples.iter().enumerate() {
            let memo=if i==0 {&mut first}else{&mut more[i-1]};
            if memo.deny_unknown {
                combined=combined.and(Truth::Unknown);
                continue;
            }
            let (mut identity,mut any_resource,mut direct,mut limited,mut delegated)=
                (Truth::False,Truth::False,Truth::False,Truth::False,Truth::False);
            let (mut boundary,mut session,mut scp,mut endpoint,mut scoped)=
                (Truth::True,Truth::True,Truth::True,Truth::True,Truth::True);
            for b in &t.groups {
                if b.kind==KeyKind::Rcp { continue; }
                let principal_sensitive=matches!(b.kind,KeyKind::Resource|KeyKind::Trust);
                let mut m=Matches::empty();
                'sources: for PageRef{owner,group:g} in b.sources(self.snapshot) {
                    let delta=!std::ptr::eq(owner,self.snapshot);
                    let mut local=EvalMemo::default();
                    let cache=if delta{&mut local}else{&mut *memo};
                    let lists=self.candidates_for(t,owner,&g.allow,false,cache,e);
                    for id in lists.ids(self.mask(t,owner,delta)) {
                        if !self.viable(delta,id){continue;}
                        if COOPERATIVE && e.done!=0 && e.done%COOPERATIVE_BATCH==0 {tokio::task::yield_now().await;}
                        e.charge()?;
                        let (matches,target)=owner.rule_applies(id,&s,t,cache,&mut e.work);
                        let possible=match matches {
                            Some(true)=>Truth::True,
                            Some(false)=>continue,
                            None=>Truth::Unknown,
                        };
                        m.allow=m.allow.or(possible);
                        match target {
                            Match::Direct=>m.direct=m.direct.or(possible),
                            Match::Constrained=>m.constrained=m.constrained.or(possible),
                            Match::Delegated=>m.delegated=m.delegated.or(possible),
                            Match::No=>(),
                        }
                        if m.direct==Truth::True || (!principal_sensitive && m.allow==Truth::True) {break 'sources;}
                    }
                }
                match b.kind {
                    KeyKind::Identity=>identity=identity.or(m.allow),
                    KeyKind::Boundary=>boundary=boundary.and(m.allow),
                    KeyKind::Session=>session=session.and(m.allow),
                    KeyKind::Scp=>scp=scp.and(m.allow),
                    KeyKind::Endpoint=>endpoint=endpoint.and(m.allow),
                    KeyKind::ScopeDown=>scoped=scoped.and(m.allow),
                    KeyKind::Resource|KeyKind::Trust=>{
                        any_resource=any_resource.or(m.allow);
                        direct=direct.or(m.direct);limited=limited.or(m.constrained);
                        delegated=delegated.or(m.delegated);
                    }
                    KeyKind::Rcp=>(),
                }
            }
            let authenticated=self.caller.kind.iam();
            let cross=authenticated && t.tuple.resource_account.as_ref().is_some_and(|r|Some(r)!=self.caller.account.as_ref());
            let caller_allows=identity.and(boundary).and(session);
            let side=if !authenticated { any_resource }
                else if cross || t.mode==AccessMode::RequireBoth {caller_allows.and(any_resource)}
                else if t.mode==AccessMode::Trust {
                    direct.or(limited.and(boundary).and(session)).or(delegated.and(caller_allows))
                } else {caller_allows.or(direct).or(limited.and(boundary).and(session))};
            let per_resource=scp.and(endpoint).and(scoped).and(side);
            combined=combined.and(per_resource);
            // With explicit Deny already checked globally, another resource
            // being unknown cannot reverse a definite refusal.
            if combined==Truth::False {return Ok(Decision::ImplicitDeny);}
        }
        Ok(match combined{
            Truth::True=>Decision::Allow,
            Truth::Unknown=>Decision::Indeterminate,
            Truth::False=>Decision::ImplicitDeny,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value as J};
    const A: &str = "111111111111";
    const B: &str = "222222222222";
    const ALICE: &str = "arn:aws:iam::111111111111:user/alice";
    const ROLE: &str = "arn:aws:iam::111111111111:role/team";
    const SESSION: &str = "arn:aws:sts::111111111111:assumed-role/team/session";
    fn header() -> J {
        json!({"revision":7,"required_text":["team"],"actions":{
            "s3:GetObject":{"resource_types":{"object":"arn:aws:s3:::bucket/*"},"required_types":["object"]},
            "s3:PutObject":{"resource_types":{"object":"arn:aws:s3:::bucket/*"},"required_types":["object"]},
            "kms:Decrypt":{"resource_types":{"key":"arn:aws:kms:*:*:key/*"},"required_types":["key"],"mode":"require_both"},
            "sts:AssumeRole":{"resource_types":{"role":"arn:aws:iam::*:role/*"},"required_types":["role"],"mode":"trust"},
            "compute:Attach":{"resource_types":{"instance":"arn:jaco:compute:*:*:instance/*","disk":"arn:jaco:compute:*:*:disk/*"},
                "required_types":["instance","disk"],"dependencies":["kms:Decrypt"]}
        }})
    }
    fn bind(kind: &str, scope: &str, s: Vec<J>) -> J {
        json!({"kind":kind,"scope":scope,"policy":{"Version":"2012-10-17","Statement":s}})
    }
    fn grant(e: &str, a: &str, r: &str) -> J {
        json!({"Effect":e,"Action":a,"Resource":r})
    }
    fn snapshot(lines: &[J]) -> Snapshot {
        let mut s = header().to_string();
        for l in lines {
            s.push('\n');
            s.push_str(&l.to_string());
        }
        Snapshot::load(s.as_bytes()).unwrap()
    }
    fn q() -> J {
        json!({"action":"s3:GetObject","caller":{"id":ALICE,"kind":"user","account":A,"identity_scopes":["alice"],
        "attributes":{"team":"ops"}},"checks":[{"action":"s3:GetObject","resource_type":"object",
        "resource":"arn:aws:s3:::bucket/alice/a","resource_account":A}]})
    }
    fn decide(s: &Snapshot, v: J) -> Result<Decision, String> {
        let run = |mut q: Request, tuned| -> Result<Verdict, String> {
            let p = if tuned {
                s.prepare(&mut q)
            } else {
                s.prepare_inner::<false, false>(&mut q, true, true, true, false, &mut 0)
            }?;
            Ok(p.evaluate())
        };
        let baseline = run(serde_json::from_value(v.clone()).unwrap(), false);
        let tuned = run(serde_json::from_value(v).unwrap(), true);
        match (&baseline, &tuned) {
            (Ok(a), Ok(b)) => {
                assert_eq!(
                    (a.decision, a.revision, a.candidates),
                    (b.decision, b.revision, b.candidates)
                );
                assert!(b.evaluated <= a.evaluated);
            }
            (Err(a), Err(b)) => assert_eq!(a, b),
            (a, b) => panic!("request validation diverged: {a:?} vs {b:?}"),
        }
        tuned.map(|v| v.decision)
    }

    #[cfg(feature="control")]
    #[test]
    fn scoped_validation_reuses_only_identical_prior_documents() {
        let body=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/*"}
        ]}).to_string();
        let prior=BTreeMap::from([("alice".to_owned(),body.clone())]);
        let old=|id:&str|prior.get(id).map(String::as_str);
        let changed=body.replace("Allow","Invalid");
        for current in [
            prior.clone(),
            BTreeMap::from([("alice".to_owned(),changed.clone())]),
            BTreeMap::from([("alice".to_owned(),body.clone()),("new-scope".to_owned(),changed)]),
            BTreeMap::from([("bad scope".to_owned(),body.clone())]),
            BTreeMap::new(),
        ] {
            let cold=Snapshot::validate_scoped(header(),current.iter(),|_|None);
            assert_eq!(Snapshot::validate_scoped(header(),current.iter(),old),cold);
        }
        let mut invalid_header=header();
        invalid_header["revision"]=json!(0);
        assert!(Snapshot::validate_scoped(invalid_header,prior.iter(),old).is_err());
    }

    #[cfg(feature="control")]
    #[test]
    fn scoped_validation_agrees_with_serving_compile() {
        let valid=json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/*"},
            {"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/private",
             "Condition":{"StringEquals":{"team":"restricted"}}}
        ]}).to_string();
        let corpus=[
            (BTreeMap::new(),true),
            (BTreeMap::from([("alice".to_owned(),valid.clone())]),true),
            (BTreeMap::from([("bad scope".to_owned(),valid.clone())]),false),
            (BTreeMap::from([("alice".to_owned(),"{".to_owned())]),false),
            (BTreeMap::from([("alice".to_owned(),valid.replace("Deny","Broken"))]),false),
            (BTreeMap::from([("alice".to_owned(),valid.replace("StringEquals","NoSuchOperator"))]),false),
            (BTreeMap::from([("alice".to_owned(),valid.clone()),("z".to_owned(),"{".to_owned())]),false),
        ];
        for (policies,valid) in corpus {
            let full=Snapshot::load_scoped(header(),&policies).map(|_|());
            assert_eq!(full.is_ok(),valid);
            assert_eq!(Snapshot::validate_scoped(header(),policies.iter(),|_|None),full);
        }
        let policies=BTreeMap::from([("alice".to_owned(),valid)]);
        for h in [json!({}),json!({"revision":0,"actions":{}}), {
            let mut broken=header();
            broken["actions"]["s3:GetObject"]["dependencies"]=json!(["s3:NotRegistered"]);
            broken
        }] {
            let full=Snapshot::load_scoped(h.clone(),&policies).map(|_|());
            assert!(full.is_err());
            assert_eq!(Snapshot::validate_scoped(h,policies.iter(),|_|None),full);
        }
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn direct_scoped_build_matches_jsonl_and_rejects_invalid_documents() {
        let scopes = BTreeMap::from([
            ("alice".to_owned(),json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/*",
                 "Condition":{"StringEquals":{"team":"ops"}}},
                {"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/private*",
                 "Condition":{"IpAddress":{"source":"192.0.2.0/24"}}}
            ]}).to_string()),
            ("reader".to_owned(),json!({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/public/*"}
            ]}).to_string()),
        ]);
        let raw_build=|docs:&BTreeMap<String,String>|->Result<Snapshot,String>{
            let mut raw=header().to_string();
            for (scope,doc) in docs {
                let policy=serde_json::value::RawValue::from_string(doc.clone()).map_err(|e|e.to_string())?;
                raw.push('\n');
                raw.push_str(&json!({"kind":"identity","scope":scope,"policy":policy}).to_string());
            }
            Snapshot::load(raw.as_bytes())
        };
        let legacy=raw_build(&scopes).unwrap();
        let direct=Snapshot::load_scoped(header(),&scopes).unwrap();
        assert_eq!((legacy.revision(),legacy.len()),(direct.revision(),direct.len()));
        for id_sets in [json!(["alice"]),json!(["reader"]),json!(["alice","reader"]),json!([])] {
            for path in ["alice/a","alice/private-x","public/a","other/path"] {
                for team in ["ops","prod"] {
                    for source in ["192.0.2.1","203.0.113.1"] {
                        let mut payload=q();
                        payload["caller"]["attributes"]=json!({"team":team,"source":source});
                        payload["caller"]["identity_scopes"]=id_sets.clone();
                        payload["checks"][0]["resource"]=json!(format!("arn:aws:s3:::bucket/{path}"));
                        assert_eq!(decide(&legacy,payload.clone()),decide(&direct,payload));
                    }
                }
            }
        }
        for invalid in ["{", "null", "{\"Statement\":[]}", "{\"Version\":\"wrong\",\"Statement\":[{}]}"] {
            let mut bad=scopes.clone();
            bad.insert("invalid".into(),invalid.into());
            assert!(raw_build(&bad).is_err());
            assert!(Snapshot::load_scoped(header(),&bad).is_err());
        }
        let mut bad_scope=scopes.clone();
        bad_scope.insert("bad scope".into(),scopes["alice"].clone());
        assert!(raw_build(&bad_scope).is_err());
        assert!(Snapshot::load_scoped(header(),&bad_scope).is_err());
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn cached_scoped_documents_rebuild_indices_on_add_edit_delete() {
        let allow = json!({"Version":"2012-10-17","Statement":[
            {"Sid":"Ops","Effect":"Allow","Action":"s3:GetObject",
             "Resource":"arn:aws:s3:::bucket/alice/*",
             "Condition":{"StringEqualsIgnoreCase":{"team":"OPS"}}}
        ]}).to_string();
        let deny = json!({"Version":"2012-10-17","Statement":[
            {"Sid":"Office","Effect":"Deny","Action":"s3:GetObject",
             "Resource":"arn:aws:s3:::bucket/alice/private*",
             "Condition":{"IpAddress":{"source":"192.0.2.0/24"},"NumericLessThan":{"level":10}}}
        ]}).to_string();
        let old = BTreeMap::from([("alice".to_string(), allow.clone()), ("retired".into(), deny.clone())]);
        let start = Snapshot::load_scoped_cached(header(), &old, true, None).unwrap();
        let changes = [BTreeMap::from([("alice".into(),allow),("retired".into(),deny.clone()),("aaa".into(),deny.clone())]),
                       BTreeMap::from([("alice".into(),deny.clone()),("aaa".into(),deny)])];
        let mut previous = start;
        let mut old_docs = old;
        for docs in changes {
            let hot = Snapshot::load_scoped_cached(header(), &docs, true, Some((&old_docs,&previous))).unwrap();
            let cold = Snapshot::load_scoped(header(), &docs).unwrap();
            assert_eq!(hot.len(),cold.len());
            assert!(!hot.scoped_spans.as_ref().unwrap().contains_key("retired") || docs.contains_key("retired"));
            for (id,body) in &docs {
                let rule = &hot.rules[hot.scoped_spans.as_ref().unwrap()[id].start];
                if old_docs.get(id)==Some(body) {
                    let prev = &previous.rules[previous.scoped_spans.as_ref().unwrap()[id].start];
                    assert!(Arc::ptr_eq(&prev.resource.as_ref().unwrap(), &rule.resource.as_ref().unwrap()));
                }
            }
            for path in ["alice/a","alice/private-x","other/path"] {
                for team in ["ops","prod"] {
                    for source in ["192.0.2.1","203.0.113.1"] {
                        for level in [9,10] {
                            let mut payload=q();
                            payload["caller"]["attributes"]=json!({"team":team,"source":source,"level":level});
                            payload["caller"]["identity_scopes"]=json!(docs.keys().collect::<Vec<_>>());
                            payload["checks"][0]["resource"]=json!(format!("arn:aws:s3:::bucket/{path}"));
                            let expected = if path == "alice/private-x" && source == "192.0.2.1" && level == 9 {
                                Decision::ExplicitDeny
                            } else if path.starts_with("alice/") && team == "ops" && docs.contains_key("retired") {
                                Decision::Allow
                            } else {
                                Decision::ImplicitDeny
                            };
                            assert_eq!(decide(&cold,payload.clone()),Ok(expected));
                            assert_eq!(decide(&hot,payload),Ok(expected));
                        }
                    }
                }
            }
            previous=hot;
            old_docs=docs;
        }
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn compact_scoped_inputs_index_exact_bytes_at_utf8_boundaries() {
        let snapshot=Snapshot::load_scoped_sharded(header(),&BTreeMap::new(),None).unwrap();
        let docs=BTreeMap::from([
            ("demo/a".to_owned(),"{\"text\":\"权限🐾\"}".to_owned()),
            ("demo/a1".to_owned(),"".to_owned()),
            ("demo/z".to_owned(),"尾".to_owned()),
        ]);
        let size=docs.iter().map(|(id,body)|id.len()+body.len()+8).sum::<usize>();
        let cached=snapshot.compact_scoped_shard_inputs(&docs,size).unwrap();
        assert_eq!(cached.bytes.len()+std::mem::size_of_val(cached.rows.as_ref()),size);
        for (id,body) in &docs{assert_eq!(cached.body(id),Some(body.as_str()));}
        for missing in ["demo","demo/a0","demo/a11","demo/zz","demo/尾"]{
            assert_eq!(cached.body(missing),None);
        }
        let partial=snapshot.compact_scoped_shard_inputs(&docs,size-1);
        if let Some(reuse)=partial {
            assert!(reuse.bytes.len()+std::mem::size_of_val(reuse.rows.as_ref())<size);
        }
        assert!(snapshot.compact_scoped_shard_inputs(&docs,0).is_none());
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn ordered_shard_diff_marks_insert_delete_and_exact_body_edits() {
        let shards=ScopedShards{width:LARGE_SCOPED_SHARD_COUNT,hash:Default::default(),owners:Vec::new()};
        let old=BTreeMap::from([("a".into(),"delete".into()),("b".into(),"same".into()),("c".into(),"权限".into())]);
        let mut next=old.clone();
        next.remove("a");
        next.insert("c".into(),"权限 ".into());
        next.insert("z".into(),"new".into());
        let expected=["a","c","z"].into_iter().fold(0,|mask,id|mask|(1u64<<shards.slot(id)));
        assert_eq!(Snapshot::changed_scoped_slots(&shards,&old,&next),expected);
        assert_eq!(Snapshot::changed_scoped_slots(&shards,&next,&old),expected);
        assert_eq!(Snapshot::changed_scoped_slots(&shards,&old,&old),0);
        assert_eq!(Snapshot::changed_scoped_slots(&shards,&BTreeMap::new(),&next),
                   next.keys().fold(0,|mask,id|mask|(1u64<<shards.slot(id))));
    }

    #[cfg(feature="scoped-policy")]
    #[test]
    fn scoped_shard_word_shift_preserves_mask_deny_and_explain() {
        let first=Snapshot::load_scoped_sharded(header(),&BTreeMap::new(),None).unwrap();
        let owners=first.scoped_shards.as_ref().unwrap();
        let slot=owners.slot("early");
        let keys:Vec<_>=(0..10000).map(|i|format!("late/{i:04}"))
            .filter(|name|owners.slot(name)==slot).take(66).collect();
        assert_eq!(keys.len(),66);
        let cross=(0..10000).map(|i|format!("other/{i:04}"))
            .find(|name|owners.slot(name)!=slot).unwrap();
        let json_policy=|effects:Vec<J>|json!({"Version":"2012-10-17","Statement":effects}).to_string();
        let target=&keys[63];
        let deny=&keys[65];
        let mut docs:BTreeMap<_,_>=keys.iter().map(|k| (k.clone(),
            json_policy(vec![grant("Allow","s3:PutObject","arn:aws:s3:::bucket/alice/*")]))).collect();
        docs.insert(target.clone(),json_policy(vec![grant("Allow","s3:GetObject","arn:aws:s3:::bucket/alice/*")]));
        docs.insert(deny.clone(),json_policy(vec![grant("Deny","s3:Get*","arn:aws:s3:::bucket/alice/private*")]));
        docs.insert(cross.clone(),json_policy(vec![grant("Deny","s3:GetObject","arn:aws:s3:::bucket/alice/cross*")]));
        let initial=Snapshot::load_scoped_sharded(header(),&docs,Some((&BTreeMap::new(),&first))).unwrap();
        let mut next=docs.clone();
        next.insert("early".into(),json_policy(vec![grant("Allow","s3:PutObject","*")]));
        let shifted=Snapshot::load_scoped_sharded(header(),&next,Some((&docs,&initial))).unwrap();
        let removed=Snapshot::load_scoped_sharded(header(),&docs,Some((&next,&shifted))).unwrap();
        let spans=|s:&Snapshot,id:&str| s.scoped_shards.as_ref().unwrap().owners[slot].scoped_spans.as_ref().unwrap()[id].start;
        assert_eq!((spans(&initial,target),spans(&shifted,target),spans(&removed,target)),(63,64,63));
        for i in 0..owners.width {
            let a=&initial.scoped_shards.as_ref().unwrap().owners[i];
            let b=&shifted.scoped_shards.as_ref().unwrap().owners[i];
            assert_eq!(Arc::ptr_eq(a,b),i!=slot);
        }
        assert_eq!((scoped_shard_count(59_999,None),scoped_shard_count(60_000,Some(32))),(32,64));
        assert_eq!((scoped_shard_count(59_999,Some(64)),scoped_shard_count(32_000,Some(64))),(64,64));
        assert_eq!(scoped_shard_count(31_999,Some(64)),32);
        let widened=Snapshot::load_scoped_sharded_with_width(header(),&next,Some((&docs,&removed)),64).unwrap();
        let narrowed=Snapshot::load_scoped_sharded_with_width(header(),&docs,Some((&next,&widened)),32).unwrap();
        // At the same 64-slot width, removal and insertion must rebuild just
        // the changed slot, even when rules straddle a bitmap word boundary.
        let wide_removed=Snapshot::load_scoped_sharded_with_width(header(),&docs,Some((&next,&widened)),64).unwrap();
        let wide_restored=Snapshot::load_scoped_sharded_with_width(header(),&next,Some((&docs,&wide_removed)),64).unwrap();
        let wide_slot=widened.scoped_shards.as_ref().unwrap().slot("early");
        for (old,new) in [(&widened,&wide_removed),(&wide_removed,&wide_restored)]{
            let old=old.scoped_shards.as_ref().unwrap();
            let new=new.scoped_shards.as_ref().unwrap();
            for i in 0..old.width { assert_eq!(Arc::ptr_eq(&old.owners[i],&new.owners[i]),i!=wide_slot); }
        }
        for (old,new) in [(&removed,&widened),(&widened,&narrowed)]{
            let old=old.scoped_shards.as_ref().unwrap();
            let new=new.scoped_shards.as_ref().unwrap();
            assert_ne!(old.width,new.width);
            assert!(!old.owners.iter().any(|a|new.owners.iter().any(|b|Arc::ptr_eq(a,b))));
        }
        for (snapshot,input) in [(&initial,&docs),(&shifted,&next),(&removed,&docs),
            (&widened,&next),(&narrowed,&docs),(&wide_removed,&docs),(&wide_restored,&next)] {
            let cold=Snapshot::load_scoped(header(),input).unwrap();
            for (path,expected) in [("alice/private-report",Decision::ExplicitDeny),("alice/public",Decision::Allow),
                                    ("alice/cross-report",Decision::ExplicitDeny),
                                    ("other/public",Decision::ImplicitDeny)] {
                let mut payload=q();
                payload["caller"]["identity_scopes"]=json!([target,deny,&cross]);
                payload["checks"][0]["resource"]=json!(format!("arn:aws:s3:::bucket/{path}"));
                let trace=|s:&Snapshot| {
                    let mut q=serde_json::from_value(payload.clone()).unwrap();
                    let plan=s.prepare_scoped_at(&mut q,8).unwrap();
                    let mut rows=Vec::new();
                    let counts=plan.trace_all(None,|mut r| {
                        r.as_object_mut().unwrap().remove("statement_id");
                        rows.push(r.to_string());
                        true
                    }).unwrap();
                    rows.sort_unstable();
                    let result=plan.evaluate();
                    (result.decision,result.revision,counts,rows)
                };
                let got=trace(snapshot);
                assert_eq!(got.0,expected);
                assert_eq!(got,trace(&cold));
            }
        }
    }

    #[test]
    fn dynamic_gate_is_equivalent_to_the_original_clause() {
        for op in ["StringEquals","StringNotEquals","StringEqualsIfExists","StringNotEqualsIfExists"] {
            let c=Clause::compile_document(op,"mode".into(),json!("${aws:PrincipalTag/p}"),true).unwrap();
            let (key,t,negated,if_exists)=c.dynamic_text_gate().unwrap();
            let gate=GateKey::DynamicText{key:key.into(),template:Arc::new(t.clone()),negated,if_exists};
            for shape in [json!({"mode":"*","aws:principaltag/p":"*"}),json!({"mode":"a","aws:principaltag/p":"*"}),
                json!({"mode":"雪","aws:principaltag/p":"雪"}),json!({"mode":"a"}),json!({"mode":7,"aws:principaltag/p":"foo"}),
                json!({"mode":[]}),json!({"mode":["x"]}),json!({})] {
                let attrs=serde_json::from_value(shape).unwrap();
                assert_eq!(gate.check(&attrs),c.eval(&attrs));
            }
        }
    }

    #[test]
    fn composite_bitmap_is_a_superset_and_preserves_ordinals() {
        let key=ComboKey {a_key:"number".into(),a_kind:NativeKind::Number(3),b_key:"prefix".into(),b_kind:NativeKind::Ip};
        let mut rows=ComboRows::new(&key);
        for i in 0usize..192 {
            let net=if i%3==0 {"192.0.2.0/24"} else {"203.0.113.0/24"};
            rows.insert(i+1000,NativeAnchor::Number(3,BigDecimal::from((i%2) as u64)),NativeAnchor::Ip(net.parse().unwrap()));
        }
        rows.finish();
        let mut memo=InlineMemo::default();
        let mut gc=0;let mut bw=0;
        let attrs=serde_json::from_value(json!({"number":1,"prefix":"192.0.2.7"})).unwrap();
        let got:Vec<_>=rows.intersect(&key,&attrs,&mut GateAccess::Prime(&mut memo,&mut gc,&mut bw)).ids(None).collect();
        assert_eq!(got,(0usize..192).filter(|i| i%6==0).map(|i|1000+i).collect::<Vec<_>>());
        assert_eq!(bw,3);
        let attrs=serde_json::from_value(json!({"number":"invalid","prefix":"192.0.2.7"})).unwrap();
        let got:Vec<_>=rows.intersect(&key,&attrs,&mut GateAccess::Prime(&mut memo,&mut gc,&mut bw)).ids(None).collect();
        assert_eq!(got,(0usize..192).step_by(3).map(|i|1000+i).collect::<Vec<_>>());
    }

    #[test]
    fn compiled_range_keeps_exact_boundaries_and_partial_blocks() {
        let n=513usize;
        let value_for=|local:usize| ((local*197)%n/3) as i128 - 81;
        for op in 0..5 {
            let mut raw=BTreeMap::new();
            for i in 0..n { raw.entry(value_for(i)).or_insert_with(Vec::new).push(i); }
            let mut pool=BitmapPool::new();
            let idx=CompiledRange::new(op,raw,n.div_ceil(64),n,&mut pool);
            if let CompiledRange::Threshold(_,r)=&idx {
                assert!(r.checkpoints.len()*n.div_ceil(64)<=n);
            }
            for q in -85..95 {
                let wanted:Vec<_>=(0..n).filter(|&i| {
                    let v=value_for(i);
                    match op { 0=>v==q, 1=>v>q, 2=>v>=q, 3=>v<q, _=>v<=q }
                }).collect();
                let got=match idx.lookup(&q) {
                    Axis::All=>(0..n).collect::<Vec<_>>(),
                    Axis::Parts(a)=>{
                        let mut ids=a.sorted_sparse().into_owned();
                        for k in 0..n.div_ceil(64) { append_bits(&mut ids,k,a.word(k)); }
                        assert_eq!(a.len,ids.len());
                        ids.sort_unstable();
                        ids
                    }
                };
                assert_eq!(got,wanted,"op {op}, value {q}");
            }
        }
    }

    #[test]
    fn compiled_intersection_handles_sparse_edges_and_overlapping_ipv6_prefixes() {
        let n=513usize;
        let key=ComboKey { a_key:"when".into(), a_kind:NativeKind::Date(4), b_key:"ip".into(), b_kind:NativeKind::Ip };
        let mut rows=ComboRows::new(&key);
        for i in 0..n {
            let network=match i%7 {
                0|1 => "2001:db8::/32",
                2|3 => "2001:db8:1234::/48",
                4 => "2001:db8:1234::1/128",
                5 => "192.0.2.0/24",
                _=> "2001:db9::/32",
            };
            rows.insert(i*3,NativeAnchor::Date(4,aws::date(&Value::Text(((i*197)%n).to_string())).unwrap()),NativeAnchor::Ip(network.parse().unwrap()));
        }
        rows.finish();
        for value in [7usize,63,64,65,80,95,101,144,191] {
            for (ip,accept) in [("2001:db8:1234::1", 5), ("2001:db8:1234::2", 4), ("2001:db8:9876::1", 2)] {
                let attrs=serde_json::from_value(json!({"when":value.to_string(),"ip":ip})).unwrap();
                let mut memo=InlineMemo::default();
                let mut gc=0;let mut bw=0;
                let got:Vec<_>=rows.intersect(&key,&attrs,&mut GateAccess::Prime(&mut memo,&mut gc,&mut bw)).ids(None).collect();
                let expect:Vec<_>=(0..n).filter(|&i| (i*197)%n<=value && i%7<accept).map(|i|i*3).collect();
                assert_eq!(got,expect);
            }
        }
    }

    #[test]
    fn each_set_operator_can_use_its_own_witness() {
        let s=snapshot(&[bind("identity","alice",vec![json!({"Sid":"IndependentWitnesses","Effect":"Deny",
            "Action":"*","Resource":"*","Condition":{
                "ForAnyValue:NumericGreaterThan":{"score":7},
                "ForAnyValue:NumericLessThan":{"score":3}
            }})])]);
        for (v,want) in [(json!([1,10]),true),(json!([10,1,1]),true),(json!([1]),false),(json!([10]),false),(json!([5]),false),(json!([]),false)] {
            let mut doc=q();
            doc["caller"]["attributes"]["score"]=v;
            let mut out=None;
            for indexed in [false,true] {
                let mut rq=serde_json::from_value(doc.clone()).unwrap();
                let plan=s.prepare_strategy(&mut rq,true,indexed).unwrap();
                assert_eq!(plan.evaluate().decision,if want {Decision::ExplicitDeny} else {Decision::ImplicitDeny});
                let mut ids=Vec::new();
                plan.trace_all(None,|x|{ids.push(x["statement"]["Sid"].as_str().unwrap().to_owned());true}).unwrap();
                if let Some(old)=&out{assert_eq!(old,&ids);} else{out=Some(ids);}
            }
        }
    }

    #[test]
    fn native_threshold_and_cidr_indices_do_not_exclude_matches() {
        let pivot=3i128;
        let m: BTreeMap<_,_>=[(1i128,vec![0]),(3,vec![1]),(5,vec![2])].into_iter().collect();
        for (op,want) in [(0,vec![1]),(1,vec![2]),(2,vec![1,2]),(3,vec![0]),(4,vec![0,1])] {
            let mut got=Vec::new();
            range_visit(op,&m,&pivot,&[0,1,2],&mut |v|got.extend_from_slice(v));
            assert_eq!(got,want);
        }
        let mut p=IpPostings::default();
        for (i,c) in ["0.0.0.0/0","192.0.2.0/24","192.0.2.5/32","::/0","2001:db8::/32","2001:db8::1/128"].into_iter().enumerate() {
            p.add(c.parse().unwrap(),i);
        }
        for (ip,want) in [("192.0.2.5",vec![0,1,2]),("198.51.100.9",vec![0]),("2001:db8::1",vec![3,4,5]),("2001:db9::1",vec![3])]{
            let mut got=Vec::new();p.visit(ip.parse().unwrap(),&mut |v|got.extend_from_slice(v));got.sort_unstable();
            assert_eq!(got,want);
        }
    }

    #[test]
    fn shared_blocks_preserve_late_matches_and_unicode_width() {
        assert!(block_matches("head🙂tailxx","head?tail",BlockPosition::Prefix));
        assert!(!block_matches("head🙂🙂tailxx","head?tail",BlockPosition::Prefix));
        assert!(block_matches("xx-owner🙂prod🙂🙂","-owner?prod??",BlockPosition::Suffix));
        assert!(!block_matches("xx-owner----prodzz","-owner?prod??",BlockPosition::Suffix));
        assert!(block_matches("aaabz","aa?z",BlockPosition::Anywhere)); // overlapping second “aa”
        assert!(!block_matches("aaaabx","aa?z",BlockPosition::Anywhere));
    }

    #[test]
    fn group_text_gate_matches_full_operator_for_every_input_shape() {
        for op in ["StringEquals","StringNotEquals","StringEqualsIfExists","StringNotEqualsIfExists"] {
            let clause=Clause::compile_document(op,"mode".into(),json!("ordinary"),true).unwrap();
            let (key,text,negated,if_exists)=clause.static_text_gate().unwrap();
            let spec=GateKey::Text{key:key.into(),text:text.into(),negated,if_exists};
            for shape in [json!({}),json!({"mode":"ordinary"}),json!({"mode":"late"}),json!({"mode":[]}),
                json!({"mode":[1]}),json!({"mode":["ordinary"]}),json!({"mode":7}),json!({"mode":true})] {
                let attrs=serde_json::from_value(shape).unwrap();
                assert_eq!(spec.check(&attrs),clause.eval(&attrs),"{op} {attrs:?}");
            }
        }
    }

    #[test]
    fn gate_results_do_not_cross_resource_tuples() {
        let stmts = (0..80).map(|i| json!({"Sid":format!("Deny{i}"),"Effect":"Deny",
            "Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/alice/*",
            "Condition":{"StringNotEquals":{"mode":"ordinary"}}})).collect();
        let snap=snapshot(&[bind("identity","alice",stmts)]);
        assert_eq!(snap.rule_gate.len(),80);
        let mut doc=q();
        let mut first=doc["checks"][0].clone();
        first["attributes"]=json!({"mode":"ordinary"});
        let mut second=first.clone();
        second["resource"]=json!("arn:aws:s3:::bucket/alice/b");
        second["attributes"]["mode"]=json!("late");
        doc["checks"]=json!([first,second]);
        let mut req=serde_json::from_value(doc).unwrap();
        let plan=snap.prepare(&mut req).unwrap();
        let v=plan.evaluate();
        assert_eq!(v.candidates,80);
        assert_eq!(v.evaluated,1);
        assert_eq!(v.decision,Decision::ExplicitDeny);
    }

    #[test]
    fn shared_identity_body_keeps_each_binding_and_sid() {
        let duplicate = |sid: &str| json!({"Sid":sid,"Effect":"Allow","Action":"s3:GetObject",
            "Resource":"*","Condition":{"StringEquals":{"team":"ops"}}});
        let s = snapshot(&[
            bind("identity","alice",vec![duplicate("First")]),
            bind("identity","other",vec![duplicate("Second")]),
        ]);
        assert_eq!(s.body_alias.len(),2);
        assert_eq!(s.body_alias.get(&0),s.body_alias.get(&1));
        for (scopes,want) in [
            (json!(["alice","other"]),vec!["First","Second"]),
            (json!(["other"]),vec!["Second"]),
        ] {
            let mut doc=q();
            doc["caller"]["identity_scopes"]=scopes;
            doc["caller"]["attributes"]["team"]=json!("ops");
            let mut req=serde_json::from_value(doc).unwrap();
            let plan=s.prepare(&mut req).unwrap();
            assert_eq!(plan.evaluate().decision,Decision::Allow);
            let mut sids=Vec::new();
            plan.trace_all(None,|x|{sids.push(x["statement"]["Sid"].as_str().unwrap().to_owned());true}).unwrap();
            assert_eq!(sids,want);
        }
    }

    #[test]
    fn reused_typed_operand_matches_reference_across_types_and_list_shapes() {
        let cases = [
            ("NumericGreaterThan",json!("9007199254740993.125")),
            ("ForAnyValue:NumericGreaterThan",json!(2)),
            ("ForAllValues:NumericLessThanEquals",json!(100)),
            ("DateGreaterThanEquals",json!("2026-12-05T00:00:00Z")),
            ("DateNotEquals",json!("2026-12-05T00:00:00Z")),
            ("IpAddress",json!("2001:db8::/32")),
            ("NotIpAddress",json!("192.0.2.0/24")),
            ("BinaryEquals",json!("aGk=")),
        ];
        let clauses: Vec<_> = cases.into_iter().map(|(op,p)| Clause::compile_document(op,"input".into(),p,true).unwrap()).collect();
        for v in [None,Some(json!(null)),Some(json!(false)),Some(json!(["2","invalid"])),
            Some(json!([])),Some(json!(9007199254740993_i64)),Some(json!("9007199254740993.126")),
            Some(json!("2026-12-05T08:00:00+08:00")),Some(json!("2001:db8::1")),Some(json!("aGk="))] {
            let mut attrs=Attributes::new();
            if let Some(v)=v { if let Ok(v)=serde_json::from_value(v) { attrs.insert("input".into(), v); } }
            let mut memo=aws::TypedMemo::default();
            for _ in 0..3 {
                for c in &clauses { assert_eq!(c.eval_reusing(&attrs,&mut memo),c.eval(&attrs)); }
            }
        }
    }

    #[test]
    fn ordered_bitmap_matches_list_filter_across_words_and_repeated_bits() {
        let mut exact = HashMap::new();
        exact.insert(0, (1 << 1) | (1 << 4) | (1 << 63));
        exact.insert(1, (1 << 0) | (1 << 63));
        let pass = [1 << 2, 1 << 1, 1 << 0];
        let mask = ActionMask {
            always_visit: &pass,
            exact: Some(&exact),
        };
        let mut data = vec![0, 1, 2, 1, 1, 63, 64, 65, 127, 128, 129, 0, 63, 2];
        let mut seed = 123u64;
        for _ in 0..20000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            data.push((seed >> 32) as usize % 192);
        }
        assert_eq!(
            BitmapPosting::new(&data, mask).collect::<Vec<_>>(),
            data.iter()
                .copied()
                .filter(|&id| mask.word(id / 64) & (1u64 << (id % 64)) != 0)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn uniform_bitmap_preserves_traces_with_action_or_wildcards_and_not_action() {
        let rules = vec![
            json!({"Sid":"Single","Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::bucket/alice/*"}),
            json!({"Sid":"Or","Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"*"}),
            json!({"Sid":"Wildcard","Effect":"Deny","Action":"s3:Get*","Resource":"*","Condition":{"NumericGreaterThan":{"score":1}}}),
            json!({"Sid":"Excluded","Effect":"Deny","NotAction":"s3:GetObject","Resource":"*"}),
            json!({"Sid":"Fallback","Effect":"Deny","Action":["s3:PutObject","s3:Get*"],"Resource":"*","Condition":{"StringEquals":{"team":"blocked"}}}),
        ];
        let s = snapshot(&[bind("identity", "alice", rules)]);
        for score in [json!(0), json!(2), json!(true)] {
            for act in ["s3:GetObject", "s3:PutObject"] {
                let mut doc = q();
                doc["action"] = json!(act);
                doc["checks"][0]["action"] = json!(act);
                doc["caller"]["attributes"]["score"] = score.clone();
                let run = |bitmap| {
                    let mut request = serde_json::from_value(doc.clone()).unwrap();
                    let plan = s
                        .prepare_inner::<true, false>(
                            &mut request,
                            true,
                            true,
                            true,
                            bitmap,
                            &mut 0,
                        )
                        .unwrap();
                    let v = plan.evaluate();
                    let mut trace = Vec::new();
                    plan.trace_all(None, |x| {
                        trace.push(x);
                        true
                    })
                    .unwrap();
                    (v.decision, trace)
                };
                assert_eq!(run(false), run(true));
            }
        }
    }
    #[test]
    fn tail_numeric_pruning_preserves_decisions_and_rule_traces() {
        let operators = [
            "NumericEquals",
            "NumericLessThan",
            "NumericLessThanEquals",
            "NumericGreaterThan",
            "NumericGreaterThanEquals",
        ];
        let mut seen_prune = false;
        for (n, op) in operators.into_iter().enumerate() {
            for effect in ["Allow", "Deny"] {
                let mut rules = vec![
                    json!({"Sid":"Pair","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*tag?"},(op):{"score":"9007199254740993.125"}}}),
                    json!({"Sid":"Other","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*different?"},(op):{"score":5}}}),
                    // These variants are deliberately not numeric index anchors.
                    json!({"Sid":"IfExists","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*fallback?"},"NumericGreaterThanIfExists":{"score":9}}}),
                    json!({"Sid":"Any","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*set?"},"ForAnyValue:NumericGreaterThan":{"score":9}}}),
                    json!({"Sid":"Negated","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*neg?"},"NumericNotEquals":{"score":9}}}),
                    json!({"Sid":"Multi","Effect":effect,"Action":"s3:GetObject","Resource":"*",
                           "Condition":{"StringLike":{"label":"*multi?"},"NumericGreaterThan":{"score":[9,11]}}}),
                ];
                if effect == "Deny" {
                    rules.push(grant("Allow", "s3:GetObject", "*"));
                }
                let snap = snapshot(&[bind("identity", "alice", rules)]);
                let values = [
                    None,
                    Some(json!("9007199254740993.125")),
                    Some(json!("9007199254740993.124")),
                    Some(json!("9007199254740993.126")),
                    Some(json!(3)),
                    Some(json!(true)),
                    Some(json!([])),
                    Some(json!([10, 11])),
                    Some(json!("not-a-num")),
                    Some(serde_json::from_str("9007199254740993.125").unwrap()),
                    Some(json!("9.007199254740993125e15")),
                ];
                for label in [
                    json!("prefix-tag雪"),
                    json!("x-different!"),
                    json!("x-fallback!"),
                    json!("x-set!"),
                    json!("x-neg!"),
                    json!("x-multi!"),
                    json!("miss"),
                    json!(true),
                ] {
                    for v in &values {
                        let mut request = q();
                        request["caller"]["attributes"]["label"] = label.clone();
                        if let Some(v) = v {
                            request["caller"]["attributes"]["score"] = v.clone();
                        }
                        let run = |numeric| {
                            let mut request = serde_json::from_value(request.clone()).unwrap();
                            let p = snap
                                .prepare_inner::<true, false>(
                                    &mut request,
                                    true,
                                    true,
                                    numeric,
                                    true,
                                    &mut 0,
                                )
                                .unwrap();
                            let result = p.evaluate();
                            let mut trace = Vec::new();
                            p.trace_all(None, |v| {
                                trace.push(v.to_string());
                                true
                            })
                            .unwrap();
                            trace.sort_unstable();
                            (result, trace)
                        };
                        let (a, x) = run(false);
                        let (b, y) = run(true);
                        assert_eq!(a.decision, b.decision, "{n} {effect} {request}");
                        assert_eq!(x, y, "{n} {effect} {request}");
                        assert!(b.candidates <= a.candidates);
                        seen_prune |= b.candidates < a.candidates;
                    }
                }
            }
        }
        assert!(seen_prune, "fixture must exercise the composite index");
    }

    #[test]
    fn fast_prepare_preserves_trusted_context_conflicts_and_duplicate_scopes() {
        let s = snapshot(&[bind(
            "identity",
            "alice",
            vec![grant("Allow", "s3:GetObject", "*")],
        )]);
        let mut same = q();
        same["caller"]["attributes"]["AWS:PrincipalAccount"] = json!(A);
        assert_eq!(decide(&s, same), Ok(Decision::Allow));
        let mut conflict = q();
        conflict["caller"]["attributes"]["AWS:PrincipalAccount"] = json!(B);
        assert!(decide(&s, conflict)
            .unwrap_err()
            .contains("trusted context conflicts"));
        let mut dupe = q();
        dupe["caller"]["identity_scopes"] = json!(["alice", "alice"]);
        assert!(decide(&s, dupe).unwrap_err().contains("duplicate"));
        let mut bad_resource = q();
        bad_resource["checks"][0]["resource"] = json!("arn:aws:s3:::other/thing");
        assert!(decide(&s, bad_resource).is_err());
    }

    #[tokio::test]
    async fn wide_eval_yields_without_losing_late_deny_or_counts() {
        use std::{
            future::Future,
            task::{Context, Poll},
        };
        let mut rules: Vec<_> = (0..(2 * COOPERATIVE_BATCH))
            .map(|i| {
                json!({"Effect":"Deny","Action":"s3:GetObject","Resource":"*",
                "Condition":{"StringEqualsIgnoreCase":{"label":[format!("unused-{i}"), format!("absent-{i}")] }}})
            })
            .collect();
        rules.push(grant("Deny", "s3:GetObject", "*"));
        let s = snapshot(&[bind("identity", "alice", rules)]);
        let mut query = serde_json::from_value(q()).unwrap();
        let p = s.prepare(&mut query).unwrap();
        let baseline = p.evaluate();
        assert_eq!(baseline.decision, Decision::ExplicitDeny);
        assert_eq!(baseline.evaluated, 2 * COOPERATIVE_BATCH + 1);
        let mut wide = Box::pin(p.evaluate_cooperatively());
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        assert!(matches!(wide.as_mut().poll(&mut cx), Poll::Pending));
        let mut fast = q();
        fast["caller"]["identity_scopes"] = json!([]);
        let mut fast = serde_json::from_value(fast).unwrap();
        assert_eq!(
            s.prepare(&mut fast)
                .unwrap()
                .evaluate_cooperatively()
                .await
                .decision,
            Decision::ImplicitDeny
        );
        let cooperative = wide.await;
        assert_eq!(cooperative.decision, baseline.decision);
        assert_eq!(cooperative.evaluated, baseline.evaluated);
        assert_eq!(cooperative.candidates, baseline.candidates);
    }

    #[test]
    fn cross_account_needs_both_and_explicit_deny_wins() {
        let id = bind(
            "identity",
            "alice",
            vec![grant("Allow", "s3:GetObject", "*")],
        );
        let res = bind(
            "resource",
            "bucket",
            vec![json!({"Effect":"Allow","Action":"s3:GetObject",
            "Resource":"arn:aws:s3:::bucket/*","Principal":{"AWS":A}})],
        );
        let explicit = bind(
            "scp",
            "blocked",
            vec![grant("Allow", "*", "*"), grant("Deny", "s3:GetObject", "*")],
        );
        let s = snapshot(&[id, res, explicit]);
        let mut j = q();
        j["checks"][0]["resource_account"] = json!(B);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["checks"][0]["resource_policy"] = json!("bucket");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["caller"]["scp_path"] = json!(["blocked"]);
        assert_eq!(decide(&s, j), Ok(Decision::ExplicitDeny));
    }
    #[test]
    fn direct_session_and_role_arn_have_different_boundary_behavior() {
        let p = |name: &str, who: &str| {
            bind(
                "resource",
                name,
                vec![
                    json!({"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Principal":{"AWS":who}}),
                ],
            )
        };
        let b = bind(
            "boundary",
            "limit",
            vec![grant("Allow", "s3:PutObject", "*")],
        );
        let s = snapshot(&[p("to-role", ROLE), p("to-session", SESSION), b]);
        let mut j = q();
        j["caller"] = json!({"id":SESSION,"kind":"assumed_role","account":A,"role_arn":ROLE,"boundary_scope":"limit",
                            "attributes":{"team":"ops"}});
        j["checks"][0]["resource_policy"] = json!("to-role");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["checks"][0]["resource_policy"] = json!("to-session");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["checks"][0]["resource_account"] = json!(B);
        assert_eq!(decide(&s, j), Ok(Decision::ImplicitDeny));
    }
    #[test]
    fn scp_levels_intersect_and_notprincipal_boundary_exception() {
        let id = bind(
            "identity",
            "alice",
            vec![grant("Allow", "s3:GetObject", "*")],
        );
        let root = bind("scp", "root", vec![grant("Allow", "*", "*")]);
        let ou = bind("scp", "ou", vec![grant("Allow", "s3:PutObject", "*")]);
        let boundary = bind("boundary", "bound", vec![grant("Allow", "*", "*")]);
        let except = bind(
            "resource",
            "r",
            vec![
                json!({"Effect":"Deny","Action":"s3:GetObject","Resource":"*","NotPrincipal":{"AWS":ALICE}}),
            ],
        );
        let s = snapshot(&[id, root, ou, boundary, except]);
        let mut j = q();
        j["caller"]["scp_path"] = json!(["root", "ou"]);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["caller"]["scp_path"] = json!(["root"]);
        j["checks"][0]["resource_policy"] = json!("r");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["caller"]["boundary_scope"] = json!("bound");
        assert_eq!(decide(&s, j), Ok(Decision::ExplicitDeny));
    }
    #[test]
    fn resource_variable_substitution_does_not_expand_wildcards() {
        let p = bind(
            "identity",
            "alice",
            vec![json!({"Effect":"Allow","Action":"S3:GETOBJECT",
            "Resource":"arn:aws:s3:::bucket/${aws:username}/${*}",
            "Condition":{"StringEquals":{"team":"${aws:PrincipalTag/team, 'ops'}"}}})],
        );
        let s = snapshot(&[p]);
        let mut j = q();
        j["checks"][0]["resource"] = json!("arn:aws:s3:::bucket/alice/*");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["checks"][0]["resource"] = json!("arn:aws:s3:::bucket/alice/z");
        assert_eq!(decide(&s, j), Ok(Decision::ImplicitDeny));
    }
    #[test]
    fn native_json_decimal_missing_null_set_and_nor() {
        let p = bind(
            "identity",
            "alice",
            vec![
                json!({"Effect":"Allow","Action":"s3:GetObject","Resource":"*",
          "Condition":{"NumericGreaterThan":{"price":1.125},"ForAllValues:StringLike":{"labels":"eng*"},
              "Null":{"labels":false},"StringNotEquals":{"team":["qa","red"]}}}),
            ],
        );
        let s = snapshot(&[p]);
        let mut j = q();
        j["caller"]["attributes"]["price"] = json!(1.1250000000001);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["caller"]["attributes"]["labels"] = json!(["eng-1", "eng-2"]);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["caller"]["attributes"]["team"] = json!("qa");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["caller"]["attributes"]["team"] = json!("eng");
        j["caller"]["attributes"]["price"] = json!("1.125");
        assert_eq!(decide(&s, j), Ok(Decision::ImplicitDeny));
    }
    #[test]
    fn trust_service_and_dependents() {
        let trust = bind(
            "trust",
            "trust1",
            vec![
                json!({"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"compute.example"}}),
            ],
        );
        let id = bind("identity", "alice", vec![grant("Allow", "*", "*")]);
        let key = bind(
            "resource",
            "key-policy",
            vec![
                json!({"Effect":"Allow","Action":"kms:Decrypt","Resource":"*","Principal":{"AWS":ALICE}}),
            ],
        );
        let s = snapshot(&[trust, id, key]);
        let service = json!({"action":"sts:AssumeRole","caller":{"id":"compute.example","kind":"service","attributes":{"team":"ops"}},
            "checks":[{"action":"sts:AssumeRole","resource":"arn:aws:iam::111111111111:role/team","resource_type":"role",
                        "resource_account":A,"resource_policy":"trust1"}]});
        assert_eq!(decide(&s, service), Ok(Decision::Allow));
        let mut a = q();
        a["action"] = json!("compute:Attach");
        a["checks"] = json!([
           {"action":"compute:Attach","resource":"arn:jaco:compute:east:111111111111:instance/1","resource_type":"instance","resource_account":A},
           {"action":"kms:Decrypt","resource":"arn:aws:kms:east:111111111111:key/1","resource_type":"key","resource_account":A,"resource_policy":"key-policy"}]);
        assert!(decide(&s, a.clone())
            .unwrap_err()
            .contains("required resource"));
        a["checks"].as_array_mut().unwrap().push(json!({"action":"compute:Attach","resource":"arn:jaco:compute:east:111111111111:disk/1","resource_type":"disk","resource_account":A}));
        assert_eq!(decide(&s, a), Ok(Decision::Allow));
    }
    #[test]
    fn typed_registry_and_rcp() {
        let id = bind(
            "identity",
            "alice",
            vec![grant("Allow", "s3:GetObject", "*")],
        );
        let r = bind(
            "rcp",
            "r",
            vec![json!({"Effect":"Deny","Action":"s3:GetObject","Resource":"*","Principal":"*"})],
        );
        let s = snapshot(&[id, r]);
        let mut j = q();
        j["checks"][0]["rcp_path"] = json!(["r"]);
        let mut request: Request = serde_json::from_value(j).unwrap();
        let plan = s.prepare(&mut request).unwrap();
        assert_eq!(plan.evaluate().decision, Decision::ExplicitDeny);
    }

    #[test]
    fn ordered_postings_are_a_superset_of_full_glob_matches() {
        let mut seed = 9812157_u64;
        let mut draw = |k: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((seed >> 32) as usize) % k
        };
        let mut trie = OrderedPostings::default();
        let mut patterns = Vec::new();
        for id in 0..640 {
            let mut p = String::from("*");
            for _ in 0..(4+draw(5)) {
                p.push(char::from(b'a' + draw(5) as u8));
                p.push(if draw(3) == 1 { '?' } else { '*' });
            }
            trie.insert(p.split(['*','?']).filter(|v| !v.is_empty()).map(Box::from).collect(), id, 1u128 << (id % 3));
            patterns.push(p);
        }
        let mut saw_sparse = false;
        let mut saw_dense = false;
        for j in 0..760 {
            let value: String = if j == 0 { "abcde".repeat(12) } else {
                (0..draw(21)).map(|_| char::from(b'a' + draw(6) as u8)).collect()
            };
            let mut seen = HashSet::new();
            let selected = j % 3;
            trie.visit(&value, Some(1u128 << selected), &mut |xs| for id in xs { assert!(seen.insert(*id)); });
            if seen.len() == patterns.len() { saw_dense = true; }
            if !seen.is_empty() && seen.len() < patterns.len() { saw_sparse = true; }
            for (i,p) in patterns.iter().enumerate() {
                assert!(i % 3 != selected || !glob(p.as_bytes(),value.as_bytes()) || seen.contains(&i), "{p} {value}");
            }
        }
        assert!(saw_sparse && saw_dense);
    }

    #[test]
    fn optimized_candidate_selection_matches_unfiltered_groups() {
        fn flatten(idx: &mut Index) {
            fn all(bucket: &Bucket, ids: &mut Vec<Id>) {
                ids.extend(&bucket.plain);
                if let Some(refined) = &bucket.refined {
                    for postings in refined.grams.values() { ids.extend(&postings.all); }
                    for postings in refined.ordered.values() { ids.extend(&postings.all); }
                    for gate in refined.gates.values() { all(&gate.child,ids); }
                    for native in refined.native.values() { ids.extend(&native.all); }
                    for combo in refined.combos.values() {ids.extend(&combo.all);}
                    for shapes in refined.tails.values() {
                        for widths in shapes.values() {
                            for choices in widths.values() {
                                for leaf in choices.values() { all(leaf, ids); }
                            }
                        }
                    }
                }
            }
            let mut ids = Vec::new();
            all(&idx.fallback, &mut ids);
            for x in idx.suffix.values() {
                ids.extend(&x.all);
            }
            for v in &idx.paired.baseline {
                ids.extend(v);
            }
            for dim in [&idx.actions, &idx.resources] {
                for v in dim.exact.values().chain(dim.prefixes.values()) {
                    all(v, &mut ids);
                }
            }
            for i in idx.args.values() {
                for v in i.values() {
                    ids.extend(v);
                }
            }
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(idx.total, ids.len());
            *idx = Index {
                total: ids.len(),
                fallback: Bucket { plain: ids, refined: None },
                ..Index::default()
            };
        }
        let mut seed = 71493_u64;
        let mut n = |m: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((seed >> 32) as usize) % m
        };
        for suite in 0..18 {
            let rules: Vec<_> = (0..(1 + suite * 8))
                .map(|i| {
                    let e = if n(7) == 0 { "Deny" } else { "Allow" };
                    let a = match n(4) {
                        0 => json!("s3:Get*"),
                        1 => json!("s3:PutObject"),
                        2 => json!("*"),
                        _ => json!(["S3:GetObject", "s3:Put*"]),
                    };
                    let r = match n(5) {
                        0 => json!("*"),
                        1 => json!("arn:aws:s3:::bucket/alice/*"),
                        2 => json!(["arn:aws:s3:::bucket/z*", "arn:aws:s3:::bucket/z1"]),
                        _ => json!(format!("arn:aws:s3:::bucket/z{}", i % 13)),
                    };
                    let cond = match n(5) {
                        0 => json!({}),
                        1 => json!({"StringEquals":{"team":["ops","ops","engineering"]}}),
                        2 => json!({"StringNotEqualsIfExists":{"privacy":"public"}}),
                        3 => json!({"StringLike":{"team":"*g"}}),
                        _ => json!({"NumericGreaterThan":{"risk":"5.05"}}),
                    };
                    if cond.as_object().is_some_and(|m| m.is_empty()) {
                        json!({"Effect":e,"Action":a,"Resource":r})
                    } else {
                        json!({"Effect":e,"Action":a,"Resource":r,"Condition":cond})
                    }
                })
                .collect();
            let rows = [bind("identity", "alice", rules)];
            let fast = snapshot(&rows);
            let mut reference = snapshot(&rows);
            for map in reference.groups.values_mut() {
                for group in map.values_mut() {
                    flatten(&mut group.deny);
                    flatten(&mut group.allow);
                }
            }
            for k in 0..320 {
                let mut j = q();
                let action = if n(2) == 0 {
                    "s3:GetObject"
                } else {
                    "s3:PutObject"
                };
                j["action"] = json!(action);
                j["checks"][0]["action"] = json!(action);
                if k % 4 != 0 {
                    j["checks"][0]["resource"] = json!(format!("arn:aws:s3:::bucket/z{}", n(20)));
                }
                j["caller"]["attributes"]["team"] = json!(["ops", "engineering", "qa"][n(3)]);
                j["caller"]["attributes"]["risk"] = json!(n(11));
                if n(2) == 0 {
                    j["caller"]["attributes"]["privacy"] = json!("public");
                }
                assert_eq!(
                    decide(&fast, j.clone()),
                    decide(&reference, j.clone()),
                    "suite={suite} {j}"
                );
            }
        }
    }
    #[test]
    fn endpoint_policy_limits_direct_same_account_resource_grant() {
        let resource = bind(
            "resource",
            "bucket",
            vec![
                json!({"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Principal":{"AWS":ALICE}}),
            ],
        );
        let endpoint = bind(
            "endpoint",
            "vpce",
            vec![json!({"Effect":"Allow","Action":"s3:PutObject","Resource":"*","Principal":"*"})],
        );
        let open = bind(
            "gateway_endpoint",
            "default",
            vec![json!({"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"})],
        );
        let s = snapshot(&[resource, endpoint, open]);
        let mut j = q();
        j["caller"]["identity_scopes"] = json!([]);
        j["checks"][0]["resource_policy"] = json!("bucket");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["checks"][0]["via_endpoint"] = json!(true);
        assert!(decide(&s, j.clone())
            .unwrap_err()
            .contains("traversed endpoint"));
        j["checks"][0]["endpoint_scope"] = json!("vpce");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["checks"][0]["endpoint_scope"] = json!("default");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["checks"][0]
            .as_object_mut()
            .unwrap()
            .remove("resource_policy");
        assert_eq!(decide(&s, j), Ok(Decision::ImplicitDeny));
    }
    #[test]
    fn scope_down_layers_intersect_and_cannot_be_bypassed_by_arn_grant() {
        let resource = bind(
            "resource",
            "bucket",
            vec![
                json!({"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Principal":{"AWS":SESSION}}),
            ],
        );
        let first = bind(
            "scope_down",
            "first",
            vec![grant("Allow", "s3:GetObject", "*")],
        );
        let second = bind(
            "scope_down",
            "second",
            vec![grant("Allow", "s3:PutObject", "*")],
        );
        let third = bind(
            "scope_down",
            "third",
            vec![grant("Deny", "s3:GetObject", "*")],
        );
        let s = snapshot(&[resource, first, second, third]);
        let mut j = q();
        j["caller"] = json!({"id":SESSION,"role_arn":ROLE,"kind":"assumed_role","account":A,"scope_down_path":["first"],"attributes":{"team":"ops"}});
        j["checks"][0]["resource_policy"] = json!("bucket");
        assert_eq!(decide(&s, j.clone()), Ok(Decision::Allow));
        j["caller"]["scope_down_path"] = json!(["first", "second"]);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ImplicitDeny));
        j["caller"]["scope_down_path"] = json!(["first", "second", "third"]);
        assert_eq!(decide(&s, j.clone()), Ok(Decision::ExplicitDeny));
        j["caller"]["scope_down_path"] = json!(["first", "first"]);
        assert!(decide(&s, j).is_err());
    }
    #[test]
    fn policy_scope_cannot_accidentally_union_two_endpoint_documents() {
        let p = bind(
            "endpoint",
            "vpce",
            vec![json!({"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"})],
        );
        let b = format!("{}\n{}\n{}", header(), p, p);
        assert!(Snapshot::load(b.as_bytes())
            .err()
            .unwrap()
            .contains("exactly one policy"));
    }
    #[test]
    fn composite_prefix_exact_and_resource_only_agree() {
        let group = bind(
            "identity",
            "alice",
            vec![
                grant("Allow", "s3:GetObject", "arn:aws:s3:::bucket/alice/a"),
                grant("Deny", "s3:Get*", "arn:aws:s3:::bucket/alice/a"),
                grant("Allow", "s3:PutObject", "arn:aws:s3:::bucket/alice/a"),
                grant("Allow", "s3:GetObject", "arn:aws:s3:::bucket/alice/b"),
            ],
        );
        let s = snapshot(&[group]);
        for (a, r, expect) in [
            (
                "s3:GetObject",
                "arn:aws:s3:::bucket/alice/a",
                Decision::ExplicitDeny,
            ),
            (
                "s3:PutObject",
                "arn:aws:s3:::bucket/alice/a",
                Decision::Allow,
            ),
            (
                "s3:GetObject",
                "arn:aws:s3:::bucket/alice/b",
                Decision::Allow,
            ),
            (
                "s3:GetObject",
                "arn:aws:s3:::bucket/alice/c",
                Decision::ImplicitDeny,
            ),
        ] {
            let mut v = q();
            v["action"] = json!(a);
            v["checks"][0]["action"] = json!(a);
            v["checks"][0]["resource"] = json!(r);
            let mut v: Request = serde_json::from_value(v).unwrap();
            let normal = s.prepare_mode(&mut v, true).unwrap().evaluate();
            let coarse = s.prepare_mode(&mut v, false).unwrap().evaluate();
            assert_eq!(normal.decision, expect);
            assert_eq!(coarse.decision, expect);
            assert!(normal.candidates <= coarse.candidates);
        }
    }
    #[test]
    fn positive_fixed_tail_index_preserves_deny_for_missing_utf8_wildcard_and_types() {
        let base = grant("Allow", "s3:GetObject", "*");
        let mut rules = vec![base];
        for (x, score) in [("target", 10), ("other", 0), ("界面区", 0), ("nonempty", 3)] {
            rules.push(json!({"Effect":"Deny","Action":"s3:GetObject","Resource":"*",
                "Condition":{"StringLike":{"opaque":format!("*{x}?")},"NumericGreaterThan":{"risk":score}}}));
        }
        let s = snapshot(&[bind("identity", "alice", rules)]);
        for (value, risk, expected) in [
            (None, 80, Decision::Allow),
            (Some(json!([])), 80, Decision::Allow),
            (Some(json!("pre-targetX")), 80, Decision::ExplicitDeny),
            (Some(json!("pre-*targetX")), 80, Decision::ExplicitDeny),
            (Some(json!("pre-targetX")), 0, Decision::Allow),
            (Some(json!("pre界面区猫")), 80, Decision::ExplicitDeny),
            (Some(json!("miss")), 80, Decision::Allow),
            (Some(json!(768)), 80, Decision::Indeterminate),
            (Some(json!(["targetX"])), 80, Decision::Indeterminate),
        ] {
            let mut j = q();
            j["caller"]["attributes"]["risk"] = json!(risk);
            if let Some(v) = value {
                j["caller"]["attributes"]["opaque"] = v;
            }
            let mut q: Request = serde_json::from_value(j).unwrap();
            let fast = s.prepare_strategy(&mut q, true, true).unwrap().evaluate();
            let reference = s.prepare_strategy(&mut q, true, false).unwrap().evaluate();
            assert_eq!(fast.decision, expected);
            assert_eq!(reference.decision, expected);
            assert!(fast.candidates <= reference.candidates);
        }
        assert!(glob(b"*target?", b"*prefixtargetX"));
    }
    #[test]
    fn noneligible_ifexists_negation_or_multi_operand_does_not_get_pruned() {
        for condition in [
            json!({"StringLikeIfExists":{"opaque":"*target?"}}),
            json!({"StringNotLike":{"opaque":"*target?"}}),
            json!({"ForAllValues:StringLike":{"opaque":"*target?"}}),
        ] {
            let s = snapshot(&[bind(
                "identity",
                "alice",
                vec![
                    grant("Allow", "s3:GetObject", "*"),
                    json!({"Effect":"Deny","Action":"s3:GetObject","Resource":"*","Condition":condition}),
                ],
            )]);
            let mut req: Request = serde_json::from_value(q()).unwrap();
            assert_eq!(
                s.prepare_strategy(&mut req, true, true)
                    .unwrap()
                    .evaluate()
                    .decision,
                Decision::ExplicitDeny
            );
            assert_eq!(
                s.prepare_strategy(&mut req, true, false)
                    .unwrap()
                    .evaluate()
                    .decision,
                Decision::ExplicitDeny
            );
        }
    }
    #[test]
    fn exact_evaluation_does_not_stop_before_a_late_deny() {
        let deny = |tag: String| json!({"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringEqualsIgnoreCase":{"tag":[tag.clone(), format!("second-{tag}")] }}});
        let mut statements = (0..5000)
            .map(|i| deny(format!("irrelevant-{i}")))
            .collect::<Vec<_>>();
        statements.push(deny("last".into()));
        statements.push(grant("Allow", "*", "*"));
        let binding = bind("identity", "alice", statements);
        assert!(binding.to_string().len() > 256 * 1024);
        let s = snapshot(&[binding]);
        let mut j = q();
        j["caller"]["attributes"]["tag"] = json!("last");
        let mut j: Request = serde_json::from_value(j).unwrap();
        let v = s.prepare(&mut j).unwrap().evaluate();
        assert_eq!(v.decision, Decision::ExplicitDeny);
        assert_eq!(v.evaluated, 5001);
        j.caller
            .attributes
            .insert("tag".into(), Value::Text("none".into()));
        let v = s.prepare(&mut j).unwrap().evaluate();
        assert_eq!(v.decision, Decision::Allow);
        assert_eq!(v.evaluated, 5002);
    }
    #[test]
    fn abandoned_worker_cannot_return_an_allow() {
        let s = snapshot(&[bind("identity", "alice", vec![grant("Allow", "*", "*")])]);
        let mut request: Request = serde_json::from_value(q()).unwrap();
        let flag = AtomicBool::new(true);
        let verdict = s
            .prepare(&mut request)
            .unwrap()
            .evaluate_with_cancel(Some(&flag));
        assert_eq!(verdict.decision, Decision::Cancelled);
        assert_eq!(verdict.evaluated, 0);
    }
}

#[cfg(test)]
pub(crate) fn test_resource_glob(pattern: &str, arn: &str) -> Option<bool> {
    Pattern::compile(pattern, false, true, true).ok()?.matches(arn, &Attributes::new())
}

#[cfg(feature="scoped-policy")]
pub(crate) mod group_source_projection;

#[cfg(feature="scoped-policy")]
pub(crate) mod workspace_project_projection;
