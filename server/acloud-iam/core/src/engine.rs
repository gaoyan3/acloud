use crate::aws;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::BufRead,
    net::IpAddr,
};

#[derive(Debug)]
pub(crate) struct Unique<V>(pub HashMap<String, V>);
impl<'de, V: Deserialize<'de>> Deserialize<'de> for Unique<V> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Reader<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Reader<V> {
            type Value = Unique<V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with unique keys")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = HashMap::new();
                while let Some((k, v)) = a.next_entry()? {
                    if map.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("duplicate object key"));
                    }
                }
                Ok(Unique(map))
            }
        }
        d.deserialize_map(Reader(std::marker::PhantomData))
    }
}
pub(crate) fn unique<'de, D: serde::Deserializer<'de>, V: Deserialize<'de>>(
    d: D,
) -> Result<HashMap<String, V>, D::Error> {
    Unique::deserialize(d).map(|x| x.0)
}
type Id = usize;

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<Value>),
    Number(serde_json::Number),
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Bool,
    Int,
    Text,
    Ip,
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Text => "text",
            Self::Ip => "ip",
        }
    }
    fn accepts(self, v: &Value) -> bool {
        match (self, v) {
            (Self::Bool, Value::Bool(_)) | (Self::Int, Value::Int(_)) => true,
            (Self::Text, Value::Text(s)) => s.len() <= 256,
            (Self::Ip, Value::Text(s)) => s.parse::<IpAddr>().is_ok(),
            _ => false,
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    kind: Kind,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    multi: bool,
}
impl Field {
    fn accepts(&self, v: &Value) -> bool {
        match v {
            Value::List(xs) if self.multi => {
                xs.len() <= 32 && xs.iter().all(|v| self.kind.accepts(v))
            }
            _ if !self.multi => self.kind.accepts(v),
            _ => false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    revision: u64,
    #[serde(deserialize_with = "unique")]
    attributes: HashMap<String, Field>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Deny,
    Allow,
}
impl Effect {
    fn index(self) -> usize {
        if self == Self::Deny {
            0
        } else {
            1
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Hash)]
#[serde(
    tag = "kind",
    content = "id",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Subject {
    Any,
    User(String),
    Role(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Patterns {
    One(String),
    Many(Vec<String>),
}
impl Patterns {
    fn compile(self) -> Result<Vec<Pattern>, String> {
        let items = match self {
            Self::One(x) => vec![x],
            Self::Many(x) => x,
        };
        if items.is_empty() {
            return Err("invalid number of selector patterns".into());
        }
        items
            .into_iter()
            .map(|s| {
                if !identifier(&s) {
                    return Err("invalid selector pattern".into());
                }
                let n = s.find(['*', '?']).unwrap_or(s.len());
                Ok(Pattern { literal: n, raw: s })
            })
            .collect()
    }
}
#[derive(Debug)]
struct Pattern {
    raw: String,
    literal: usize,
}
impl Pattern {
    fn matches(&self, s: &str) -> bool {
        if self.literal == self.raw.len() {
            return self.raw == s;
        }
        if !s.starts_with(&self.raw[..self.literal]) {
            return false;
        }
        let rest = &self.raw[self.literal..];
        if rest == "*" {
            return true;
        }
        glob(rest.as_bytes(), &s.as_bytes()[self.literal..])
    }
}
pub(crate) fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while j < s.len() {
        if i < p.len() && (p[i] == b'?' || (p[i] != b'*' && p[i] == s[j])) {
            i += 1;
            j += 1;
        } else if p.get(i) == Some(&b'*') {
            star = Some(i);
            i += 1;
            retry = j;
        } else if let Some(k) = star {
            retry += 1;
            j = retry;
            i = k + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&x| x == b'*')
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Expr {
    True,
    Eq {
        key: String,
        value: Value,
    },
    In {
        key: String,
        values: Vec<Value>,
    },
    Prefix {
        key: String,
        value: String,
    },
    Range {
        key: String,
        min: Option<i64>,
        max: Option<i64>,
    },
    Cidr {
        key: String,
        net: IpNet,
    },
    Exists {
        key: String,
    },
    All {
        args: Vec<Expr>,
    },
    Any {
        args: Vec<Expr>,
    },
    Not {
        arg: Box<Expr>,
    },
    #[serde(skip_deserializing)]
    Aws(Vec<aws::Clause>),
}
impl Default for Expr {
    fn default() -> Self {
        Self::True
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InputRule {
    tenant: String,
    principal: Subject,
    effect: Effect,
    action: Patterns,
    resource: Patterns,
    #[serde(default)]
    when: Expr,
    expires_at: Option<u64>,
}
struct Rule {
    effect: Effect,
    action: Vec<Pattern>,
    resource: Vec<Pattern>,
    when: Expr,
    expires_at: Option<u64>,
    not_action: bool,
    not_resource: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwsBinding {
    tenant: String,
    principal: Subject,
    aws_policy: aws::Document,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub revision_floor: Option<u64>,
    tenant: String,
    subject: String,
    #[serde(default)]
    roles: Vec<String>,
    action: String,
    resource: String,
    #[serde(default, deserialize_with = "unique")]
    attributes: HashMap<String, Value>,
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}
fn identity(s: &str) -> bool {
    identifier(s) && !s.contains(['*', '?'])
}

fn validate_expr(
    e: &Expr,
    fields: &HashMap<String, Field>,
    nodes: &mut usize,
    depth: usize,
) -> Result<(), String> {
    *nodes += 1;
    if *nodes > 48 || depth > 8 {
        return Err("condition complexity exceeds limits".into());
    }
    let field = |name: &str| {
        fields
            .get(name)
            .ok_or_else(|| format!("unknown attribute {name}"))
    };
    let ensure = |ok: bool| {
        if ok {
            Ok(())
        } else {
            Err("ill-typed condition or invalid bounds".into())
        }
    };
    match e {
        Expr::True => Ok(()),
        Expr::Aws(_) => Err("AWS conditions require a policy binding".into()),
        Expr::Eq { key, value } => ensure(!field(key)?.multi && field(key)?.kind.accepts(value)),
        Expr::In { key, values } => {
            let spec = field(key)?;
            let kind = spec.kind;
            ensure(!spec.multi && !values.is_empty() && values.iter().all(|x| kind.accepts(x)))
        }
        Expr::Prefix { key, value } => ensure(
            (!field(key)?.multi && matches!(field(key)?.kind, Kind::Text)) && value.len() <= 256,
        ),
        Expr::Range { key, min, max } => ensure(
            (!field(key)?.multi && matches!(field(key)?.kind, Kind::Int))
                && (min.is_some() || max.is_some())
                && !matches!((min,max),(Some(a),Some(b)) if a>b),
        ),
        Expr::Cidr { key, .. } => {
            ensure(!field(key)?.multi && matches!(field(key)?.kind, Kind::Ip))
        }
        Expr::Exists { key } => field(key).map(|_| ()),
        Expr::All { args } | Expr::Any { args } => {
            ensure((1..=16).contains(&args.len()))?;
            for arg in args {
                validate_expr(arg, fields, nodes, depth + 1)?;
            }
            Ok(())
        }
        Expr::Not { arg } => validate_expr(arg, fields, nodes, depth + 1),
    }
}

// Option<bool>: None = unknown, with Kleene AND/OR so an irrelevant unknown
// does not mask a definite false conjunction or definite true disjunction.
fn evaluate(e: &Expr, a: &HashMap<String, Value>) -> Option<bool> {
    match e {
        Expr::True => Some(true),
        Expr::Aws(clauses) => {
            let mut unknown = false;
            for c in clauses {
                match c.eval(a) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    _ => (),
                }
            }
            if unknown {
                None
            } else {
                Some(true)
            }
        }
        Expr::Eq { key, value } => a.get(key).map(|v| v == value),
        Expr::In { key, values } => a.get(key).map(|v| values.contains(v)),
        Expr::Prefix { key, value } => match a.get(key)? {
            Value::Text(v) => Some(v.starts_with(value)),
            _ => None,
        },
        Expr::Range { key, min, max } => match a.get(key)? {
            Value::Int(v) => Some(min.is_none_or(|m| *v >= m) && max.is_none_or(|m| *v <= m)),
            _ => None,
        },
        Expr::Cidr { key, net } => match a.get(key)? {
            Value::Text(v) => v.parse::<IpAddr>().ok().map(|ip| net.contains(&ip)),
            _ => None,
        },
        Expr::Exists { key } => Some(a.contains_key(key)),
        Expr::All { args } => combine(args, a, false),
        Expr::Any { args } => combine(args, a, true),
        Expr::Not { arg } => evaluate(arg, a).map(|b| !b),
    }
}
fn combine(args: &[Expr], a: &HashMap<String, Value>, any: bool) -> Option<bool> {
    let mut unknown = false;
    for x in args {
        match evaluate(x, a) {
            Some(b) if b == any => return Some(b),
            None => unknown = true,
            _ => (),
        }
    }
    if unknown {
        None
    } else {
        Some(!any)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Anchor {
    Action(String, bool),
    Resource(String, bool),
    Attr(String, Value),
    Num(String, u8, u64),
}
type Anchors = Vec<Anchor>;

fn selector_anchors(ps: &[Pattern], action: bool) -> Option<Anchors> {
    if ps.iter().any(|p| p.literal == 0) {
        return None;
    }
    let mut keys: Vec<_> = ps
        .iter()
        .map(|p| (&p.raw[..p.literal], p.literal < p.raw.len()))
        .collect();
    // Remove nested keys so at most one key from this rule matches a request.
    keys.sort_unstable_by_key(|&(s, prefix)| (s.len(), !prefix));
    let mut reduced: Vec<(&str, bool)> = Vec::new();
    for (s, b) in keys {
        if !reduced
            .iter()
            .any(|&(x, p)| (p && s.starts_with(x)) || (x == s && b == p))
        {
            reduced.push((s, b));
        }
    }
    Some(
        reduced
            .into_iter()
            .map(|(s, p)| {
                if action {
                    Anchor::Action(s.into(), p)
                } else {
                    Anchor::Resource(s.into(), p)
                }
            })
            .collect(),
    )
}
fn ordered(v: i64) -> u64 {
    (v as u64) ^ (1_u64 << 63)
}
fn range_keys(key: &str, min: Option<i64>, max: Option<i64>) -> Option<Anchors> {
    let mut lo = u128::from(ordered(min.unwrap_or(i64::MIN)));
    let end = 1 + u128::from(ordered(max.unwrap_or(i64::MAX)));
    let mut out = Vec::new();
    while lo < end {
        let level = lo.trailing_zeros().min(127 - (end - lo).leading_zeros());
        if level >= 64 || out.len() == 16 {
            return None;
        }
        out.push(Anchor::Num(key.into(), level as u8, (lo >> level) as u64));
        lo += 1_u128 << level;
    }
    (!out.is_empty()).then_some(out)
}
fn condition_anchors(e: &Expr, f: &HashMap<String, Field>, out: &mut Vec<Anchors>) {
    // A required key is present and type-checked on every admitted request.
    // Indexing an optional deny attribute would hide some Unknown outcomes.
    match e {
        Expr::Eq { key, value } if f[key].required => {
            out.push(vec![Anchor::Attr(key.clone(), value.clone())])
        }
        Expr::In { key, values } if f[key].required => {
            let mut seen = HashSet::new();
            out.push(
                values
                    .iter()
                    .filter(|v| seen.insert(*v))
                    .map(|v| Anchor::Attr(key.clone(), v.clone()))
                    .collect(),
            );
        }
        Expr::Range { key, min, max } if f[key].required => {
            if let Some(v) = range_keys(key, *min, *max) {
                out.push(v);
            }
        }
        Expr::All { args } => {
            for x in args {
                condition_anchors(x, f, out);
            }
        }
        _ => (),
    }
}
fn families(r: &Rule, f: &HashMap<String, Field>) -> Vec<Anchors> {
    let mut a = Vec::new();
    condition_anchors(&r.when, f, &mut a);
    if !r.not_action {
        a.extend(selector_anchors(&r.action, true));
    }
    if !r.not_resource {
        a.extend(selector_anchors(&r.resource, false));
    }
    a
}
#[derive(Default)]
struct TextIndex {
    exact: HashMap<String, Vec<Id>>,
    prefix: HashMap<String, Vec<Id>>,
    lengths: Vec<usize>,
}
impl TextIndex {
    fn push(&mut self, k: String, p: bool, i: Id) {
        if p {
            let len = k.len();
            if !self.lengths.contains(&len) {
                self.lengths.push(len);
            }
            self.prefix.entry(k).or_default().push(i);
        } else {
            self.exact.entry(k).or_default().push(i);
        }
    }
    fn collect<'a>(&'a self, v: &str, f: &mut impl FnMut(&'a [Id])) {
        if let Some(x) = self.exact.get(v) {
            f(x);
        }
        for &n in &self.lengths {
            if n <= v.len() {
                if let Some(x) = self.prefix.get(&v[..n]) {
                    f(x);
                }
            }
        }
    }
}

type RangeIndex = HashMap<u8, HashMap<u64, Vec<Id>>>;
#[derive(Default)]
struct Index {
    action: TextIndex,
    resource: TextIndex,
    attr: HashMap<String, HashMap<Value, Vec<Id>>>,
    numeric: HashMap<String, RangeIndex>,
    fallback: Vec<Id>,
    all: Vec<Id>,
}
impl Index {
    fn insert(&mut self, i: Id, keys: Option<Anchors>) {
        self.all.push(i);
        if let Some(keys) = keys {
            for a in keys {
                match a {
                    Anchor::Action(k, p) => self.action.push(k, p, i),
                    Anchor::Resource(k, p) => self.resource.push(k, p, i),
                    Anchor::Num(k, n, v) => self
                        .numeric
                        .entry(k)
                        .or_default()
                        .entry(n)
                        .or_default()
                        .entry(v)
                        .or_default()
                        .push(i),
                    Anchor::Attr(k, v) => self
                        .attr
                        .entry(k)
                        .or_default()
                        .entry(v)
                        .or_default()
                        .push(i),
                }
            }
        } else {
            self.fallback.push(i);
        }
    }
    fn plan<'a>(&'a self, q: &Request, p: &mut Plan<'a>) {
        let mut lists = Vec::new();
        let mut total = 0usize;
        let mut add = |xs: &'a [Id]| {
            if !xs.is_empty() {
                total += xs.len();
                lists.push(xs);
            }
        };
        add(&self.fallback);
        self.action.collect(&q.action, &mut add);
        self.resource.collect(&q.resource, &mut add);
        for (k, v) in &q.attributes {
            if let Some(xs) = self.attr.get(k).and_then(|d| d.get(v)) {
                add(xs);
            }
        }
        for (k, v) in &q.attributes {
            if let (Some(levels), Value::Int(v)) = (self.numeric.get(k), v) {
                let u = ordered(*v);
                for (&n, bucket) in levels {
                    if let Some(xs) = bucket.get(&(u >> n)) {
                        add(xs);
                    }
                }
            }
        }
        // Dense fallback avoids gathering an enormous posting union. Observe
        // original rule order; re-evaluation of additional rules is safe.
        if total >= 256 && total >= self.all.len() - self.all.len() / 8 {
            p.scan_segments += 1;
            p.count += self.all.len();
            p.lists.push(&self.all);
        } else {
            p.count += total;
            p.lists.extend(lists);
        }
    }
}
#[derive(Default)]
struct Tenant {
    everyone: [Index; 2],
    users: HashMap<String, [Index; 2]>,
    roles: HashMap<String, [Index; 2]>,
}
#[derive(Default)]
struct Plan<'a> {
    lists: Vec<&'a [Id]>,
    count: usize,
    scan_segments: usize,
}

pub struct Snapshot {
    revision: u64,
    rules: Vec<Rule>,
    fields: HashMap<String, Field>,
    tenants: HashMap<String, Tenant>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    MissingDenyAttribute,
    Stale,
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Verdict {
    pub decision: Decision,
    pub revision: u64,
    pub candidates: usize,
    pub evaluated: usize,
    pub scan_segments: usize,
}
impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("revision", &self.revision)
            .field("rules", &self.rules.len())
            .finish()
    }
}

fn checked_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool, String> {
    line.clear();
    reader
        .read_until(b'\n', line)
        .map(|n| n != 0)
        .map_err(|e| e.to_string())
}

fn select(
    v: Option<aws::Selector>,
    neg: Option<aws::Selector>,
) -> Result<(Vec<String>, bool), String> {
    match (v, neg) {
        (Some(s), None) => Ok((s.names(), false)),
        (None, Some(s)) => Ok((s.names(), true)),
        _ => Err("exactly one positive or negative selector is required".into()),
    }
}
fn convert_aws(s: aws::Statement, f: &HashMap<String, Field>) -> Result<Rule, String> {
    let (mut action, not_action) = select(s.action, s.not_action)?;
    let (resource, not_resource) = select(s.resource, s.not_resource)?;
    for a in &mut action {
        if a != "*"
            && !a.split_once(':').is_some_and(|(service, action)| {
                !service.is_empty()
                    && !action.is_empty()
                    && service
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || x == b'-')
                    && !action.contains(':')
            })
        {
            return Err("invalid AWS action or action namespace wildcard".into());
        }
        a.make_ascii_lowercase();
    }
    for r in &resource {
        if r.contains("${") {
            return Err("AWS resource policy variables are not implemented".into());
        }
        if r != "*" {
            let parts = r.splitn(6, ':').collect::<Vec<_>>();
            if parts.len() != 6
                || parts[0] != "arn"
                || parts[1].is_empty()
                || parts[2].is_empty()
                || parts[5].is_empty()
                || parts[..5].iter().any(|p| p.contains(['*', '?']))
            {
                return Err("AWS ARN requires literal first five components; other wildcard placements are not implemented".into());
            }
        }
    }
    let mut clauses = Vec::new();
    for (op, Unique(m)) in s.conditions {
        if m.is_empty() {
            return Err("empty AWS condition map".into());
        }
        let mut seen = HashSet::new();
        for (key, value) in m {
            let key = key.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                return Err("duplicate case-insensitive AWS condition key".into());
            }
            let spec = f
                .get(&key)
                .ok_or_else(|| format!("unregistered AWS context key {key}"))?;
            let c = aws::Clause::compile(&op, key, value)?;
            if !c.accepts_value_kind(spec.kind.name())
                || c.needs_multi().is_some_and(|x| x != spec.multi)
            {
                return Err("AWS condition operator and context key schema disagree".into());
            }
            clauses.push(c);
        }
    }
    if clauses.len() > 48 {
        return Err("too many AWS condition clauses".into());
    }
    Ok(Rule {
        effect: match s.effect {
            aws::AwsEffect::Allow => Effect::Allow,
            aws::AwsEffect::Deny => Effect::Deny,
        },
        action: Patterns::Many(action).compile()?,
        resource: Patterns::Many(resource).compile()?,
        when: Expr::Aws(clauses),
        expires_at: None,
        not_action,
        not_resource,
    })
}

impl Snapshot {
    pub fn load(mut reader: impl BufRead) -> Result<Self, String> {
        let mut buf = vec![];
        if !checked_line(&mut reader, &mut buf)? {
            return Err("empty policy bundle".into());
        }
        let h: Header = serde_json::from_slice(&buf).map_err(|e| format!("header: {e}"))?;
        if h.revision == 0
            || !h
                .attributes
                .keys()
                .all(|k| identity(k) && *k == k.to_ascii_lowercase())
        {
            return Err("invalid policy header".into());
        }
        let mut staged = Vec::new();
        let mut rules = Vec::new();
        let mut frequencies: HashMap<Anchor, usize> = HashMap::new();
        let mut line = 1;
        while checked_line(&mut reader, &mut buf)? {
            line += 1;
            let parse = || -> Result<_, String> {
                let (tenant, subject, r) = match serde_json::from_slice::<InputRule>(&buf) {
                    Ok(r) => {
                        validate_expr(&r.when, &h.attributes, &mut 0, 0)?;
                        let action = match r.action {
                            Patterns::One(a) => Patterns::One(a.to_ascii_lowercase()),
                            Patterns::Many(v) => Patterns::Many(
                                v.into_iter().map(|a| a.to_ascii_lowercase()).collect(),
                            ),
                        };
                        let rule = Rule {
                            effect: r.effect,
                            action: action.compile()?,
                            resource: r.resource.compile()?,
                            when: r.when,
                            expires_at: r.expires_at,
                            not_action: false,
                            not_resource: false,
                        };
                        (r.tenant, r.principal, vec![rule])
                    }
                    Err(native) => {
                        let a: AwsBinding = serde_json::from_slice(&buf).map_err(|aws| {
                            format!("native rule rejected ({native}); AWS binding rejected ({aws})")
                        })?;
                        let rs = a
                            .aws_policy
                            .statements()?
                            .into_iter()
                            .map(|x| convert_aws(x, &h.attributes))
                            .collect::<Result<Vec<_>, String>>()?;
                        (a.tenant, a.principal, rs)
                    }
                };
                if !identity(&tenant)
                    || match &subject {
                        Subject::Any => false,
                        Subject::Role(x) | Subject::User(x) => !identity(x),
                    }
                {
                    return Err("invalid tenant or principal".into());
                }
                Ok((tenant, subject, r))
            };
            let (t, p, compiled) = parse().map_err(|e| format!("line {line}: {e}"))?;
            for r in compiled {
                for k in families(&r, &h.attributes).into_iter().flatten() {
                    *frequencies.entry(k).or_default() += 1;
                }
                staged.push((t.clone(), p.clone()));
                rules.push(r);
            }
        }
        let mut tenants: HashMap<String, Tenant> = HashMap::new();
        for (i, (t, p)) in staged.into_iter().enumerate() {
            let r = &rules[i];
            let chosen = families(r, &h.attributes)
                .into_iter()
                .min_by_key(|a| (a.iter().map(|x| frequencies[x]).sum::<usize>(), a.len()));
            let tenant = tenants.entry(t).or_default();
            let indexes = match p {
                Subject::Any => &mut tenant.everyone,
                Subject::User(x) => tenant.users.entry(x).or_default(),
                Subject::Role(x) => tenant.roles.entry(x).or_default(),
            };
            indexes[r.effect.index()].insert(i, chosen);
        }
        Ok(Self {
            revision: h.revision,
            rules,
            fields: h.attributes,
            tenants,
        })
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn validate(&self, q: &mut Request) -> Result<(), String> {
        if ![&q.tenant, &q.subject, &q.action, &q.resource]
            .into_iter()
            .all(|x| identity(x))
            || !q.roles.iter().all(|x| identity(x))
            || q.attributes.len() > self.fields.len()
        {
            return Err("invalid identifiers, roles, or attribute count".into());
        }
        q.action.make_ascii_lowercase();
        if q.attributes.keys().any(|k| *k != k.to_ascii_lowercase()) {
            let mut normalized = HashMap::new();
            for (k, v) in std::mem::take(&mut q.attributes) {
                if normalized.insert(k.to_ascii_lowercase(), v).is_some() {
                    return Err("duplicate context key ignoring case".into());
                }
            }
            q.attributes = normalized;
        }
        q.roles.sort_unstable();
        q.roles.dedup();
        for (k, v) in &q.attributes {
            if !self.fields.get(k).is_some_and(|f| f.accepts(v)) {
                return Err(format!("invalid attribute {k}"));
            }
        }
        for (k, f) in &self.fields {
            if f.required && !q.attributes.contains_key(k) {
                return Err(format!("missing required attribute {k}"));
            }
        }
        Ok(())
    }
    fn plan<'a>(&'a self, q: &Request) -> [Plan<'a>; 2] {
        let mut p: [Plan; 2] = Default::default();
        if let Some(t) = self.tenants.get(&q.tenant) {
            let mut apply = |idx: &'a [Index; 2]| {
                for i in 0..2 {
                    idx[i].plan(q, &mut p[i]);
                }
            };
            apply(&t.everyone);
            if let Some(x) = t.users.get(&q.subject) {
                apply(x);
            }
            for role in &q.roles {
                if let Some(x) = t.roles.get(role) {
                    apply(x);
                }
            }
        }
        p
    }
    pub fn prepare<'a>(&'a self, q: &Request) -> Prepared<'a> {
        Prepared {
            snapshot: self,
            plans: self.plan(q),
        }
    }
}
pub struct Prepared<'a> {
    snapshot: &'a Snapshot,
    plans: [Plan<'a>; 2],
}
impl Prepared<'_> {
    pub fn count(&self) -> usize {
        self.plans.iter().map(|p| p.count).sum()
    }
    pub fn evaluate(&self, q: &Request, now: u64) -> Verdict {
        let mut v = Verdict {
            decision: Decision::Deny,
            revision: self.snapshot.revision,
            candidates: self.count(),
            evaluated: 0,
            scan_segments: self.plans.iter().map(|p| p.scan_segments).sum(),
        };
        if q.revision_floor.is_some_and(|r| self.snapshot.revision < r) {
            v.decision = Decision::Stale;
            return v;
        }
        let mut unknown_deny = false;
        for (phase, plan) in self.plans.iter().enumerate() {
            for id in plan.lists.iter().flat_map(|xs| xs.iter()) {
                v.evaluated += 1;
                let r = &self.snapshot.rules[*id];
                if r.expires_at.is_some_and(|x| x <= now)
                    || r.not_action == r.action.iter().any(|p| p.matches(&q.action))
                    || r.not_resource == r.resource.iter().any(|p| p.matches(&q.resource))
                {
                    continue;
                }
                match evaluate(&r.when, &q.attributes) {
                    Some(true) => {
                        v.decision = if phase == 0 {
                            Decision::Deny
                        } else {
                            Decision::Allow
                        };
                        return v;
                    }
                    None if phase == 0 => unknown_deny = true,
                    _ => (),
                }
            }
            if phase == 0 && unknown_deny {
                v.decision = Decision::MissingDenyAttribute;
                return v;
            }
        }
        v
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value as Json};
    fn header(revision: u64) -> Json {
        json!({"revision":revision,"attributes":{"team":{"kind":"text","required":true},
            "risk":{"kind":"int","required":true},"labels":{"kind":"text","multi":true},
            "ip":{"kind":"ip"},"when":{"kind":"text"},"blob":{"kind":"text"},
            "tag":{"kind":"text"},"arn":{"kind":"text"},"verified":{"kind":"bool"}}})
    }
    fn bundle(revision: u64, rules: &[Json]) -> Result<Snapshot, String> {
        let mut v = vec![header(revision).to_string()];
        v.extend(rules.iter().map(ToString::to_string));
        Snapshot::load(v.join("\n").as_bytes())
    }
    fn req(s: &Snapshot, action: &str, resource: &str, team: &str, risk: i64) -> Request {
        let mut q = serde_json::from_value(
            json!({"tenant":"tenant","subject":"alice","roles":["dev","dev"],
            "action":action,"resource":resource,"attributes":{"TEAM":team,"risk":risk}}),
        )
        .unwrap();
        s.validate(&mut q).unwrap();
        q
    }
    fn native(effect: &str, principal: Json, action: Json, resource: Json, when: Json) -> Json {
        json!({"tenant":"tenant","principal":principal,"effect":effect,"action":action,"resource":resource,"when":when})
    }
    fn iam(statement: Json) -> Json {
        json!({"tenant":"tenant","principal":{"kind":"user","id":"alice"},
            "aws_policy":{"Version":"2012-10-17","Statement":statement}})
    }
    fn judge(s: &Snapshot, q: &Request) -> Decision {
        s.prepare(q).evaluate(q, 100).decision
    }

    fn scan(s: &Snapshot, q: &Request) -> Decision {
        let Some(t) = s.tenants.get(&q.tenant) else {
            return Decision::Deny;
        };
        let groups = std::iter::once(&t.everyone)
            .chain(t.users.get(&q.subject))
            .chain(q.roles.iter().filter_map(|role| t.roles.get(role)));
        let (mut allow, mut missing) = (false, false);
        for g in groups {
            for r in g.iter().flat_map(|i| &i.all).map(|id| &s.rules[*id]) {
                if r.expires_at.is_some_and(|expiry| expiry <= 100) {
                    continue;
                }
                let a = r
                    .action
                    .iter()
                    .any(|p| slow_glob(p.raw.as_bytes(), q.action.as_bytes()));
                let b = r
                    .resource
                    .iter()
                    .any(|p| slow_glob(p.raw.as_bytes(), q.resource.as_bytes()));
                if a == r.not_action || b == r.not_resource {
                    continue;
                }
                match (r.effect, evaluate(&r.when, &q.attributes)) {
                    (Effect::Deny, Some(true)) => return Decision::Deny,
                    (Effect::Allow, Some(true)) => allow = true,
                    (Effect::Deny, None) => missing = true,
                    _ => (),
                }
            }
        }
        if missing {
            Decision::MissingDenyAttribute
        } else if allow {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
    fn slow_glob(p: &[u8], v: &[u8]) -> bool {
        let mut a = vec![false; v.len() + 1];
        a[0] = true;
        for &c in p {
            let mut b = vec![false; v.len() + 1];
            b[0] = c == b'*' && a[0];
            for (i, &d) in v.iter().enumerate() {
                b[i + 1] = if c == b'*' {
                    a[i + 1] || b[i]
                } else {
                    a[i] && (c == b'?' || c == d)
                };
            }
            a = b;
        }
        a[v.len()]
    }

    #[test]
    fn differential_candidates_and_globs() {
        let mut state = 0x1234abcd_u64;
        let mut next = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((state >> 32) as usize) % n
        };
        let acts = [
            json!("*"),
            json!("s3:get?bject"),
            json!(["s3:get*", "s3:getobject"]),
            json!("s3:putobject"),
            json!("*object"),
        ];
        let resources = [
            json!("*"),
            json!("a/*/c"),
            json!("a/b/1"),
            json!(["a/*", "a/b/1"]),
            json!("d/?/x"),
            json!("*/b/*"),
        ];
        let principals = [
            json!({"kind":"any"}),
            json!({"kind":"role","id":"dev"}),
            json!({"kind":"user","id":"alice"}),
            json!({"kind":"user","id":"bob"}),
        ];
        let mut conditions = vec![
            json!({"op":"true"}),
            json!({"op":"eq","key":"tag","value":"s"}),
            json!({"op":"not","arg":{"op":"eq","key":"tag","value":"s"}}),
            json!({"op":"in","key":"team","values":["red","blue","red"]}),
            json!({"op":"any","args":[{"op":"exists","key":"tag"},{"op":"eq","key":"team","value":"blue"}]}),
        ];
        for x in -13..17 {
            conditions.push(json!({"op":"all","args":[
            {"op":"range","key":"risk","min":x,"max":x+5},{"op":"eq","key":"team","value":if x%2==0{"red"}else{"blue"}}
        ]}));
        }
        for suite in 0..24 {
            let rules: Vec<_> = (0..(suite * 7))
                .map(|_| {
                    native(
                        if next(4) == 0 { "deny" } else { "allow" },
                        principals[next(principals.len())].clone(),
                        acts[next(acts.len())].clone(),
                        resources[next(resources.len())].clone(),
                        conditions[next(conditions.len())].clone(),
                    )
                })
                .collect();
            let s = bundle(1, &rules).unwrap();
            for _ in 0..320 {
                let mut q = req(
                    &s,
                    ["S3:GetObject", "s3:putobject", "x:y"][next(3)],
                    ["a/b/1", "a/b/c", "d/t/x", "b/t"][next(4)],
                    ["red", "blue", "other"][next(3)],
                    next(41) as i64 - 19,
                );
                if next(2) == 0 {
                    q.roles.clear();
                }
                if next(2) == 0 {
                    q.attributes.insert(
                        "tag".into(),
                        Value::Text(if next(2) == 0 { "s" } else { "r" }.into()),
                    );
                }
                assert_eq!(judge(&s, &q), scan(&s, &q), "{q:?}");
            }
        }
    }

    #[test]
    fn dyadic_range_boundaries() {
        for &(a, b) in &[
            (-120, -17),
            (-8, 8),
            (7, 19),
            (i64::MIN, i64::MIN + 11),
            (i64::MAX - 5, i64::MAX),
        ] {
            let blocks = range_keys("r", Some(a), Some(b)).unwrap();
            for n in a.saturating_sub(2)..=b.saturating_add(2) {
                let matches = blocks
                    .iter()
                    .filter(|k| matches!(k,Anchor::Num(_,l,x) if ordered(n)>>l==*x))
                    .count();
                assert_eq!(matches, usize::from(n >= a && n <= b));
            }
        }
    }
    #[test]
    fn missing_deny_never_allows() {
        let allow = native(
            "allow",
            json!({"kind":"any"}),
            json!("*"),
            json!("*"),
            json!({"op":"true"}),
        );
        let deny = native(
            "deny",
            json!({"kind":"role","id":"dev"}),
            json!("x:*"),
            json!("*"),
            json!({"op":"eq","key":"tag","value":"private"}),
        );
        let s = bundle(1, &[allow, deny]).unwrap();
        let mut q = req(&s, "x:y", "resource", "any", 0);
        assert_eq!(judge(&s, &q), Decision::MissingDenyAttribute);
        q.revision_floor = Some(2);
        assert_eq!(judge(&s, &q), Decision::Stale);
        q.revision_floor = None;
        q.tenant = "other".into();
        assert_eq!(judge(&s, &q), Decision::Deny);
    }
    #[test]
    fn aws_condition_families_and_selector_complements() {
        let allow = iam(
            json!({"Effect":"Allow","Action":["S3:Get*","s3:List*"],"Resource":"arn:aws:s3:::demo/*",
          "Condition":{"ForAnyValue:StringEquals":{"LABELS":["eng","ops"]},"Bool":{"verified":true},
             "DateGreaterThanEquals":{"when":"2025-01-01T00:00:00Z"},"BinaryEquals":{"blob":"aGk="},
             "ArnLike":{"arn":"arn:aws:iam::*:role/*"},"IpAddress":{"ip":"2001:db8::/32"},
             "NumericLessThan":{"risk":"10.25"}}}),
        );
        let deny = iam(
            json!({"Effect":"Deny","NotAction":"s3:List*","NotResource":"arn:aws:s3:::demo/public/*",
            "Condition":{"StringNotEqualsIfExists":{"tag":"ok"}}}),
        );
        let s = bundle(4, &[allow, deny]).unwrap();
        let mut q = req(&s, "s3:GetObject", "arn:aws:s3:::demo/public/a", "red", 10);
        for (k, v) in [
            ("labels", json!(["qa", "eng"])),
            ("verified", json!(true)),
            ("when", json!("2026-01-01T00:00:00+08:00")),
            ("blob", json!("aGk=")),
            ("arn", json!("arn:aws:iam::123:role/ops")),
            ("ip", json!("2001:db8::5")),
        ] {
            q.attributes
                .insert(k.to_owned(), serde_json::from_value(v).unwrap());
        }
        s.validate(&mut q).unwrap();
        assert_eq!(judge(&s, &q), Decision::Allow);
        q.resource = "arn:aws:s3:::demo/private/a".into();
        assert_eq!(judge(&s, &q), Decision::Deny);
        q.attributes.insert("tag".into(), Value::Text("ok".into()));
        assert_eq!(judge(&s, &q), Decision::Allow);
        q.attributes.insert("risk".into(), Value::Int(11));
        assert_eq!(judge(&s, &q), Decision::Deny);
    }
    #[test]
    fn aws_set_missing_and_null_guard() {
        let base =
            |guard| iam(json!({"Effect":"Allow","Action":"*","Resource":"*","Condition":guard}));
        let all = base(json!({"ForAllValues:StringLike":{"labels":"eng*"}}));
        let guarded =
            base(json!({"ForAllValues:StringLike":{"labels":"eng*"},"Null":{"labels":false}}));
        let s = bundle(1, &[all]).unwrap();
        let mut q = req(&s, "x:y", "r", "a", 0);
        assert_eq!(judge(&s, &q), Decision::Allow);
        let s = bundle(1, &[guarded]).unwrap();
        assert_eq!(judge(&s, &q), Decision::Deny);
        q.attributes.insert(
            "labels".into(),
            Value::List(vec![Value::Text("engineer".into())]),
        );
        assert_eq!(judge(&s, &q), Decision::Allow);
        q.attributes
            .insert("labels".into(), Value::List(vec![Value::Text("qa".into())]));
        assert_eq!(judge(&s, &q), Decision::Deny);
    }
    #[test]
    fn unsupported_aws_policy_rejects_entire_bundle() {
        for statement in [
            json!({"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"}),
            json!({"Effect":"Allow","Action":"*","Resource":"*","NotResource":"*"}),
            json!({"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::home/${aws:username}"}),
            json!({"Effect":"Allow","Action":"*","Resource":"*","Condition":{"FutureOperator":{"team":"red"}}}),
        ] {
            assert!(bundle(1, &[iam(statement)]).is_err());
        }
        assert!(serde_json::from_str::<Request>(r#"{"tenant":"t","subject":"alice","action":"a","resource":"r","attributes":{"k":1,"k":2}}"#).is_err());
    }
}
