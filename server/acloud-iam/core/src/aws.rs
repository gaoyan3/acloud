//! Local evaluation of AWS-shaped identity-policy statements. AWS service
//! authorization context, policy algebra, and account trust are not emulated.
use std::sync::Arc;
use crate::engine::{glob, unique, Unique, Value};
use crate::iam_template::{Mode, Template};
use base64::Engine;
use bigdecimal::BigDecimal;
use chrono::DateTime;
use ipnet::IpNet;
use serde::Deserialize;
use std::{cmp::Ordering, collections::HashMap, net::IpAddr, str::FromStr};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    #[serde(rename = "Version")]
    pub version: Option<String>,
    #[serde(rename = "Id", default)]
    _id: Option<String>,
    #[serde(rename = "Statement")]
    statements: Statements,
}
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Statements {
    One(Box<Statement>),
    Many(Vec<Statement>),
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Statement {
    #[serde(rename = "Sid", default)]
    _sid: Option<String>,
    #[serde(rename = "Effect")]
    pub effect: AwsEffect,
    #[serde(rename = "Action")]
    pub action: Option<Selector>,
    #[serde(rename = "NotAction")]
    pub not_action: Option<Selector>,
    #[serde(rename = "Resource")]
    pub resource: Option<Selector>,
    #[serde(rename = "NotResource")]
    pub not_resource: Option<Selector>,
    #[serde(rename = "Condition", default, deserialize_with = "unique")]
    pub conditions: HashMap<String, Unique<Value>>,
}
#[derive(Debug, Deserialize)]
pub(crate) enum AwsEffect {
    Allow,
    Deny,
}
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Selector {
    One(String),
    Many(Vec<String>),
}
impl Selector {
    pub fn names(self) -> Vec<String> {
        match self {
            Self::One(a) => vec![a],
            Self::Many(a) => a,
        }
    }
}
impl Document {
    pub fn statements(self) -> Result<Vec<Statement>, String> {
        if !matches!(
            self.version.as_deref(),
            None | Some("2008-10-17" | "2012-10-17")
        ) {
            return Err("unsupported IAM Version".into());
        }
        let v = match self.statements {
            Statements::One(x) => vec![*x],
            Statements::Many(v) => v,
        };
        if v.is_empty() {
            return Err("AWS bundle entry must contain at least one statement".into());
        }
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Set {
    Scalar,
    Any,
    All,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Op {
    String,
    IgnoreCase,
    Like,
    Arn,
    Number(Cmp),
    Date(Cmp),
    Bool,
    Binary,
    Ip,
    Null,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) enum Cmp {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}
impl Cmp {
    fn accepts(self, a: Ordering) -> bool {
        match self {
            Self::Eq => a == Ordering::Equal,
            Self::Lt => a == Ordering::Less,
            Self::Le => a != Ordering::Greater,
            Self::Gt => a == Ordering::Greater,
            Self::Ge => a != Ordering::Less,
        }
    }
}
pub(crate) enum PositiveIndex<'a> {
    Text(&'a str),
    Number(Cmp, &'a BigDecimal),
    Date(Cmp, i128),
    Ip(IpNet),
    IgnoreCase(&'a str),
    Bool(bool),
    Binary(&'a [u8]),
    Presence(bool),
    Arn(&'a str),
    ArnPart(usize, &'a str),
    TextPrefix(&'a str),
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum Compiled {
    Text(String),
    SharedLike(Arc<String>),
    Template(Template),
    ArnTemplates(Box<[Template; 6]>),
    Decimal(BigDecimal),
    Date(i128),
    Bool(bool),
    Binary(Vec<u8>),
    Ip(IpNet),
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct Clause {
    pub key: String,
    op: Op,
    negated: bool,
    if_exists: bool,
    set: Set,
    expected: Vec<Compiled>,
}
// A lazy value cache scoped to one already resolved resource tuple. Keys
// are addresses of immutable Value entries within that tuple, never shared
// with another tuple/request and never dereferenced.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum TypeKey { Number, Date, Ip, Binary }
enum TypedOperand {
    Number(Option<BigDecimal>),
    Date(Option<i128>),
    Ip(Option<IpAddr>),
    Binary(Option<Vec<u8>>),
}
impl TypedOperand {
    fn valid(&self) -> bool {
        match self {
            Self::Number(x) => x.is_some(), Self::Date(x) => x.is_some(),
            Self::Ip(x) => x.is_some(), Self::Binary(x) => x.is_some(),
        }
    }
}
#[derive(Default)]
pub(crate) struct TypedMemo {
    first: Option<((usize, TypeKey), TypedOperand)>,
    extra: HashMap<(usize, TypeKey), TypedOperand>,
    first_like: Option<((usize, usize), bool)>,
    other_likes: HashMap<(usize, usize), bool>,
}
impl TypedMemo {
    fn get(&mut self, v: &Value, ty: TypeKey) -> &TypedOperand {
        let key = (v as *const Value as usize, ty);
        let make = || match ty {
            TypeKey::Number => TypedOperand::Number(number(v)),
            TypeKey::Date => TypedOperand::Date(date(v)),
            TypeKey::Ip => TypedOperand::Ip(text(v).and_then(|s| s.parse().ok())),
            TypeKey::Binary => TypedOperand::Binary(binary(v)),
        };
        // No allocation for the usual single typed attribute.
        if self.first.is_none() { self.first = Some((key, make())); }
        let (initial, val) = self.first.as_ref().expect("inline typed operand");
        if *initial == key { return val; }
        self.extra.entry(key).or_insert_with(make)
    }
}
fn decimal(s: &str) -> Option<BigDecimal> {
    if s.len() > 128 {
        return None;
    }
    if let Some((_, exp)) = s.split_once(['e', 'E']) {
        if !(-128..=128).contains(&exp.parse::<i16>().ok()?) {
            return None;
        }
    }
    BigDecimal::from_str(s).ok()
}
fn text(v: &Value) -> Option<&str> {
    if let Value::Text(s) = v {
        Some(s)
    } else {
        None
    }
}
pub(crate) fn number(v: &Value) -> Option<BigDecimal> {
    match v {
        Value::Int(n) => Some((*n).into()),
        Value::Text(s) => decimal(s),
        Value::Number(n) => decimal(&n.to_string()),
        _ => None,
    }
}
pub(crate) fn date(v: &Value) -> Option<i128> {
    if let Value::Int(x) = v {
        return Some(i128::from(*x) * 1_000_000_000);
    }
    if let Value::Number(n) = v {
        return decimal_epoch(&n.to_string());
    }
    let s = text(v)?;
    if let Ok(i) = s.parse::<i64>() {
        return Some(i128::from(i) * 1_000_000_000);
    }
    if let Some(epoch) = decimal_epoch(s) {
        return Some(epoch);
    }
    let dt = DateTime::parse_from_rfc3339(s).ok()?;
    Some(i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos()))
}
fn decimal_epoch(s: &str) -> Option<i128> {
    let n = decimal(s)? * BigDecimal::from(1_000_000_000);
    let i = n.with_scale(0);
    if i != n {
        return None;
    }
    i.to_string().parse().ok()
}
pub(crate) fn boolean(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Text(s) => s.parse().ok(),
        _ => None,
    }
}
pub(crate) fn binary(v: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(text(v)?)
        .ok()
}
pub(crate) fn arn_parts(s: &str) -> Option<[&str; 6]> {
    let mut p = s.splitn(6, ':');
    let x = [
        p.next()?,
        p.next()?,
        p.next()?,
        p.next()?,
        p.next()?,
        p.next()?,
    ];
    (x[0] == "arn" && !x[1].is_empty() && !x[2].is_empty() && !x[5].is_empty()).then_some(x)
}
fn arn_variable_parts(s: &str) -> Result<Vec<&str>, String> {
    let mut last = 0;
    let mut in_var = false;
    let mut parts = Vec::new();
    for (i, ch) in s.char_indices() {
        if ch == '{' && i > 0 && s.as_bytes()[i - 1] == b'$' {
            in_var = true;
        } else if ch == '}' {
            in_var = false;
        } else if ch == ':' && !in_var && parts.len() < 5 {
            parts.push(&s[last..i]);
            last = i + 1;
        }
    }
    parts.push(&s[last..]);
    if parts.len() != 6 || parts[0] != "arn" || parts[1].is_empty() || parts[2].is_empty() {
        return Err("invalid ARN condition template".into());
    }
    Ok(parts)
}
fn unicode_glob(p: &str, s: &str) -> bool {
    if p.is_ascii() && s.is_ascii() {
        return glob(p.as_bytes(), s.as_bytes());
    }
    let p: Vec<char> = p.chars().collect();
    let s: Vec<char> = s.chars().collect();
    let mut prev = vec![false; s.len() + 1];
    prev[0] = true;
    for c in p {
        let mut cur = vec![false; s.len() + 1];
        cur[0] = c == '*' && prev[0];
        for (i, x) in s.iter().enumerate() {
            cur[i + 1] = if c == '*' {
                prev[i + 1] || cur[i]
            } else {
                prev[i] && (c == '?' || c == *x)
            };
        }
        prev = cur;
    }
    prev[s.len()]
}
fn group(op: &str) -> Option<(Op, bool)> {
    use Cmp::*;
    use Op::*;
    Some(match op {
        "StringEquals" => (String, false),
        "StringNotEquals" => (String, true),
        "StringEqualsIgnoreCase" => (IgnoreCase, false),
        "StringNotEqualsIgnoreCase" => (IgnoreCase, true),
        "StringLike" => (Like, false),
        "StringNotLike" => (Like, true),
        "ArnEquals" | "ArnLike" => (Arn, false),
        "ArnNotEquals" | "ArnNotLike" => (Arn, true),
        "NumericEquals" => (Number(Eq), false),
        "NumericNotEquals" => (Number(Eq), true),
        "NumericLessThan" => (Number(Lt), false),
        "NumericLessThanEquals" => (Number(Le), false),
        "NumericGreaterThan" => (Number(Gt), false),
        "NumericGreaterThanEquals" => (Number(Ge), false),
        "DateEquals" => (Date(Eq), false),
        "DateNotEquals" => (Date(Eq), true),
        "DateLessThan" => (Date(Lt), false),
        "DateLessThanEquals" => (Date(Le), false),
        "DateGreaterThan" => (Date(Gt), false),
        "DateGreaterThanEquals" => (Date(Ge), false),
        "Bool" => (Bool, false),
        "BinaryEquals" => (Binary, false),
        "IpAddress" => (Ip, false),
        "NotIpAddress" => (Ip, true),
        "Null" => (Null, false),
        _ => return None,
    })
}
#[cfg(feature="scoped-policy")]
pub(crate) enum AccountClauseAtoms {
    Invariant,
    Exact(Vec<String>),
    Arn(Vec<String>),
}

impl Clause {
    #[cfg(feature="scoped-policy")]
    pub(crate) fn reads_key(&self, key: &str) -> bool {
        self.key == key || self.expected.iter().any(|operand|match operand {
            Compiled::Template(t) => t.reads_key(key),
            Compiled::ArnTemplates(ts) => ts.iter().any(|t|t.reads_key(key)),
            _ => false,
        })
    }

    #[cfg(feature="scoped-policy")]
    pub(crate) fn account_clause_atoms(&self, keys:&[&str])->Result<AccountClauseAtoms,()>{
        let depends=|t:&Template|keys.iter().any(|key|t.reads_key(key));
        if self.expected.iter().any(|operand|match operand{
            Compiled::Template(t)=>depends(t),
            Compiled::ArnTemplates(terms)=>terms.iter().any(depends),
            _=>false,
        }){return Err(());}
        if !keys.contains(&self.key.as_str()) || self.op==Op::Null{
            return Ok(AccountClauseAtoms::Invariant);
        }
        let mut atoms=Vec::with_capacity(self.expected.len());
        match self.op{
            Op::String=>{
                for term in &self.expected{
                    let text=match term{
                        Compiled::Text(text)=>text,
                        Compiled::Template(template) if !template.source.contains("${")=>&template.source,
                        _=>return Err(()),
                    };
                    atoms.push(text.clone());
                }
                Ok(AccountClauseAtoms::Exact(atoms))
            },
            Op::Arn=>{
                for term in &self.expected{
                    match term {
                        Compiled::Text(text)=>atoms.push(text.clone()),
                        Compiled::ArnTemplates(terms) if !terms.iter().any(|t|t.source.contains("${"))=>{
                            atoms.push(terms.iter().map(|t|t.source.as_str()).collect::<Vec<_>>().join(":"));
                        },
                        _=>return Err(()),
                    }
                }
                Ok(AccountClauseAtoms::Arn(atoms))
            },
            _=>Err(()),
        }
    }

    pub fn compile(raw: &str, key: String, value: Value) -> Result<Self, String> {
        Self::compile_inner(raw, key, value, None)
    }
    pub fn compile_document(
        raw: &str,
        key: String,
        value: serde_json::Value,
        modern: bool,
    ) -> Result<Self, String> {
        fn val(v: serde_json::Value) -> Result<Value, String> {
            Ok(match v {
                serde_json::Value::String(s) => Value::Text(s),
                serde_json::Value::Bool(b) => Value::Bool(b),
                serde_json::Value::Number(n) => {
                    n.as_i64().map(Value::Int).unwrap_or(Value::Number(n))
                }
                serde_json::Value::Array(xs) => {
                    Value::List(xs.into_iter().map(val).collect::<Result<_, _>>()?)
                }
                _ => return Err("non-scalar condition operand".into()),
            })
        }
        Self::compile_inner(raw, key, val(value)?, Some(modern))
    }
    pub fn principal_arn_guard(&self) -> bool {
        self.key == "aws:principalarn"
            && matches!(self.op, Op::Arn | Op::String)
            && !self.negated
            && !self.if_exists
            && matches!(self.set, Set::Scalar)
    }
    // A narrowly proven necessary condition: positive scalar StringLike
    // with one operand *literal followed only by single-character wildcards.
    pub(crate) fn positive_numeric_anchor(&self) -> Option<(Cmp, &BigDecimal)> {
        if self.negated || self.if_exists || !matches!(self.set, Set::Scalar) {
            return None;
        }
        // The expected list has OR semantics; only one bound is materialized.
        match (self.op, self.expected.as_slice()) {
            (Op::Number(c), [Compiled::Decimal(n)]) => Some((c, n)),
            _ => None,
        }
    }

    // Only a single static positive scalar operand is eligible. For example,
    // a key absent under IfExists, a negative operator, or a matching alternative
    // cannot be rejected merely because this literal is absent.
    pub(crate) fn share_static_like(&mut self, pool: &mut HashMap<String, Arc<String>>) {
        if self.static_like_pattern().is_none() { return; }
        let [Compiled::Text(pattern)] = self.expected.as_mut_slice() else { return; };
        let interned = if let Some(p) = pool.get(pattern) { Arc::clone(p) }
            else {
                let p = Arc::new(pattern.clone());
                pool.insert(std::mem::take(pattern), Arc::clone(&p));
                p
            };
        self.expected[0] = Compiled::SharedLike(interned);
    }
    fn static_like_operand(&self) -> Option<&str> {
        match self.expected.as_slice() {
            [Compiled::Text(pattern)] => Some(pattern.as_str()),
            [Compiled::SharedLike(pattern)] => Some(pattern.as_str()),
            _ => None,
        }
    }
    pub(crate) fn static_like_pattern(&self) -> Option<&str> {
        if !matches!(self.op, Op::Like)
            || self.negated
            || self.if_exists
            || !matches!(self.set, Set::Scalar)
        {
            return None;
        }
        self.static_like_operand().filter(|pattern| pattern.contains(['*','?']))
    }
    pub(crate) fn general_anchored_tail(&self) -> Option<(&str, usize)> {
        let pattern = self.static_like_pattern()?;
        // Leave the preexisting single-star tail and its numeric index alone.
        if pattern.bytes().filter(|&c| c == b'*').count() < 2 { return None; }
        let stem = pattern.trim_end_matches('?');
        let tail = pattern.len() - stem.len();
        let literal = stem.rsplit(['*', '?']).next()?;
        (!literal.is_empty()).then_some((literal, tail))
    }
    pub fn fixed_tail_literal(&self) -> Option<(&str, usize)> {
        if !matches!(self.op, Op::Like)
            || self.negated
            || self.if_exists
            || !matches!(self.set, Set::Scalar)
        {
            return None;
        }
        let rest = self.static_like_operand()?.strip_prefix('*')?;
        let literal = rest.trim_end_matches('?');
        let tail = rest.len() - literal.len();
        (!literal.contains(['*', '?']) && literal.len() >= 3 && tail <= 16)
            .then_some((literal, tail))
    }
    pub(crate) fn positive_index(&self) -> Option<PositiveIndex<'_>> {
        if self.negated || self.if_exists || !matches!(self.set, Set::Scalar) {
            return None;
        }
        match (self.op, self.expected.as_slice()) {
            (Op::String, [Compiled::Text(s)]) => Some(PositiveIndex::Text(s)),
            (Op::Number(c), [Compiled::Decimal(n)]) => Some(PositiveIndex::Number(c,n)),
            (Op::Date(c), [Compiled::Date(n)]) => Some(PositiveIndex::Date(c,*n)),
            (Op::Ip, [Compiled::Ip(ip)]) => Some(PositiveIndex::Ip(*ip)),
            (Op::IgnoreCase, [Compiled::Text(s)]) => Some(PositiveIndex::IgnoreCase(s)),
            (Op::Bool, [Compiled::Bool(b)]) => Some(PositiveIndex::Bool(*b)),
            (Op::Binary, [Compiled::Binary(b)]) => Some(PositiveIndex::Binary(b)),
            (Op::Null, [Compiled::Bool(empty)]) => Some(PositiveIndex::Presence(*empty)),
            (Op::Arn, [Compiled::Text(s)]) if !s.contains(['*','?']) => Some(PositiveIndex::Arn(s)),
            (Op::Arn, [Compiled::Text(s)]) => {
                let (part,prefix) = arn_parts(s)?.into_iter().enumerate().skip(1)
                    .map(|(i,seg)| (i,seg.split(['*','?']).next().unwrap_or("")))
                    .max_by_key(|&(_,literal)| literal.len())?;
                (!prefix.is_empty()).then_some(PositiveIndex::ArnPart(part,prefix))
            }
            (Op::Like, [Compiled::Text(s)]) => {
                let prefix = s.split(['*','?']).next()?;
                if !s.contains(['*','?']) { Some(PositiveIndex::Text(s)) }
                else { (!prefix.is_empty()).then_some(PositiveIndex::TextPrefix(prefix)) }
            }
            (Op::Like, [Compiled::SharedLike(s)]) => {
                let prefix = s.split(['*','?']).next()?;
                (!prefix.is_empty()).then_some(PositiveIndex::TextPrefix(prefix))
            }
            _ => None,
        }
    }
    pub(crate) fn dynamic_text_gate(&self) -> Option<(&str, &Template, bool, bool)> {
        if !matches!(self.op, Op::String) || !matches!(self.set, Set::Scalar) { return None; }
        match self.expected.as_slice() {
            [Compiled::Template(template)]=>Some((&self.key,template,self.negated,self.if_exists)),
            _=>None,
        }
    }
    pub(crate) fn static_text_gate(&self) -> Option<(&str, &str, bool, bool)> {
        if !matches!(self.op, Op::String) || !matches!(self.set, Set::Scalar) {
            return None;
        }
        match self.expected.as_slice() {
            [Compiled::Text(value)] => Some((&self.key, value, self.negated, self.if_exists)),
            _ => None,
        }
    }
    pub fn exact_required_text(&self) -> Option<Vec<&str>> {
        if !matches!(self.op, Op::String)
            || self.negated
            || self.if_exists
            || !matches!(self.set, Set::Scalar)
        {
            return None;
        }
        self.expected
            .iter()
            .map(|x| {
                if let Compiled::Text(s) = x {
                    Some(s.as_str())
                } else {
                    None
                }
            })
            .collect()
    }
    fn compile_inner(
        raw: &str,
        key: String,
        value: Value,
        dialect: Option<bool>,
    ) -> Result<Self, String> {
        let (set, name) = if let Some(x) = raw.strip_prefix("ForAllValues:") {
            (Set::All, x)
        } else if let Some(x) = raw.strip_prefix("ForAnyValue:") {
            (Set::Any, x)
        } else {
            (Set::Scalar, raw)
        };
        let (name, if_exists) = if let Some(x) = name.strip_suffix("IfExists") {
            (x, true)
        } else {
            (name, false)
        };
        let (op, negated) =
            group(name).ok_or_else(|| format!("unsupported AWS condition operator {raw}"))?;
        let values = match value {
            Value::List(xs) => xs,
            v => vec![v],
        };
        if values.is_empty()
            || matches!(op, Op::Null)
                && (if_exists || !matches!(set, Set::Scalar) || values.len() != 1)
        {
            return Err(format!("invalid AWS operands for {raw}"));
        }
        let expected = values
            .into_iter()
            .map(|v| {
                if let Some(s) = text(&v) {
                    if s.len() > if dialect.is_some() { 4096 } else { 256 } {
                        return Err("condition operand exceeds local limit".to_owned());
                    }
                    if s.contains("${") {
                        if let Some(true) = dialect {
                            let compiled = match op {
                                Op::String | Op::IgnoreCase | Op::Like => {
                                    Compiled::Template(Template::parse(
                                        s,
                                        if matches!(op, Op::Like) {
                                            Mode::Like
                                        } else {
                                            Mode::Exact
                                        },
                                        true,
                                    )?)
                                }
                                Op::Arn => {
                                    let components = arn_variable_parts(s)?;
                                    let mut v = Vec::new();
                                    for component in components {
                                        v.push(Template::parse(component, Mode::Like, true)?);
                                    }
                                    let v: [Template; 6] =
                                        v.try_into().map_err(|_| "invalid ARN condition")?;
                                    Compiled::ArnTemplates(Box::new(v))
                                }
                                _ => {
                                    return Err(
                                        "policy variables cannot be used with this operator".into(),
                                    )
                                }
                            };
                            return Ok(compiled);
                        }
                        if dialect.is_none() {
                            return Err("policy variables are outside the legacy adapter".into());
                        }
                    }
                }
                let p = match op {
                    Op::String | Op::IgnoreCase | Op::Like => {
                        text(&v).map(|s| Compiled::Text(s.to_owned()))
                    }
                    Op::Arn => text(&v)
                        .filter(|s| arn_parts(s).is_some())
                        .map(|s| Compiled::Text(s.to_owned())),
                    Op::Number(_) => number(&v).map(Compiled::Decimal),
                    Op::Date(_) => date(&v).map(Compiled::Date),
                    Op::Bool | Op::Null => boolean(&v).map(Compiled::Bool),
                    Op::Binary => binary(&v).map(Compiled::Binary),
                    Op::Ip => text(&v)
                        .and_then(|s| {
                            s.parse()
                                .ok()
                                .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
                        })
                        .map(Compiled::Ip),
                };
                p.ok_or_else(|| format!("invalid AWS operand for {raw}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            key,
            op,
            negated,
            if_exists,
            set,
            expected,
        })
    }

    pub fn explain(&self) -> (String, &str, serde_json::Value) {
        use serde_json::{json, Value as J};
        let equality = |normal: &str, not: &str| {
            if self.negated {
                not.to_owned()
            } else {
                normal.to_owned()
            }
        };
        let suffix = |c: Cmp| match c {
            Cmp::Eq => "Equals",
            Cmp::Lt => "LessThan",
            Cmp::Le => "LessThanEquals",
            Cmp::Gt => "GreaterThan",
            Cmp::Ge => "GreaterThanEquals",
        };
        let base = match self.op {
            Op::String => equality("StringEquals", "StringNotEquals"),
            Op::IgnoreCase => equality("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"),
            Op::Like => equality("StringLike", "StringNotLike"),
            Op::Arn => equality("ArnLike", "ArnNotLike"),
            Op::Number(Cmp::Eq) if self.negated => "NumericNotEquals".into(),
            Op::Number(c) => format!("Numeric{}", suffix(c)),
            Op::Date(Cmp::Eq) if self.negated => "DateNotEquals".into(),
            Op::Date(c) => format!("Date{}", suffix(c)),
            Op::Bool => "Bool".into(),
            Op::Binary => "BinaryEquals".into(),
            Op::Ip => equality("IpAddress", "NotIpAddress"),
            Op::Null => "Null".into(),
        };
        let set = match self.set {
            Set::Scalar => "",
            Set::Any => "ForAnyValue:",
            Set::All => "ForAllValues:",
        };
        let op = format!(
            "{set}{base}{}",
            if self.if_exists { "IfExists" } else { "" }
        );
        let values = self
            .expected
            .iter()
            .map(|v| match v {
                Compiled::Text(s) => json!(s),
                Compiled::SharedLike(s) => json!(s.as_str()),
                Compiled::Template(t) => json!(t.source),
                Compiled::ArnTemplates(ts) => json!(ts
                    .iter()
                    .map(|t| t.source.as_str())
                    .collect::<Vec<_>>()
                    .join(":")),
                Compiled::Decimal(n) => json!(n.to_string()),
                Compiled::Date(n) => {
                    let s = i64::try_from(n.div_euclid(1_000_000_000)).ok();
                    let dt = s.and_then(|s| {
                        DateTime::from_timestamp(s, n.rem_euclid(1_000_000_000) as u32)
                    });
                    if let Some(dt) = dt {
                        json!(dt.to_rfc3339())
                    } else {
                        json!({"epoch_ns":n.to_string()})
                    }
                }
                Compiled::Bool(b) => json!(b),
                Compiled::Binary(v) => json!(base64::engine::general_purpose::STANDARD.encode(v)),
                Compiled::Ip(n) => json!(n.to_string()),
            })
            .collect::<Vec<J>>();
        (op, &self.key, J::Array(values))
    }
    pub fn needs_multi(&self) -> Option<bool> {
        if matches!(self.op, Op::Null) {
            None
        } else {
            Some(!matches!(self.set, Set::Scalar))
        }
    }
    pub fn accepts_value_kind(&self, kind: &str) -> bool {
        match self.op {
            Op::Null => true,
            Op::Bool => kind == "bool",
            Op::Number(_) | Op::Date(_) => kind == "int" || kind == "text",
            Op::Ip => kind == "ip",
            _ => kind == "text",
        }
    }
    pub fn valid_request_value(&self, v: &Value) -> bool {
        match v {
            Value::List(xs) => xs.iter().all(|x| self.valid_request_value(x)),
            _ => match self.op {
                Op::Number(_) => number(v).is_some(),
                Op::Date(_) => date(v).is_some(),
                Op::Bool => boolean(v).is_some(),
                Op::Arn => text(v).and_then(arn_parts).is_some(),
                Op::Ip => text(v).is_some_and(|s| s.parse::<IpAddr>().is_ok()),
                Op::Binary => binary(v).is_some(),
                Op::Null => true,
                _ => text(v).is_some(),
            },
        }
    }

    fn compare(
        &self,
        actual: &Value,
        expected: &Compiled,
        attrs: &HashMap<String, Value>,
    ) -> Option<bool> {
        Some(match (self.op, expected) {
            (Op::String | Op::Like | Op::IgnoreCase, Compiled::Template(p)) => {
                p.is_match(text(actual)?, attrs, matches!(self.op, Op::IgnoreCase))?
            }
            (Op::Arn, Compiled::ArnTemplates(a)) => {
                let mut found = true;
                for (p, v) in a.iter().zip(arn_parts(text(actual)?)?) {
                    if !p.is_match(v, attrs, false)? {
                        found = false;
                        break;
                    }
                }
                found
            }

            (Op::String, Compiled::Text(s)) => text(actual)? == s,
            (Op::IgnoreCase, Compiled::Text(s)) => text(actual)?.eq_ignore_ascii_case(s),
            (Op::Like, Compiled::Text(s)) => unicode_glob(s, text(actual)?),
            (Op::Like, Compiled::SharedLike(s)) => unicode_glob(s, text(actual)?),
            (Op::Arn, Compiled::Text(s)) => arn_parts(s)?
                .into_iter()
                .zip(arn_parts(text(actual)?)?)
                .all(|(p, x)| glob(p.as_bytes(), x.as_bytes())),
            (Op::Number(c), Compiled::Decimal(n)) => c.accepts(number(actual)?.cmp(n)),
            (Op::Date(c), Compiled::Date(n)) => c.accepts(date(actual)?.cmp(n)),
            (Op::Bool, Compiled::Bool(b)) => boolean(actual)? == *b,
            (Op::Binary, Compiled::Binary(b)) => binary(actual)? == *b,
            (Op::Ip, Compiled::Ip(net)) => net.contains(&text(actual)?.parse::<IpAddr>().ok()?),
            _ => return None,
        })
    }
    #[cfg(test)]
    pub(crate) fn eval_reusing(&self, a: &HashMap<String, Value>, memo: &mut TypedMemo) -> Option<bool> {
        self.eval_counted(a,memo,&mut 0)
    }
    pub(crate) fn eval_counted(&self, a: &HashMap<String, Value>, memo: &mut TypedMemo, checks: &mut usize) -> Option<bool> {
        *checks+=1;
        if let [Compiled::SharedLike(pattern)] = self.expected.as_slice() {
            // Only interned positive scalar clauses use this case. Values can
            // be shared across fields only when they are the same immutable
            // tuple Value. Keep missing, malformed and empty-list semantics.
            if Arc::strong_count(pattern) > 1 {
                if let Some(v @ Value::Text(value)) = a.get(&self.key) {
                    let key = (v as *const Value as usize, Arc::as_ptr(pattern) as usize);
                    if let Some((first, result)) = memo.first_like {
                        if first == key { *checks-=1; return Some(result); }
                    } else {
                        let result = unicode_glob(pattern, value);
                        memo.first_like = Some((key, result));
                        return Some(result);
                    }
                    match memo.other_likes.entry(key) {
                        std::collections::hash_map::Entry::Occupied(e)=>{*checks-=1;return Some(*e.get());}
                        std::collections::hash_map::Entry::Vacant(e)=>return Some(*e.insert(unicode_glob(pattern,value))),
                    }
                }
            }
            return self.eval(a);
        }
        let typ = match self.op {
            Op::Number(_) => TypeKey::Number, Op::Date(_) => TypeKey::Date,
            Op::Ip => TypeKey::Ip, Op::Binary => TypeKey::Binary,
            _ => return self.eval(a),
        };
        let Some(val) = a.get(&self.key) else { return self.eval(a); };
        let one = |parsed: &TypedOperand| -> Option<bool> {
            if !parsed.valid() { return None; }
            for v in &self.expected {
                let matched = match (self.op, parsed, v) {
                    (Op::Number(c), TypedOperand::Number(Some(x)), Compiled::Decimal(y)) => c.accepts(x.cmp(y)),
                    (Op::Date(c), TypedOperand::Date(Some(x)), Compiled::Date(y)) => c.accepts(x.cmp(y)),
                    (Op::Ip, TypedOperand::Ip(Some(x)), Compiled::Ip(y)) => y.contains(x),
                    (Op::Binary, TypedOperand::Binary(Some(x)), Compiled::Binary(y)) => x == y,
                    _ => return None,
                };
                if matched { return Some(!self.negated); }
            }
            Some(self.negated)
        };
        match (self.set, val) {
            (_, Value::List(xs)) if xs.is_empty() => self.eval(a),
            (Set::Scalar, Value::List(_)) => None,
            (Set::Scalar, v) => one(memo.get(v, typ)),
            (set, Value::List(xs)) => {
                // Validate all elements first, even when an earlier element
                // could decide the quantifier. Preserve indeterminate.
                if !xs.iter().all(|x| memo.get(x, typ).valid()) { return None; }
                let any = matches!(set, Set::Any);
                for x in xs {
                    if one(memo.get(x, typ))? == any { return Some(any); }
                }
                Some(!any)
            }
            _ => None,
        }
    }

    pub fn eval(&self, a: &HashMap<String, Value>) -> Option<bool> {
        let value = a.get(&self.key);
        let empty = value.is_none_or(|v| matches!(v,Value::List(xs) if xs.is_empty()));
        if matches!(self.op, Op::Null) {
            if let Compiled::Bool(b) = self.expected[0] {
                return Some(empty == b);
            }
            return None;
        }
        if empty {
            return Some(
                self.if_exists
                    || match self.set {
                        Set::Scalar => self.negated,
                        Set::All => true,
                        Set::Any => false,
                    },
            );
        }
        let current = value?;
        if !self.valid_request_value(current) {
            return None;
        }
        let one = |v: &Value| -> Option<bool> {
            for n in &self.expected {
                if self.compare(v, n, a)? {
                    return Some(!self.negated);
                }
            }
            Some(self.negated)
        };
        match (self.set, current) {
            (Set::Scalar, Value::List(_)) => None,
            (Set::Scalar, v) => one(v),
            (set, Value::List(xs)) => {
                let any = matches!(set, Set::Any);
                for v in xs {
                    if one(v)? == any {
                        return Some(any);
                    }
                }
                Some(!any)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bool_scalar_and_set_conditions_keep_their_shape_and_missing_semantics() {
        let make = |op| Clause::compile_document(op, "secure".into(), json!(true), true).unwrap();
        let mut attrs=HashMap::new();
        attrs.insert("secure".into(),Value::Bool(true));
        assert_eq!(make("Bool").eval(&attrs),Some(true));
        assert_eq!(make("ForAnyValue:Bool").eval(&attrs),None);
        attrs.insert("secure".into(),Value::List(vec![Value::Bool(false),Value::Text("true".into())]));
        assert_eq!(make("Bool").eval(&attrs),None);
        assert_eq!(make("ForAnyValue:Bool").eval(&attrs),Some(true));
        assert_eq!(make("ForAllValues:Bool").eval(&attrs),Some(false));
        attrs.clear();
        assert_eq!(make("ForAnyValue:Bool").eval(&attrs),Some(false));
        assert_eq!(make("ForAllValues:Bool").eval(&attrs),Some(true));
        assert_eq!(make("BoolIfExists").eval(&attrs),Some(true));
    }
}
