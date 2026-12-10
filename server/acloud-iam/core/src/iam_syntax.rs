//! Public AWS IAM JSON shape and wire-format validation, kept separate from
//! installation semantics. Parse success is never permission to run a policy.
use crate::engine::Unique;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Identity,
    Resource,
    Trust,
    Boundary,
    Session,
    Scp,
    Rcp,
    Endpoint,
    GatewayEndpoint,
    ScopeDown,
}
impl Kind {
    pub fn parse(s: &str) -> Result<Self, String> {
        Ok(match s {
            "identity" => Self::Identity,
            "resource" => Self::Resource,
            "trust" => Self::Trust,
            "boundary" => Self::Boundary,
            "session" => Self::Session,
            "scp" => Self::Scp,
            "rcp" => Self::Rcp,
            "endpoint"=>Self::Endpoint,
            "gateway_endpoint"=>Self::GatewayEndpoint,
            "scope_down"=>Self::ScopeDown,
            _ => {
                return Err("policy kind: identity|resource|trust|boundary|session|scp|rcp|endpoint|gateway_endpoint|scope_down".into())
            }
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum Effect {
    Allow,
    Deny,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}
impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(x) => vec![x],
            Self::Many(v) => v,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PrincipalMap {
    #[serde(rename = "AWS", default, deserialize_with = "present")]
    aws: Option<OneOrMany<String>>,
    #[serde(rename = "Service", default, deserialize_with = "present")]
    service: Option<OneOrMany<String>>,
    #[serde(rename = "Federated", default, deserialize_with = "present")]
    federated: Option<OneOrMany<String>>,
    #[serde(rename = "CanonicalUser", default, deserialize_with = "present")]
    canonical: Option<OneOrMany<String>>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum Principal {
    Star(String),
    Map(PrincipalMap),
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
fn condition<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, BTreeMap<String, Value>>, D::Error> {
    let Unique(raw) = Unique::<Unique<Value>>::deserialize(d)?;
    if raw.is_empty() {
        return Err(serde::de::Error::custom(
            "explicit Condition object cannot be empty",
        ));
    }
    Ok(raw
        .into_iter()
        .map(|(k, Unique(m))| (k, m.into_iter().collect()))
        .collect())
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(rename = "Version", default, deserialize_with = "present")]
    version: Option<String>,
    #[serde(rename = "Id", default, deserialize_with = "present")]
    id: Option<String>,
    #[serde(rename = "Statement")]
    statement: OneOrMany<Statement>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    #[serde(rename = "Sid", default, deserialize_with = "present")]
    pub sid: Option<String>,
    #[serde(rename = "Effect")]
    pub effect: Effect,
    #[serde(rename = "Principal", default, deserialize_with = "present")]
    principal: Option<Principal>,
    #[serde(rename = "NotPrincipal", default, deserialize_with = "present")]
    not_principal: Option<Principal>,
    #[serde(rename = "Action", default, deserialize_with = "present")]
    action: Option<OneOrMany<String>>,
    #[serde(rename = "NotAction", default, deserialize_with = "present")]
    not_action: Option<OneOrMany<String>>,
    #[serde(rename = "Resource", default, deserialize_with = "present")]
    resource: Option<OneOrMany<String>>,
    #[serde(rename = "NotResource", default, deserialize_with = "present")]
    not_resource: Option<OneOrMany<String>>,
    #[serde(rename = "Condition", default, deserialize_with = "condition")]
    pub conditions: BTreeMap<String, BTreeMap<String, Value>>,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub enum PrincipalKind {
    Aws,
    Service,
    Federated,
    CanonicalUser,
}
#[derive(Clone, Debug, Serialize)]
pub struct PrincipalMatcher {
    pub inverted: bool,
    pub all: bool,
    pub terms: Vec<(PrincipalKind, String)>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Selector {
    pub inverted: bool,
    pub values: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct NormalizedStatement {
    pub sid: Option<String>,
    pub effect: Effect,
    pub principal: Option<PrincipalMatcher>,
    pub action: Selector,
    pub resource: Option<Selector>,
    pub conditions: BTreeMap<String, BTreeMap<String, Value>>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Document {
    pub version: Option<String>,
    pub id: Option<String>,
    pub kind: Kind,
    pub statements: Vec<NormalizedStatement>,
}
impl Document {
    pub fn modern(&self) -> bool {
        self.version.as_deref() == Some("2012-10-17")
    }
}
fn exclusive<T>(a: Option<T>, b: Option<T>, name: &str) -> Result<Option<(T, bool)>, String> {
    match (a, b) {
        (Some(a), None) => Ok(Some((a, false))),
        (None, Some(b)) => Ok(Some((b, true))),
        (None, None) => Ok(None),
        _ => Err(format!("mutually exclusive {name}")),
    }
}
fn values(v: OneOrMany<String>, name: &str) -> Result<Vec<String>, String> {
    let v = v.into_vec();
    if v.is_empty()
        || v.iter()
            .any(|x| x.is_empty() || x.chars().any(char::is_control))
    {
        return Err(format!("empty or invalid {name}"));
    }
    Ok(v)
}
fn principal(v: Principal, inverted: bool) -> Result<PrincipalMatcher, String> {
    let mut result = PrincipalMatcher {
        all: false,
        terms: Vec::new(),
        inverted,
    };
    match v {
        Principal::Star(s) if s == "*" => result.all = true,
        Principal::Star(_) => {
            return Err("Principal string must be '*' or a typed principal map".into())
        }
        Principal::Map(p) => {
            for (kind, group) in [
                (PrincipalKind::Aws, p.aws),
                (PrincipalKind::Service, p.service),
                (PrincipalKind::Federated, p.federated),
                (PrincipalKind::CanonicalUser, p.canonical),
            ] {
                if let Some(group) = group {
                    for name in values(group, "principal selector")? {
                        if (name.contains(['*', '?'])
                            && !(kind == PrincipalKind::Aws && name == "*"))
                            || name.contains("${")
                        {
                            return Err(
                                "partial wildcard or variable is not allowed in Principal".into()
                            );
                        }
                        result.terms.push((kind.clone(), name));
                    }
                }
            }
            if result.terms.is_empty() {
                return Err("empty principal map".into());
            }
        }
    }
    Ok(result)
}
pub fn percent_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut i = 0;
    let mut out = Vec::with_capacity(s.len());
    let hex = |x| match x {
        b'0'..=b'9' => Some(x - b'0'),
        b'a'..=b'f' => Some(x - b'a' + 10),
        b'A'..=b'F' => Some(x - b'A' + 10),
        _ => None,
    };
    while i < s.len() {
        if s[i] != b'%' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let Some((a, b)) = s
            .get(i + 1)
            .copied()
            .and_then(hex)
            .zip(s.get(i + 2).copied().and_then(hex))
        else {
            return Err("invalid RFC3986 percent escape".into());
        };
        out.push((a << 4) | b);
        i += 3;
    }
    Ok(out)
}
// Extract only known CLI/SDK fields. Retain raw object bytes so the inner
// duplicate-key/statement validator cannot be bypassed by an envelope.
pub fn parse_api_json(input: &[u8], kind: Kind) -> Result<Document, String> {
    type Map = Unique<Box<serde_json::value::RawValue>>;
    let Unique(root): Map =
        serde_json::from_slice(input).map_err(|e| format!("IAM API envelope: {e}"))?;
    let mut documents = Vec::<Box<serde_json::value::RawValue>>::new();
    if let Some(raw) = root.get("PolicyDocument") {
        documents.push(raw.clone());
    }
    for (outer, inner) in [
        ("PolicyVersion", "Document"),
        ("Role", "AssumeRolePolicyDocument"),
    ] {
        if let Some(v) = root.get(outer) {
            let Unique(m): Map =
                serde_json::from_str(v.get()).map_err(|e| format!("{outer}: {e}"))?;
            if let Some(raw) = m.get(inner) {
                documents.push(raw.clone());
            }
        }
    }
    if documents.len() != 1 {
        return Err("expected exactly one known policy-document field".into());
    }
    let raw = documents.pop().unwrap();
    if raw.get().trim_start().starts_with('"') {
        let decoded: String = serde_json::from_str(raw.get()).map_err(|e| e.to_string())?;
        let b = decoded.trim().as_bytes();
        parse(b, kind, b.starts_with(b"%"))
    } else {
        parse(raw.get().as_bytes(), kind, false)
    }
}
fn endpoint_document(kind: Kind) -> bool {
    matches!(kind, Kind::Endpoint | Kind::GatewayEndpoint)
}
fn endpoint_arn_account_valid(s: &str) -> bool {
    let Some(account) = s
        .strip_prefix("arn:")
        .and_then(|tail| tail.split(':').nth(3))
    else {
        return true;
    };
    !account.contains(['*', '?']) || account == "*"
}
fn consecutive_wildcards_valid(s: &str) -> bool {
    let chars: Vec<_> = s.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        if !matches!(ch, '*' | '?') {
            continue;
        }
        let left = chars[..i]
            .iter()
            .rev()
            .take_while(|x| !matches!(x, '*' | '?'))
            .count();
        let right = chars[i + 1..]
            .iter()
            .take_while(|x| !matches!(x, '*' | '?'))
            .count();
        if left.max(right) < 6 {
            return false;
        }
    }
    true
}
fn endpoint_condition_valid(op: &str, key: &str, value: &Value) -> bool {
    let op = op.split(':').next_back().unwrap_or(op);
    let restricted = matches!(
        key,
        "aws:principalaccount"
            | "aws:resourceaccount"
            | "aws:sourceaccount"
            | "aws:sourcevpc"
            | "aws:sourcevpce"
            | "aws:vpceaccount"
            | "aws:principalorgid"
            | "aws:resourceorgid"
            | "aws:sourceorgid"
    );
    if restricted && op.starts_with("Numeric") {
        return false;
    }
    let valid = |v: &Value| match v.as_str() {
        None => true,
        Some(s) => {
            endpoint_arn_account_valid(s)
                && (!restricted || !s.contains(['*', '?']))
                && (!op.starts_with("String") || consecutive_wildcards_valid(s))
        }
    };
    match value {
        Value::Array(v) => v.iter().all(valid),
        v => valid(v),
    }
}

pub fn parse(input: &[u8], kind: Kind, percent_encoded: bool) -> Result<Document, String> {
    let decoded = if percent_encoded {
        Some(percent_decode(input)?)
    } else {
        None
    };
    let bytes = decoded.as_deref().unwrap_or(input);
    if endpoint_document(kind)
        && std::str::from_utf8(bytes)
            .map_err(|e| e.to_string())?
            .chars()
            .count()
            > 20_480
    {
        return Err("endpoint policy exceeds AWS 20,480 character document limit".into());
    }
    let raw: Raw = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if !matches!(
        raw.version.as_deref(),
        None | Some("2008-10-17" | "2012-10-17")
    ) {
        return Err("unknown IAM language Version".into());
    }
    if raw.id.is_some()
        && !matches!(
            kind,
            Kind::Resource | Kind::Trust | Kind::Endpoint | Kind::GatewayEndpoint
        )
    {
        return Err("Id is not valid for this policy kind".into());
    }
    let mut out = Vec::new();
    let mut sids = BTreeSet::new();
    let statements = raw.statement.into_vec();
    if statements.is_empty() {
        return Err("Statement is empty".into());
    }
    for (i, s) in statements.into_iter().enumerate() {
        let at = |m: String| format!("Statement[{i}]: {m}");
        if s.sid.as_ref().is_some_and(|id| !sids.insert(id.clone())) {
            return Err(at("duplicate Sid".into()));
        }
        let p = exclusive(s.principal, s.not_principal, "Principal/NotPrincipal").map_err(at)?;
        let a = exclusive(s.action, s.not_action, "Action/NotAction")
            .map_err(at)?
            .ok_or_else(|| at("missing Action/NotAction".into()))?;
        let r = exclusive(s.resource, s.not_resource, "Resource/NotResource").map_err(at)?;
        match kind {
            Kind::Identity | Kind::Boundary | Kind::Session | Kind::ScopeDown | Kind::Scp
                if p.is_some() =>
            {
                return Err(at(
                    "this policy kind prohibits Principal/NotPrincipal".into()
                ))
            }
            Kind::Resource | Kind::Trust | Kind::Rcp | Kind::Endpoint | Kind::GatewayEndpoint
                if p.is_none() =>
            {
                return Err(at("this policy kind requires Principal".into()))
            }
            Kind::Trust if r.is_some() => {
                return Err(at(
                    "role trust policies bind their role; omit Resource".into()
                ))
            }
            Kind::Rcp
                if p.as_ref()
                    .is_some_and(|(p, neg)| *neg || !matches!(p,Principal::Star(x) if x=="*")) =>
            {
                return Err(at("RCP requires Principal '*'".into()))
            }
            _ => (),
        }
        if kind == Kind::GatewayEndpoint
            && !p
                .as_ref()
                .is_some_and(|(v, neg)| !neg && matches!(v,Principal::Star(x) if x=="*"))
        {
            return Err(at("gateway endpoint requires literal Principal '*'".into()));
        }
        if kind == Kind::Rcp {
            if a.1 {
                return Err(at("RCP does not support NotAction".into()));
            }
            if s.effect == Effect::Allow {
                return Err(at("custom RCP is deny-only; AWS-managed RCPFullAWSAccess is modeled as non-granting pass-through".into()));
            }
        }
        if r.is_none() && kind != Kind::Trust {
            return Err(at("missing Resource/NotResource".into()));
        }
        if let Some((_, true)) = p.as_ref() {
            if s.effect != Effect::Deny || kind != Kind::Resource {
                return Err(at(
                    "NotPrincipal only supported in Deny of a resource policy".into(),
                ));
            }
        }
        let mut conditions = BTreeMap::new();
        for (op, entries) in s.conditions {
            if entries.is_empty() {
                return Err(at(format!("empty condition operator {op}")));
            }
            let mut normalized = BTreeMap::new();
            for (key, value) in entries {
                let valid =
                    |x: &Value| matches!(x, Value::Bool(_) | Value::String(_) | Value::Number(_));
                if !(valid(&value)
                    || matches!(&value,Value::Array(v) if !v.is_empty()&&v.iter().all(valid)))
                {
                    return Err(at(format!(
                        "condition {op}/{key} must be scalar or a nonempty scalar array"
                    )));
                }
                if endpoint_document(kind)
                    && !endpoint_condition_valid(&op, &key.to_ascii_lowercase(), &value)
                {
                    return Err(at(
                        "invalid endpoint condition wildcard, ARN account, or numeric operator"
                            .into(),
                    ));
                }
                if key.is_empty() || normalized.insert(key.to_ascii_lowercase(), value).is_some() {
                    return Err(at("invalid or duplicate condition key".into()));
                }
            }
            conditions.insert(op, normalized);
        }
        let action = Selector {
            inverted: a.1,
            values: values(a.0, "action").map_err(at)?,
        };
        for value in &action.values {
            if value != "*"
                && !value.split_once(':').is_some_and(|(service, op)| {
                    !service.is_empty()
                        && !op.is_empty()
                        && !op.contains(':')
                        && !value.contains("${")
                })
            {
                return Err(at("malformed action; expected service:action or '*'".into()));
            }
        }
        let resource = r
            .map(|(s, b)| {
                Ok::<_, String>(Selector {
                    inverted: b,
                    values: values(s, "resource").map_err(at)?,
                })
            })
            .transpose()?;
        // STS session policies do not expand missing ARN components. Validate
        // at normalization so iam-format and snapshot loading agree.
        if kind == Kind::Session
            && resource.as_ref().is_some_and(|selector| {
                selector
                    .values
                    .iter()
                    .any(|s| s.starts_with("arn:") && s.splitn(6, ':').count() < 6)
            })
        {
            return Err(at(
                "session policy Resource/NotResource requires a complete ARN".into(),
            ));
        }
        if endpoint_document(kind)
            && resource
                .as_ref()
                .is_some_and(|r| r.values.iter().any(|s| !endpoint_arn_account_valid(s)))
        {
            return Err(at(
                "endpoint Resource ARN cannot mix account digits and wildcard".into(),
            ));
        }
        out.push(NormalizedStatement {
            sid: s.sid,
            effect: s.effect,
            principal: p.map(|(v, b)| principal(v, b)).transpose().map_err(at)?,
            action,
            resource,
            conditions,
        });
    }
    Ok(Document {
        version: raw.version,
        id: raw.id,
        kind,
        statements: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn variants_arrays_and_types() {
        let d=parse(br#"{"Statement":{"Effect":"Deny","NotAction":["s3:GetObject","ec2:*"],"NotResource":"arn:aws:s3:::safe/*","Condition":{"Bool":{"aws:SecureTransport":false},"NumericGreaterThan":{"x":[1,1.75]}}},"Version":"2008-10-17"}"#,Kind::Identity,false).unwrap();
        assert!(!d.modern());
        assert!(d.statements[0].action.inverted);
        assert!(d.statements[0].resource.as_ref().unwrap().inverted);
        assert_eq!(
            d.statements[0].conditions["NumericGreaterThan"]["x"][1].to_string(),
            "1.75"
        );
        let r=parse(br#"{"Id":"main","Statement":[{"Sid":"s1","Effect":"Allow","Principal":{"AWS":["111111111111","arn:aws:iam::222222222222:root"],"CanonicalUser":"abcd","Service":"x.example","Federated":"idp.example"},"Resource":"*","Action":"*"}]}"#,Kind::Resource,false).unwrap();
        assert_eq!(r.statements[0].principal.as_ref().unwrap().terms.len(), 5);
    }
    #[test]
    fn transport_is_single_rfc3986_decode() {
        let s=b"%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C%22Resource%22%3A%22arn%3Aaws%3As3%3A%3A%3Abucket%2Fa%2Bb%2520%22%7D%7D";
        let d = parse(s, Kind::Identity, true).unwrap();
        assert_eq!(
            d.statements[0].resource.as_ref().unwrap().values[0],
            "arn:aws:s3:::bucket/a+b%20"
        );
        assert_eq!(percent_decode(b"a+b").unwrap(), b"a+b");
        assert!(percent_decode(b"%g7").is_err());
    }
    #[test]
    fn malformed_and_misplaced_elements() {
        for s in [
            r#"{"Statement":{"Effect":"Allow","Effect":"Deny","Action":"*","Resource":"*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","NotAction":null,"Resource":"*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"a":true,"a":false}}}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"A":true,"a":false}}}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"a":null}}}}"#,
            r#"{"Statement":[]}"#,
        ] {
            assert!(parse(s.as_bytes(), Kind::Identity, false).is_err(), "{s}");
        }
        assert!(parse(br#"{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::222222222222:role/*"}}}"#,Kind::Trust,false).is_err());
        assert!(parse(br#"{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"s.example"}}}"#,Kind::Trust,false).is_ok());
    }
    #[test]
    fn type_specific_form_checks() {
        let p=br#"{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Principal":{"AWS":"111111111111"}}}"#;
        assert!(parse(p, Kind::Endpoint, false).is_ok());
        assert!(parse(p, Kind::GatewayEndpoint, false).is_err());
        assert!(parse(p, Kind::ScopeDown, false).is_err());
        let bad_rcp=br#"{"Statement":{"Effect":"Deny","NotAction":"s3:GetObject","Resource":"*","Principal":"*"}}"#;
        assert!(parse(bad_rcp, Kind::Rcp, false).is_err());
        let bad_custom_rcp =
            br#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"}}"#;
        assert!(parse(bad_custom_rcp, Kind::Rcp, false).is_err());
        assert!(parse(
            br#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{}}}"#,
            Kind::Identity,
            false
        )
        .is_err());
    }
    #[test]
    fn policy_api_envelopes_keep_inner_validation() {
        let a=br#"{"PolicyVersion":{"VersionId":"v3","Document":"%7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C%22Resource%22%3A%22%2A%22%7D%7D"}}"#;
        assert!(parse_api_json(a, Kind::Identity).is_ok());
        let b=br#"{"Role":{"Arn":"arn:aws:iam::111111111111:role/r","AssumeRolePolicyDocument":{"Statement":{"Effect":"Allow","Principal":{"Service":"s.example"},"Action":"sts:AssumeRole"}}}}"#;
        assert!(parse_api_json(b, Kind::Trust).is_ok());
        let c=br#"{"PolicyDocument":{"Statement":{"Effect":"Allow","Effect":"Deny","Action":"*","Resource":"*"}}}"#;
        assert!(parse_api_json(c, Kind::Identity).is_err());
        let d = br#"{"PolicyDocument":{},"PolicyVersion":{"Document":{}}}"#;
        assert!(parse_api_json(d, Kind::Identity).is_err());
    }
    #[test]
    fn endpoint_format_specific_limits() {
        for clause in [
            r#"{"StringLike":{"aws:SourceVpc":"vpc-*"}} "#,
            r#"{"NumericEquals":{"aws:PrincipalAccount":123}} "#,
            r#"{"StringLike":{"s3:prefix":"abc*xy"}} "#,
            r#"{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::1111*:role/r"}} "#,
        ] {
            let doc = format!(
                r#"{{"Statement":{{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*","Condition":{clause}}}}}"#
            );
            assert!(
                parse(doc.as_bytes(), Kind::Endpoint, false).is_err(),
                "{doc}"
            );
        }
        let a=br#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*","Condition":{"StringLike":{"s3:prefix":"abcdef*"}}}}"#;
        assert!(parse(a, Kind::GatewayEndpoint, false).is_ok());
    }
}
