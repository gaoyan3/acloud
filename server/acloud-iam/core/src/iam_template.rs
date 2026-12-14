//! IAM substitution and glob matching. Substituted bytes are literals, never
//! re-parsed as wildcards. Resource glob tokens retain ARN segment boundaries.
use crate::engine::Value;
use std::collections::HashMap;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum Part {
    Literal(char),
    Star(bool),
    One(bool),
    Var(String, Option<String>),
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Template {
    parts: Vec<Part>,
    pub prefix: String,
    pub source: String,
}
#[derive(Clone, Copy)]
pub enum Mode {
    Exact,
    Like,
    ArnResource,
}

impl Template {
    #[cfg(feature="scoped-policy")]
    pub(crate) fn reads_key(&self, key: &str) -> bool {
        self.parts.iter().any(|p|matches!(p, Part::Var(name, _) if name == key))
    }

    pub fn parse(s: &str, mode: Mode, modern: bool) -> Result<Self, String> {
        if s.len() > 4096 {
            return Err("template exceeds 4 KiB local limit".into());
        }
        let mut rest = s;
        let mut parts = Vec::new();
        let mut prefix = String::new();
        let mut fixed = true;
        let mut segment = 0usize;
        while !rest.is_empty() {
            if modern && rest.starts_with("${") {
                let end = rest.find('}').ok_or("unclosed policy variable")?;
                if matches!(mode, Mode::ArnResource) && segment < 5 {
                    return Err("resource variable must be in ARN resource component".into());
                }
                let expr = &rest[2..end];
                match expr {
                    "*" | "?" | "$" => {
                        let ch = expr.chars().next().unwrap();
                        parts.push(Part::Literal(ch));
                        if fixed {
                            prefix.push(ch);
                        }
                    }
                    _ => {
                        let (key, default) = if let Some((key, raw)) = expr.split_once(',') {
                            let default = raw
                                .trim()
                                .strip_prefix('\'')
                                .and_then(|x| x.strip_suffix('\''))
                                .ok_or("malformed variable default")?;
                            (key.trim(), Some(default.to_owned()))
                        } else {
                            (expr, None)
                        };
                        if key.is_empty()
                            || key.len() > 256
                            || !key.contains(':')
                            || key.chars().any(|x| {
                                x.is_whitespace() || matches!(x, '{' | '}' | '$' | '*' | '?')
                            })
                        {
                            return Err("malformed variable key".into());
                        }
                        parts.push(Part::Var(key.to_ascii_lowercase(), default));
                        fixed = false;
                    }
                }
                rest = &rest[end + 1..];
                continue;
            }
            let ch = rest.chars().next().unwrap();
            rest = &rest[ch.len_utf8()..];
            let wildcard = !matches!(mode, Mode::Exact);
            let cross = !matches!(mode, Mode::ArnResource) || segment >= 5;
            match ch {
                '*' if wildcard => {
                    parts.push(Part::Star(cross || rest.starts_with(':')));
                    fixed = false;
                }
                '?' if wildcard => {
                    parts.push(Part::One(cross));
                    fixed = false;
                }
                _ => {
                    if ch == ':' {
                        segment += 1;
                    }
                    parts.push(Part::Literal(ch));
                    if fixed {
                        prefix.push(ch);
                    }
                }
            }
        }
        if parts.len() > 512 {
            return Err("template token limit exceeded".into());
        }
        Ok(Self {
            parts,
            prefix,
            source: s.into(),
        })
    }
    fn variable(v: Option<&Value>, default: Option<&str>) -> Option<String> {
        match v {
            Some(Value::Text(s)) => Some(s.clone()),
            Some(Value::Int(n)) => Some(n.to_string()),
            Some(Value::Bool(b)) => Some(b.to_string()),
            Some(Value::List(_)) => None,
            Some(Value::Number(n)) => Some(n.to_string()),
            None => default.map(str::to_owned),
        }
    }
    pub fn is_match(
        &self,
        value: &str,
        attr: &HashMap<String, Value>,
        ignore_case: bool,
    ) -> Option<bool> {
        if value.len() > 4096 {
            return None;
        }
        let mut resolved = Vec::new();
        for part in &self.parts {
            match part {
                Part::Var(key, default) => {
                    let t = Self::variable(attr.get(key), default.as_deref())?;
                    if resolved.len() + t.len() > 4096 {
                        return None;
                    }
                    resolved.extend(t.chars().map(Part::Literal));
                }
                p => resolved.push(p.clone()),
            }
        }
        // Bounded glob DP, including ARN segment-aware tokens.
        let lower = |c: char| {
            if ignore_case {
                c.to_ascii_lowercase()
            } else {
                c
            }
        };
        let v: Vec<_> = value.chars().map(lower).collect();
        let mut prev = vec![false; v.len() + 1];
        let mut cur = prev.clone();
        prev[0] = true;
        for token in resolved {
            cur[0] = matches!(token, Part::Star(_)) && prev[0];
            for (i, &c) in v.iter().enumerate() {
                cur[i + 1] = match token {
                    Part::Literal(l) => prev[i] && lower(l) == c,
                    Part::Star(cross) => prev[i + 1] || ((cross || c != ':') && cur[i]),
                    Part::One(cross) => prev[i] && (cross || c != ':'),
                    Part::Var(..) => unreachable!(),
                }
            }
            std::mem::swap(&mut prev, &mut cur);
            if !prev.iter().any(|x| *x) {
                return Some(false);
            }
        }
        Some(prev[v.len()])
    }
}
