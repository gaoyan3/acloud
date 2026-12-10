use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordInput {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub ttl: u32,
    pub priority: Option<u16>,
}

pub struct Record {
    pub name: String,
    pub kind: String,
    pub value: String,
    pub ttl: u32,
    pub priority: u16,
}

fn dns_label(label: &str, underscore: bool) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || underscore && b == b'_')
}

pub fn zone_name(input: &str) -> Result<String, &'static str> {
    let name = domain(input)?;
    if !name.contains('.') || name.parse::<Ipv4Addr>().is_ok() {
        return Err("域名需包含至少两级，不能填写 IP 地址");
    }
    Ok(name)
}

fn domain(input: &str) -> Result<String, &'static str> {
    let name = input.trim();
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 || !name.split('.').all(|s| dns_label(s, false)) {
        return Err("域名格式无效，国际化域名请填写 Punycode");
    }
    Ok(name.to_ascii_lowercase())
}

pub fn description(input: &str) -> Result<&str, &'static str> {
    let text = input.trim();
    if text.chars().count() > 500 || text.chars().any(|c| c.is_control() && c != '\n') {
        return Err("说明最多 500 个字符，不能包含控制字符");
    }
    Ok(text)
}

pub fn normalize(zone: &str, input: RecordInput) -> Result<Record, &'static str> {
    let relative = input.name.trim();
    if relative != "@" {
        if relative.len() + 1 + zone.len() > 253
            || !relative
                .split('.')
                .enumerate()
                .all(|(i, label)| dns_label(label, true) || i == 0 && label == "*")
        {
            return Err("主机记录请填写 @、子域名或仅首段为 * 的泛域名");
        }
    }
    if input.ttl == 0 || input.ttl > i32::MAX as u32 {
        return Err("TTL 必须在 1 到 2147483647 秒之间");
    }
    let val = input.value.trim();
    let (kind, value, priority) = match input.kind.as_str() {
        "A" => ("A", val.parse::<Ipv4Addr>().map_err(|_| "A 记录需要 IPv4 地址")?.to_string(), None),
        "AAAA" => ("AAAA", val.parse::<Ipv6Addr>().map_err(|_| "AAAA 记录需要 IPv6 地址")?.to_string(), None),
        "CNAME" if relative == "@" => return Err("根域不能设置 CNAME"),
        "CNAME" => ("CNAME", format!("{}.", domain(val)?), None),
        "NS" => ("NS", format!("{}.", domain(val)?), None),
        "MX" => ("MX", format!("{}.", domain(val)?), Some(input.priority.ok_or("MX 需要优先级")?)),
        "TXT" => {
            let text = input.value.as_str();
            if text.is_empty() || text.len() > 255 || text.chars().any(char::is_control) {
                return Err("TXT 内容不能为空，最多 255 字节，不支持控制字符");
            }
            ("TXT", text.to_owned(), None)
        }
        _ => return Err("不支持此记录类型"),
    };
    if input.kind != "MX" && input.priority.is_some() {
        return Err("只有 MX 记录可以填写优先级");
    }
    Ok(Record {
        name: relative.to_ascii_lowercase(),
        kind: kind.into(),
        value,
        priority: priority.unwrap_or_default(),
        ttl: input.ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(name: &str, kind: &str, value: &str) -> RecordInput {
        RecordInput {
            name: name.into(),
            kind: kind.into(),
            value: value.into(),
            ttl: 60,
            priority: None,
        }
    }

    #[test]
    fn canonicalizes_domain_labels_but_preserves_txt() {
        assert_eq!(zone_name("Example.INTERNAL.").unwrap(), "example.internal");
        assert!(zone_name("a..internal").is_err());
        assert!(zone_name("127.0.0.1").is_err());
        assert_eq!(normalize("example.internal", input("*.DEV", "AAAA", "2001:0db8::001")).unwrap().name, "*.dev");
        assert_eq!(normalize("example.internal", input("_record", "TXT", " keep spaces ")).unwrap().value, " keep spaces ");
    }

    #[test]
    fn rejects_invalid_records_and_mx_requires_priority() {
        for r in [input("@", "CNAME", "other.internal"), input("foo.*", "A", "192.0.2.1"),
            input("@", "TXT", "newline\n"), input("@", "MX", "mail.internal"), input("host", "A", "::1")] {
            assert!(normalize("example.internal", r).is_err());
        }
        let mut mx=input("@","MX","Mail.Internal");
        mx.priority=Some(10);
        let mx=normalize("example.internal",mx).unwrap();
        assert_eq!(mx.value,"mail.internal.");
        assert_eq!(mx.priority,10);
    }
}
