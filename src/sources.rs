//! 上游列表拉取与解析。支持 http / socks4 / socks4a / socks5 / socks5h 混合列表。

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::Deserialize;

use crate::model::Key;

#[derive(Deserialize)]
pub struct SourcesFile {
    #[serde(default)]
    pub source: Vec<SourceCfg>,
}

#[derive(Deserialize)]
pub struct SourceCfg {
    pub name: String,
    pub url: String,
    /// "lines"（默认）或 "proxifly"（带 geolocation 的 JSON）
    #[serde(default)]
    pub format: Option<String>,
    /// 该列表默认协议，行内带 scheme 时以行为准
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Deserialize)]
struct ProxiflyEntry {
    protocol: Option<String>,
    ip: String,
    port: u16,
    geolocation: Option<ProxiflyGeo>,
}

#[derive(Deserialize)]
struct ProxiflyGeo {
    country: Option<String>,
}

pub struct SourceStat {
    pub name: String,
    pub url: String,
    pub count: usize,
    pub error: Option<String>,
}

pub struct FetchResult {
    pub proxies: BTreeSet<Key>,
    /// 部分源会附带 "ip:port:国家"，白拿的地理信息
    pub countries: HashMap<Key, String>,
    pub stats: Vec<SourceStat>,
}

pub fn load_config(path: &str) -> Result<Vec<SourceCfg>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let parsed: SourcesFile = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    Ok(parsed.source)
}

pub async fn fetch_all(
    cfgs: &[SourceCfg],
    concurrency: usize,
    per_source_cap: usize,
    max_upstream: usize,
) -> FetchResult {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .connect_timeout(Duration::from_secs(10))
        // 大列表走 CDN 压缩时偶发解码失败，直接拿原文最稳
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .user_agent("proxy-probe/0.2 (+https://github.com)")
        .build()
        .expect("build source client");

    let mut proxies: BTreeSet<Key> = BTreeSet::new();
    let mut countries: HashMap<Key, String> = HashMap::new();
    let mut stats: Vec<SourceStat> = Vec::with_capacity(cfgs.len());

    // 边下边并：池子到了上限就停止插入，内存和后续处理都不会被撑爆
    let mut stream = futures::stream::iter(
        cfgs.iter()
            .map(|cfg| fetch_one(&client, cfg, per_source_cap)),
    )
    .buffer_unordered(concurrency.max(1));

    while let Some((stat, parsed)) = stream.next().await {
        if proxies.len() < max_upstream {
            for (key, country) in parsed {
                if proxies.len() >= max_upstream {
                    break;
                }
                if let Some(c) = country {
                    countries.entry(key.clone()).or_insert(c);
                }
                proxies.insert(key);
            }
        }
        stats.push(stat);
    }

    stats.sort_by(|a, b| b.count.cmp(&a.count));

    FetchResult {
        proxies,
        countries,
        stats,
    }
}

/// 单个源：失败重试一次。几 MB 的大列表偶尔会被中途掐断（body decode 错误）。
async fn fetch_one(
    client: &reqwest::Client,
    cfg: &SourceCfg,
    per_source_cap: usize,
) -> (SourceStat, Vec<(Key, Option<String>)>) {
    let default_protocol = normalize_protocol(cfg.protocol.as_deref().unwrap_or("http"));
    let mut last_error = String::from("unknown");

    for attempt in 0..3 {
        let outcome = match client.get(&cfg.url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.text().await {
                Ok(body) => Ok(body),
                Err(e) => Err(format!("body: {e}")),
            },
            Ok(resp) => Err(format!("status {}", resp.status().as_u16())),
            Err(e) => Err(format!("{e}")),
        };

        match outcome {
            Ok(body) => {
                let parsed: Vec<_> = match cfg.format.as_deref() {
                    Some("proxifly") => parse_proxifly_json(&body, per_source_cap),
                    _ => parse_lines(&body, &default_protocol, per_source_cap),
                };
                let stat = SourceStat {
                    name: cfg.name.clone(),
                    url: cfg.url.clone(),
                    count: parsed.len(),
                    error: None,
                };
                return (stat, parsed);
            }
            Err(err) => {
                last_error = err;
                // 几 MB 的列表在慢链路上很容易被掐断，退避重试两次
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(if attempt == 0 { 800 } else { 2500 })).await;
                }
            }
        }
    }

    (
        SourceStat {
            name: cfg.name.clone(),
            url: cfg.url.clone(),
            count: 0,
            error: Some(last_error),
        },
        Vec::new(),
    )
}

pub fn normalize_protocol(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "socks4" => "socks4",
        "socks4a" => "socks4a",
        "socks5" | "socks" => "socks5",
        "socks5h" => "socks5h",
        _ => "http",
    }
    .to_string()
}

fn parse_proxifly_json(body: &str, cap: usize) -> Vec<(Key, Option<String>)> {
    let Ok(items) = serde_json::from_str::<Vec<ProxiflyEntry>>(body) else {
        return Vec::new();
    };
    items
        .into_iter()
        .take(cap)
        .filter_map(|entry| {
            let ip: IpAddr = entry.ip.parse().ok()?;
            if entry.port == 0 || !is_public(&ip) {
                return None;
            }
            let protocol = normalize_protocol(entry.protocol.as_deref().unwrap_or("http"));
            let country = entry
                .geolocation
                .and_then(|geo| geo.country)
                .and_then(|c| crate::country::normalize(&c));
            Some((Key::new(ip.to_string(), entry.port, protocol, None), country))
        })
        .collect()
}

/// 逐行解析：吃掉 scheme、注释、CSV 尾巴，只保留合法的公网 ip:port。
pub fn parse_lines(body: &str, default_protocol: &str, cap: usize) -> Vec<(Key, Option<String>)> {
    let mut out = Vec::new();
    for line in body.lines() {
        if out.len() >= cap {
            break;
        }
        if let Some(item) = parse_one(line, default_protocol) {
            out.push(item);
        }
    }
    out
}

fn split_scheme(token: &str) -> (Option<&str>, &str) {
    let table = [
        ("socks4a://", "socks4a"),
        ("socks4://", "socks4"),
        ("socks5h://", "socks5h"),
        ("socks5://", "socks5"),
        ("socks://", "socks5"),
        ("http://", "http"),
        ("https://", "http"),
    ];
    for (prefix, protocol) in table {
        if let Some(rest) = token.strip_prefix(prefix) {
            return (Some(protocol), rest);
        }
    }
    (None, token)
}

fn parse_one(raw: &str, default_protocol: &str) -> Option<(Key, Option<String>)> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return None;
    }

    // 取第一个 token（兼容 "1.2.3.4:80,US" / "1.2.3.4:80:US" / "1.2.3.4:80 US"）
    let token = line
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"')
        .find(|t| !t.is_empty())?;

    let (scheme, token) = split_scheme(token);
    let token = token.trim_matches('/');
    // 有些列表写成 http://ip:port#标签，片段不属于地址
    let token = token.split('#').next().unwrap_or(token);
    // 支持 user:pass@ip:port
    let (auth, host_port) = split_auth(token);

    let (host, port, tail) = split_host_port(host_port)?;
    if port == 0 {
        return None;
    }
    let ip: IpAddr = host.parse().ok()?;
    if !is_public(&ip) {
        return None;
    }

    let protocol = match scheme {
        Some(value) => value.to_string(),
        None => default_protocol.to_string(),
    };

    Some((
        Key::new(ip.to_string(), port, protocol, auth),
        country_hint(&tail),
    ))
}

/// 拆出 "user:pass@host:port" 里的认证部分。
fn split_auth(token: &str) -> (Option<String>, &str) {
    match token.rsplit_once('@') {
        Some((prefix, rest)) if !prefix.is_empty() && !rest.is_empty() && prefix.len() <= 128 => {
            (Some(prefix.to_string()), rest)
        }
        Some((_, rest)) => (None, rest),
        None => (None, token),
    }
}

fn split_host_port(s: &str) -> Option<(String, u16, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let after = after.strip_prefix(':')?;
        let (port, tail) = match after.split_once(':') {
            Some((p, t)) => (p, t),
            None => (after, ""),
        };
        let port: u16 = port.parse().ok()?;
        return Some((host.to_string(), port, tail.to_string()));
    }

    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    let port: u16 = parts[1].parse().ok()?;
    Some((parts[0].to_string(), port, parts[2..].join(":")))
}

fn country_hint(tail: &str) -> Option<String> {
    let text = tail.trim().trim_matches(|c: char| c == '"' || c == '\'');
    if text.is_empty() || text.len() > 40 {
        return None;
    }
    let acceptable = text.chars().all(|c| {
        c.is_ascii_alphabetic() || matches!(c, ' ' | '-' | '.' | '(' | ')' | ',' | '\'' | '/')
    });
    if !acceptable {
        return None;
    }
    crate::country::normalize(text)
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
                || octets[0] == 0
                || octets[0] >= 224)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(line: &str, default: &str) -> Option<Key> {
        parse_lines(line, default, usize::MAX).into_iter().next().map(|(k, _)| k)
    }

    #[test]
    fn mixed_list_uses_inline_scheme() {
        let k = first("socks5://1.2.3.4:1080", "http").unwrap();
        assert_eq!(k.protocol, "socks5");
        assert_eq!(k.port, 1080);
    }

    #[test]
    fn bare_line_uses_default_protocol() {
        assert_eq!(first("1.2.3.4:8080", "socks4").unwrap().protocol, "socks4");
        assert_eq!(first("1.2.3.4:8080", "http").unwrap().protocol, "http");
    }

    #[test]
    fn auth_is_captured() {
        let k = first("alice:s3cret@1.2.3.4:8080", "http").unwrap();
        assert_eq!(k.auth.as_deref(), Some("alice:s3cret"));
        assert_eq!(k.proxy_url(), "http://alice:s3cret@1.2.3.4:8080");
        assert_eq!(k.txt_line(), "http://alice:s3cret@1.2.3.4:8080");
    }

    #[test]
    fn auth_with_socks_scheme() {
        let k = first("socks5h://u:p%40x@5.6.7.8:1080", "http").unwrap();
        assert_eq!(k.protocol, "socks5h");
        assert_eq!(k.auth.as_deref(), Some("u:p%40x"));
        assert_eq!(k.proxy_url(), "socks5h://u:p%2540x@5.6.7.8:1080");
    }

    #[test]
    fn country_suffix_is_kept() {
        let parsed = parse_lines("1.2.3.4:8080:Libya", "http", usize::MAX);
        assert_eq!(parsed.len(), 1);
        // 上游给的是国名，统一成 ISO 代码
        assert_eq!(parsed[0].1.as_deref(), Some("LY"));
    }

    #[test]
    fn private_and_junk_are_dropped() {
        let parsed = parse_lines(
            "127.0.0.1:80\n0.0.0.0:80\n10.1.1.1:3128\n# comment\nnonsense\n",
            "http",
            usize::MAX,
        );
        assert!(parsed.is_empty());
    }

    #[test]
    fn ipv6_bracket_form() {
        let k = first("[2001:db8::1]:8080", "http").unwrap();
        assert_eq!(k.ip, "2001:db8::1");
    }

    #[test]
    fn url_fragment_is_ignored() {
        let k = first("http://1.2.3.4:80#%5BOpenRay%5D%20tag", "http").unwrap();
        assert_eq!(k.ip, "1.2.3.4");
        assert_eq!(k.port, 80);
        assert_eq!(k.protocol, "http");
    }

    #[test]
    fn wire_roundtrip_with_auth() {
        let k = Key::new("1.2.3.4", 8080, "socks5", Some("u:p".to_string()));
        assert_eq!(Key::parse(&k.wire()).unwrap(), k);
    }
}