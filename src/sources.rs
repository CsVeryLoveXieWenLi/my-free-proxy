//! 上游列表拉取与解析。所有源都按“行”处理，尽量兼容各种野格式。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::Deserialize;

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
    pub proxies: HashSet<(String, u16)>,
    /// 部分源会附带 "ip:port:国家"，白拿的地理信息
    pub countries: HashMap<(String, u16), String>,
    pub stats: Vec<SourceStat>,
}

pub fn load_config(path: &str) -> Result<Vec<SourceCfg>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let parsed: SourcesFile = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    Ok(parsed.source)
}

pub async fn fetch_all(cfgs: &[SourceCfg], concurrency: usize, per_source_cap: usize) -> FetchResult {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("proxy-probe/0.1 (+https://github.com)")
        .build()
        .expect("build source client");

    let results = futures::stream::iter(cfgs.iter().map(|cfg| {
        let client = client.clone();
        async move {
            let outcome = match client.get(&cfg.url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.text().await {
                    Ok(body) => Ok(match cfg.format.as_deref() {
                        Some("proxifly") => parse_proxifly_json(&body),
                        _ => parse_lines(&body),
                    }),
                    Err(e) => Err(format!("body: {e}")),
                },
                Ok(resp) => Err(format!("status {}", resp.status().as_u16())),
                Err(e) => Err(format!("{e}")),
            };

            match outcome {
                Ok(parsed) => {
                    let capped: Vec<_> = parsed.into_iter().take(per_source_cap).collect();
                    let stat = SourceStat {
                        name: cfg.name.clone(),
                        url: cfg.url.clone(),
                        count: capped.len(),
                        error: None,
                    };
                    (stat, capped)
                }
                Err(e) => (
                    SourceStat {
                        name: cfg.name.clone(),
                        url: cfg.url.clone(),
                        count: 0,
                        error: Some(e),
                    },
                    Vec::new(),
                ),
            }
        }
    }))
    .buffer_unordered(concurrency.max(1))
    .collect::<Vec<_>>()
    .await;

    let mut proxies = HashSet::new();
    let mut countries: HashMap<(String, u16), String> = HashMap::new();
    let mut stats = Vec::new();

    for (stat, parsed) in results {
        for (pair, country) in parsed {
            if let Some(c) = country {
                countries.entry(pair.clone()).or_insert(c);
            }
            proxies.insert(pair);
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

/// proxifly 的 data.json：带 geolocation.country，白拿国家代码。
fn parse_proxifly_json(body: &str) -> Vec<((String, u16), Option<String>)> {
    let Ok(items) = serde_json::from_str::<Vec<ProxiflyEntry>>(body) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter(|entry| {
            entry
                .protocol
                .as_deref()
                .map(|p| p.eq_ignore_ascii_case("http"))
                .unwrap_or(true)
        })
        .filter_map(|entry| {
            let ip: IpAddr = entry.ip.parse().ok()?;
            if entry.port == 0 || !is_public(&ip) {
                return None;
            }
            let country = entry
                .geolocation
                .and_then(|geo| geo.country)
                .filter(|c| !c.is_empty());
            Some(((ip.to_string(), entry.port), country))
        })
        .collect()
}

/// 逐行解析：吃掉 scheme、注释、CSV 尾巴，只保留合法的公网 ip:port。
pub fn parse_lines(body: &str) -> Vec<((String, u16), Option<String>)> {
    body.lines().filter_map(parse_one).collect()
}

fn strip_scheme(token: &str) -> &str {
    for prefix in ["http://", "https://", "socks4://", "socks5://"] {
        if let Some(rest) = token.strip_prefix(prefix) {
            return rest;
        }
    }
    token
}

fn parse_one(raw: &str) -> Option<((String, u16), Option<String>)> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return None;
    }

    // 取第一个 token（兼容 "1.2.3.4:80,US" / "1.2.3.4:80:US" / "1.2.3.4:80 US"）
    let token = line
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"')
        .find(|t| !t.is_empty())?;

    // socks 代理不参与本项目（协议不兼容），直接从混合列表里剔除
    if token.starts_with("socks4") || token.starts_with("socks5") {
        return None;
    }
    let token = strip_scheme(token).trim_end_matches('/');
    let host_port = token.rsplit('@').next().unwrap_or(token);

    let (host, port, tail) = split_host_port(host_port)?;
    if port == 0 {
        return None;
    }
    let ip: IpAddr = host.parse().ok()?;
    if !is_public(&ip) {
        return None;
    }
    Some(((ip.to_string(), port), country_hint(&tail)))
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

/// "Libya" / "US" / "Viet Nam" 之类当作国家提示；数字或乱码一律丢弃。
fn country_hint(tail: &str) -> Option<String> {
    let text = tail.trim().trim_matches(|c: char| c == '"' || c == '\'');
    if text.is_empty() || text.len() > 40 {
        return None;
    }
    let acceptable = text.chars().all(|c| {
        c.is_ascii_alphabetic() || matches!(c, ' ' | '-' | '.' | '(' | ')' | ',' | '\'' | '/')
    });
    let has_alpha = text.chars().any(|c| c.is_ascii_alphabetic());
    if acceptable && has_alpha {
        Some(text.to_string())
    } else {
        None
    }
}

/// 只保留公网单播地址，过滤 0.0.0.0 / 内网 / 回环 / 组播 / 广播。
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
