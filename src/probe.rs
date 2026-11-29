//! 两阶段探测：TCP 快筛 -> 存活者做完整 HTTP/TLS/内容/匿名检查。

use std::time::{Duration, Instant};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 通过该 judge 能证明什么。
pub enum Proof {
    /// 明文内容正确：证明 HTTP 协议可用。
    HttpContent,
    /// TLS 内容正确：证明 CONNECT + HTTPS 可用。
    HttpsContent,
    /// 只用于取延时（例如 204 端点，一个乱回的 sink 也能"通过"）。
    LatencyOnly,
}

pub enum Expect {
    Status(u16),
    Contains(&'static str),
}

pub struct Judge {
    pub name: &'static str,
    pub url: &'static str,
    pub proof: Proof,
    pub expect: Expect,
}

pub const JUDGES: &[Judge] = &[
    Judge {
        name: "gstatic",
        url: "http://www.gstatic.com/generate_204",
        proof: Proof::LatencyOnly,
        expect: Expect::Status(204),
    },
    Judge {
        name: "apple",
        url: "http://captive.apple.com/hotspot-detect.html",
        proof: Proof::HttpContent,
        expect: Expect::Contains("Success"),
    },
    Judge {
        name: "firefox",
        url: "http://detectportal.firefox.com/success.txt",
        proof: Proof::HttpContent,
        expect: Expect::Contains("success"),
    },
    Judge {
        name: "gstatic-tls",
        url: "https://www.gstatic.com/generate_204",
        proof: Proof::HttpsContent,
        expect: Expect::Status(204),
    },
];

/// 回显请求头 + 出口 IP 的 judge，用于判定匿名等级。
///
/// 注意：httpbingo.org 前面挂着 fly.io 的边缘代理，会给**每个**请求注入
/// Via / X-Forwarded-For / X-Forwarded-Proto，用它判匿名会把所有代理都误判成
/// transparent。httpbin.org 的头部是干净的，所以只认它。
const ECHO_JUDGES: &[&str] = &["http://httpbin.org/get", "http://echo.free.beeceptor.com/"];

/// 用于探测本机出口 IP 的候选端点（直连，不走代理）。
const EGRESS_ENDPOINTS: &[&str] = &[
    "http://api.ipify.org",
    "http://checkip.amazonaws.com",
    "http://httpbin.org/ip",
];

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct SiteLatency {
    pub site: String,
    pub ms: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Probe {
    pub alive: bool,
    pub http_ok: bool,
    pub https_ok: bool,
    pub content_ok: u32,
    pub content_total: u32,
    /// elite | anonymous | transparent | unknown
    pub anon: String,
    pub leaks: Vec<String>,
    pub exit_ip: Option<String>,
    pub tls_ok: bool,
    pub mitm: bool,
    pub latency: Vec<SiteLatency>,
    pub error: Option<String>,
}

impl Default for Probe {
    fn default() -> Self {
        Probe {
            alive: false,
            http_ok: false,
            https_ok: false,
            content_ok: 0,
            content_total: JUDGES.len() as u32,
            anon: "unknown".to_string(),
            leaks: Vec::new(),
            exit_ip: None,
            tls_ok: false,
            mitm: false,
            latency: Vec::new(),
            error: None,
        }
    }
}

impl Probe {
    pub fn median_latency(&self) -> u32 {
        let mut values: Vec<u32> = self.latency.iter().map(|l| l.ms).collect();
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        values[values.len() / 2]
    }
}

pub struct ProbeResult {
    pub ip: String,
    pub port: u16,
    pub probe: Probe,
}

/// 阶段 1：只做 TCP 握手，超时短、并发高。
pub async fn tcp_connect(ip: &str, port: u16, timeout: Duration) -> Option<Duration> {
    let addr = format!("{ip}:{port}");
    let started = Instant::now();
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Some(started.elapsed()),
        _ => None,
    }
}

pub async fn tcp_pass(
    list: &[(String, u16)],
    concurrency: usize,
    timeout: Duration,
) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let mut stream = futures::stream::iter(list.iter().cloned())
        .map(|(ip, port)| async move {
            if tcp_connect(&ip, port, timeout).await.is_some() {
                Some((ip, port))
            } else {
                None
            }
        })
        .buffer_unordered(concurrency.max(1));

    while let Some(item) = stream.next().await {
        if let Some(pair) = item {
            out.push(pair);
        }
    }
    out
}

/// 阶段 2：对 TCP 存活者做完整检测。
pub async fn full_pass(
    list: &[(String, u16)],
    concurrency: usize,
    egress: Option<&str>,
) -> Vec<ProbeResult> {
    let egress = egress.map(|s| s.to_string());
    let mut out = Vec::new();

    let mut stream = futures::stream::iter(list.iter().cloned())
        .map(|(ip, port)| {
            let egress = egress.clone();
            async move {
                let probe = probe_one(&ip, port, egress.as_deref()).await;
                ProbeResult { ip, port, probe }
            }
        })
        .buffer_unordered(concurrency.max(1));

    while let Some(item) = stream.next().await {
        out.push(item);
    }
    out
}

pub async fn probe_one(ip: &str, port: u16, egress: Option<&str>) -> Probe {
    let mut probe = Probe::default();

    let proxy = match reqwest::Proxy::all(format!("http://{ip}:{port}")) {
        Ok(p) => p,
        Err(e) => {
            probe.error = Some(format!("proxy: {e}"));
            return probe;
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(8))
        .connect_timeout(Duration::from_secs(5))
        // 关键：这批廉价代理基本发完一两个请求就断，若复用连接池里的旧连接，
        // 后续请求会全部失败（表现为"只通过 1 个 judge"）。
        .pool_max_idle_per_host(0)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) proxy-probe/0.1")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            probe.error = Some(format!("client: {e}"));
            return probe;
        }
    };

    // echo 与 judge 并发：很多廉价代理发几个请求就自杀，串行的话匿名判定永远轮不上。
    let (mut probe, echo) = tokio::join!(
        judge_pass(&client),
        echo_pass(&client, egress),
    );

    if let Some(info) = echo {
        apply_anonymity(&mut probe, info, egress);
    }

    probe
}

async fn judge_pass(client: &reqwest::Client) -> Probe {
    let mut probe = Probe::default();
    let mut last_error: Option<String> = None;

    for judge in JUDGES {
        let started = Instant::now();
        match client.get(judge.url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if matches!(judge.proof, Proof::HttpsContent) {
                    // 能完成 TLS 握手（哪怕状态码不对）说明 CONNECT + TLS 通。
                    probe.tls_ok = true;
                }
                match resp.text().await {
                    Ok(body) => {
                        let elapsed = started.elapsed();
                        let matched = match judge.expect {
                            Expect::Status(code) => status == code && body.len() <= 1024,
                            Expect::Contains(text) => body.contains(text),
                        };
                        if matched {
                            probe.content_ok += 1;
                            probe.latency.push(SiteLatency {
                                site: judge.name.to_string(),
                                ms: elapsed.as_millis() as u32,
                            });
                            match judge.proof {
                                Proof::HttpContent => probe.http_ok = true,
                                Proof::HttpsContent => probe.https_ok = true,
                                Proof::LatencyOnly => {}
                            }
                        } else {
                            last_error =
                                Some(format!("{}: status {} content mismatch", judge.name, status));
                        }
                    }
                    Err(e) => {
                        last_error = Some(format!("{}: body {}", judge.name, err_kind(&e)));
                    }
                }
            }
            Err(e) => {
                if matches!(judge.proof, Proof::HttpsContent) && is_tls_error(&e) {
                    probe.mitm = true;
                }
                last_error = Some(format!("{}: {}", judge.name, err_kind(&e)));
            }
        }
    }

    probe.alive = probe.http_ok || probe.https_ok;
    probe.error = last_error;
    probe
}

/// 匿名等级必须在明文 HTTP 上判：HTTPS 走 CONNECT，请求头是端到端加密的。
async fn echo_pass(client: &reqwest::Client, egress: Option<&str>) -> Option<EchoInfo> {
    for url in ECHO_JUDGES {
        let Ok(resp) = client.get(*url).send().await else {
            continue;
        };
        let Ok(text) = resp.text().await else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(info) = parse_echo(&json, egress) {
            return Some(info);
        }
    }
    None
}

fn header_value<'a>(json: &'a Value, name: &str) -> Option<&'a Value> {
    json.get("headers")?
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn header_string(json: &Value, name: &str) -> Option<String> {
    match header_value(json, name)? {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => {
            let parts: Vec<&str> = items.iter().filter_map(|x| x.as_str()).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(", "))
            }
        }
        _ => None,
    }
}

pub struct EchoInfo {
    pub anon: String,
    pub leaks: Vec<String>,
    pub exit_ip: String,
}

fn apply_anonymity(probe: &mut Probe, info: EchoInfo, _egress: Option<&str>) {
    probe.anon = info.anon;
    probe.leaks = info.leaks;
    probe.exit_ip = Some(info.exit_ip);
}

fn parse_echo(json: &Value, egress: Option<&str>) -> Option<EchoInfo> {
    let mut leaks: Vec<String> = Vec::new();
    let mut proxy_marker = false;

    for name in [
        "via",
        "forwarded",
        "proxy-connection",
        "x-real-ip",
        "client-ip",
        "x-proxy-id",
        "x-forwarded-host",
    ] {
        if let Some(val) = header_string(json, name) {
            leaks.push(format!("{name}: {val}"));
            proxy_marker = true;
        }
    }

    let xff = header_string(json, "x-forwarded-for");
    if let Some(val) = &xff {
        leaks.push(format!("x-forwarded-for: {val}"));
        proxy_marker = true;
    }

    // origin 是 httpbin 看到的来源 IP，也就是代理出口 IP；beeceptor 用 ip 字段。
    let origin = json
        .get("origin")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| json.get("ip").and_then(|v| v.as_str()).map(|s| s.to_string()));

    let origin = origin?;
    let exit_ip = origin.split(',').next().unwrap_or("").trim().to_string();
    if exit_ip.is_empty() {
        return None;
    }

    let mut self_leak = false;
    if let Some(mine) = egress {
        if exit_ip == mine {
            self_leak = true;
        }
        if let Some(val) = &xff {
            if val.contains(mine) {
                self_leak = true;
            }
        }
        if let Some(val) = header_string(json, "forwarded") {
            if val.contains(mine) {
                self_leak = true;
            }
        }
    }

    let level = if self_leak {
        "transparent"
    } else if proxy_marker {
        "anonymous"
    } else {
        "elite"
    };
    Some(EchoInfo {
        anon: level.to_string(),
        leaks,
        exit_ip,
    })
}

fn err_kind(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timeout".to_string()
    } else if e.is_connect() {
        "connect".to_string()
    } else if e.is_body() {
        "body".to_string()
    } else if e.is_redirect() {
        "redirect".to_string()
    } else if e.is_request() {
        "request".to_string()
    } else {
        "other".to_string()
    }
}

fn is_tls_error(e: &reqwest::Error) -> bool {
    let text = format!("{e}").to_lowercase();
    text.contains("certificate")
        || text.contains("tls")
        || text.contains("handshake")
        || text.contains("invalidcert")
}

/// 直连（不走代理）拿到 runner 自己的出口 IP。
pub async fn direct_egress_ip() -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) proxy-probe/0.1")
        .build()
        .ok()?;

    for url in EGRESS_ENDPOINTS {
        let Ok(resp) = client.get(*url).send().await else {
            continue;
        };
        let Ok(text) = resp.text().await else {
            continue;
        };
        let candidate = text.trim().to_string();
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return Some(candidate);
        }
        if let Ok(json) = serde_json::from_str::<Value>(&candidate) {
            if let Some(origin) = json.get("origin").and_then(|v| v.as_str()) {
                let first = origin.split(',').next().unwrap_or("").trim();
                if first.parse::<std::net::IpAddr>().is_ok() {
                    return Some(first.to_string());
                }
            }
        }
    }
    None
}
