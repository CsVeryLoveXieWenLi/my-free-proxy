//! 两阶段探测：TCP 快筛 -> 存活者做完整 HTTP/TLS/内容/匿名检查。
//!
//! 每个站点独立记录「连通性 + 延时」，供前端按站点（单个或多个）筛选。

use std::time::{Duration, Instant};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::Key;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// 明文内容正确：证明能访问 http 站点。
    HttpContent,
    /// TLS 内容正确：证明能访问 https 站点（HTTP 代理走 CONNECT）。
    HttpsContent,
    /// 只用于取延时（204 端点，乱回的 sink 也能"通过"）。
    LatencyOnly,
}

pub enum Expect {
    /// 状态码正确且 body 为空（204 端点的严格判定：有 body 说明被塞了东西）
    Status(u16),
    /// trim 后完全相等（防止错误页里恰好含有关键字）
    TrimEq(&'static str),
    /// 必须是响应的开头（robots.txt 这类固定文件）
    StartsWith(&'static str),
    /// 必须包含某段独特文本
    Contains(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Region {
    Global,
    Cn,
}

pub struct Judge {
    pub id: &'static str,
    pub url: &'static str,
    pub region: Region,
    pub proof: Proof,
    pub expect: Expect,
}

/// 探测站点。前 4 个是全球性端点，后 3 个放在中国大陆，
/// 这样「能不能访问国内站点」才有单独一列可筛。
pub const SITES: &[Judge] = &[
    // ---- 全球 ----
    Judge {
        id: "gstatic",
        url: "http://www.gstatic.com/generate_204",
        region: Region::Global,
        proof: Proof::LatencyOnly,
        expect: Expect::Status(204),
    },
    Judge {
        id: "apple",
        url: "http://captive.apple.com/hotspot-detect.html",
        region: Region::Global,
        proof: Proof::HttpContent,
        expect: Expect::StartsWith(
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
        ),
    },
    Judge {
        id: "firefox",
        url: "http://detectportal.firefox.com/success.txt",
        region: Region::Global,
        proof: Proof::HttpContent,
        expect: Expect::TrimEq("success"),
    },
    Judge {
        id: "gstatic-tls",
        url: "https://www.gstatic.com/generate_204",
        region: Region::Global,
        proof: Proof::HttpsContent,
        expect: Expect::Status(204),
    },
    // ---- 中国大陆 ----
    Judge {
        id: "miui",
        url: "http://connect.rom.miui.com/generate_204",
        region: Region::Cn,
        proof: Proof::LatencyOnly,
        expect: Expect::Status(204),
    },
    Judge {
        id: "hicloud",
        url: "http://connectivitycheck.platform.hicloud.com/generate_204",
        region: Region::Cn,
        proof: Proof::LatencyOnly,
        expect: Expect::Status(204),
    },
    Judge {
        id: "vivo",
        url: "http://wifi.vivo.com.cn/generate_204",
        region: Region::Cn,
        proof: Proof::LatencyOnly,
        expect: Expect::Status(204),
    },
    Judge {
        id: "baidu",
        url: "http://www.baidu.com/robots.txt",
        region: Region::Cn,
        proof: Proof::HttpContent,
        expect: Expect::StartsWith("User-agent: Baiduspider"),
    },
    Judge {
        id: "baidu-tls",
        url: "https://www.baidu.com/robots.txt",
        region: Region::Cn,
        proof: Proof::HttpsContent,
        expect: Expect::StartsWith("User-agent: Baiduspider"),
    },
    Judge {
        id: "sina",
        url: "http://www.sina.com.cn/robots.txt",
        region: Region::Cn,
        proof: Proof::HttpContent,
        expect: Expect::Contains("sina.com.cn/sitemap/index.xml"),
    },
    Judge {
        id: "sina-tls",
        url: "https://www.sina.com.cn/robots.txt",
        region: Region::Cn,
        proof: Proof::HttpsContent,
        expect: Expect::Contains("sina.com.cn/sitemap/index.xml"),
    },
];

/// 回显请求头 + 出口 IP 的 judge，用于判定匿名等级。
///
/// httpbingo.org 前面挂着 fly.io 边缘代理，会给**每个**请求注入
/// Via / X-Forwarded-For / X-Forwarded-Proto，用它判匿名会把所有代理
/// 误判成 transparent。httpbin.org 的头部是干净的。
const ECHO_JUDGES: &[&str] = &["http://httpbin.org/get", "http://echo.free.beeceptor.com/"];

/// 走代理访问，拿到的是「代理出口 IP」的地理信息。
/// 因为是每个代理各自一条请求，源 IP 不同，不会撞上 ip-api 的 45 次/分钟限制。
const GEO_JUDGE: &str = "http://ip-api.com/json/?fields=status,country,countryCode,region,regionName,city,isp,org,as,query";

const EGRESS_ENDPOINTS: &[&str] = &[
    "http://api.ipify.org",
    "http://checkip.amazonaws.com",
    "http://httpbin.org/ip",
];

/// 通过代理自身访问 ip-api 得到的地理/归属信息。
/// 失败就是 None，不写假数据。
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Geo {
    /// ISO 国家代码，如 "US"
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    /// 运营商 / 归属，作为「来源」展示
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    /// ip-api 看到的出口 IP，可作为 echo 失败时的兜底
    #[serde(default)]
    pub exit_ip: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct SiteResult {
    pub site: String,
    pub ok: bool,
    pub ms: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Probe {
    pub alive: bool,
    pub http_ok: bool,
    pub https_ok: bool,
    /// 与 SITES 同序，每个站点一条
    pub sites: Vec<SiteResult>,
    /// elite | anonymous | transparent | unknown
    pub anon: String,
    pub leaks: Vec<String>,
    pub exit_ip: Option<String>,
    pub tls_ok: bool,
    pub mitm: bool,
    #[serde(default)]
    pub geo: Option<Geo>,
    pub error: Option<String>,
}

impl Default for Probe {
    fn default() -> Self {
        Probe {
            alive: false,
            http_ok: false,
            https_ok: false,
            sites: SITES
                .iter()
                .map(|j| SiteResult {
                    site: j.id.to_string(),
                    ok: false,
                    ms: 0,
                })
                .collect(),
            anon: "unknown".to_string(),
            leaks: Vec::new(),
            exit_ip: None,
            tls_ok: false,
            mitm: false,
            geo: None,
            error: None,
        }
    }
}

impl Probe {
    pub fn sites_ok(&self) -> u32 {
        self.sites.iter().filter(|s| s.ok).count() as u32
    }

    /// 通过站点的延时中位数，用于总排序。
    pub fn median_latency(&self) -> u32 {
        let mut values: Vec<u32> = self.sites.iter().filter(|s| s.ok).map(|s| s.ms).collect();
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        values[values.len() / 2]
    }
}

pub struct ProbeResult {
    pub key: Key,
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

pub async fn tcp_pass<F>(
    keys: &[Key],
    concurrency: usize,
    timeout: Duration,
    mut on_progress: F,
) -> Vec<Key>
where
    F: FnMut(usize, usize),
{
    let total = keys.len();
    let mut done = 0usize;
    let mut out = Vec::new();
    let mut stream = futures::stream::iter(keys.iter().cloned())
        .map(|key| async move {
            if tcp_connect(&key.ip, key.port, timeout).await.is_some() {
                Some(key)
            } else {
                None
            }
        })
        .buffer_unordered(concurrency.max(1));

    while let Some(item) = stream.next().await {
        done += 1;
        on_progress(done, total);
        if let Some(key) = item {
            out.push(key);
        }
    }
    out
}

/// 阶段 2：对 TCP 存活者做完整检测。
pub async fn full_pass<F>(
    keys: &[Key],
    concurrency: usize,
    egress: Option<&str>,
    mut on_progress: F,
) -> Vec<ProbeResult>
where
    F: FnMut(usize, usize),
{
    let egress = egress.map(|s| s.to_string());
    let total = keys.len();
    let mut done = 0usize;
    let mut out = Vec::new();

    let mut stream = futures::stream::iter(keys.iter().cloned())
        .map(|key| {
            let egress = egress.clone();
            async move {
                let probe = probe_one(&key, egress.as_deref()).await;
                ProbeResult { key, probe }
            }
        })
        .buffer_unordered(concurrency.max(1));

    while let Some(item) = stream.next().await {
        done += 1;
        on_progress(done, total);
        out.push(item);
    }
    out
}

pub async fn probe_one(key: &Key, egress: Option<&str>) -> Probe {
    let proxy = match reqwest::Proxy::all(key.proxy_url()) {
        Ok(p) => p,
        Err(e) => {
            return Probe {
                error: Some(format!("proxy: {e}")),
                ..Default::default()
            };
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(4))
        // 关键：这批廉价代理基本发完一两个请求就断，若复用连接池里的旧连接，
        // 后续请求会全部失败（表现为"只通过 1 个 judge"）。
        .pool_max_idle_per_host(0)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) proxy-probe/0.2")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return Probe {
                error: Some(format!("client: {e}")),
                ..Default::default()
            };
        }
    };

    // 先测站点、再测匿名：不少代理只允许一条并发连接，
    // 并发发 echo 会抢掉第一个站点的连接，把站点结果污染掉。
    let mut probe = site_pass(&client, key).await;

    if probe.alive {
        // 先查地理信息（顺便兜底出口 IP），再判匿名；两者都跑不通就都留空
        if let Some(geo) = geo_pass(&client).await {
            if probe.exit_ip.is_none() {
                probe.exit_ip = geo.exit_ip.clone();
            }
            probe.geo = Some(geo);
        }
        if let Some(info) = echo_pass(&client, egress).await {
            probe.anon = info.anon;
            probe.leaks = info.leaks;
            probe.exit_ip = Some(info.exit_ip);
        }
    }

    probe
}

/// 站点顺序按代理地址轮转：只撑得住前几个请求的代理，
/// 不会永远只让排在前面的站点"占便宜"。
fn site_order(key: &Key) -> Vec<usize> {
    let mut hash: u32 = 2_166_136_261;
    for byte in key.wire().bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    let start = (hash as usize) % SITES.len();
    (0..SITES.len())
        .map(|i| (start + i) % SITES.len())
        .collect()
}

struct JudgeOutcome {
    index: usize,
    ok: bool,
    ms: u32,
    proof: Proof,
    tls_ok: bool,
    mitm: bool,
    error: Option<String>,
}

async fn probe_judge(client: &reqwest::Client, index: usize) -> JudgeOutcome {
    let judge = &SITES[index];
    let mut out = JudgeOutcome {
        index,
        ok: false,
        ms: 0,
        proof: judge.proof,
        tls_ok: false,
        mitm: false,
        error: None,
    };

    let started = Instant::now();
    match client.get(judge.url).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            if matches!(judge.proof, Proof::HttpsContent) {
                out.tls_ok = true;
            }
            match resp.text().await {
                Ok(body) => {
                    let elapsed = started.elapsed();
                    let matched = match judge.expect {
                        Expect::Status(code) => status == code && body.trim().is_empty(),
                        Expect::TrimEq(text) => body.trim() == text,
                        Expect::StartsWith(text) => body.starts_with(text),
                        Expect::Contains(text) => body.contains(text),
                    };
                    if matched {
                        out.ok = true;
                        // 亚毫秒响应记为 1ms：0 在产物里表示"没有数据"，不能拿来当真实延时。
                        out.ms = (elapsed.as_millis() as u32).max(1);
                    } else {
                        out.error =
                            Some(format!("{}: status {} content mismatch", judge.id, status));
                    }
                }
                Err(e) => out.error = Some(format!("{}: body {}", judge.id, err_kind(&e))),
            }
        }
        Err(e) => {
            if matches!(judge.proof, Proof::HttpsContent) && is_tls_error(&e) {
                out.mitm = true;
            }
            out.error = Some(format!("{}: {}", judge.id, err_kind(&e)));
        }
    }
    out
}

/// 站点并行探测（最多 3 条并发）。11 个站点串行时，一个挂死的代理能拖 88 秒。
async fn site_pass(client: &reqwest::Client, key: &Key) -> Probe {
    use futures::StreamExt;

    let order = site_order(key);
    let outcomes: Vec<JudgeOutcome> = futures::stream::iter(order)
        .map(|index| probe_judge(client, index))
        .buffer_unordered(3)
        .collect()
        .await;

    let mut sites: Vec<SiteResult> = SITES
        .iter()
        .map(|j| SiteResult {
            site: j.id.to_string(),
            ok: false,
            ms: 0,
        })
        .collect();

    let mut http_ok = false;
    let mut https_ok = false;
    let mut tls_ok = false;
    let mut mitm = false;
    let mut last_error: Option<String> = None;

    for outcome in outcomes {
        if outcome.tls_ok {
            tls_ok = true;
        }
        if outcome.mitm {
            mitm = true;
        }
        if let Some(err) = outcome.error {
            last_error = Some(err);
        }
        if outcome.ok {
            sites[outcome.index].ok = true;
            sites[outcome.index].ms = outcome.ms;
            match outcome.proof {
                Proof::HttpContent => http_ok = true,
                Proof::HttpsContent => https_ok = true,
                Proof::LatencyOnly => {}
            }
        }
    }

    Probe {
        alive: http_ok || https_ok,
        http_ok,
        https_ok,
        sites,
        tls_ok,
        mitm,
        error: last_error,
        ..Default::default()
    }
}
async fn geo_pass(client: &reqwest::Client) -> Option<Geo> {
    // 这条请求比 judge 慢，单独放宽超时（慢代理经常 3~8 秒）
    let resp = client
        .get(GEO_JUDGE)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    let text = resp.text().await.ok()?;
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;

    if json.get("status").and_then(|v| v.as_str()) != Some("success") {
        return None;
    }

    let field = |key: &str| -> Option<String> {
        json.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };

    let geo = Geo {
        country: field("countryCode").or_else(|| field("country")),
        region: field("regionName"),
        city: field("city"),
        isp: field("isp").or_else(|| field("org")),
        asn: field("as"),
        exit_ip: field("query"),
    };

    if geo.country.is_none() && geo.isp.is_none() && geo.region.is_none() {
        return None;
    }
    Some(geo)
}

struct EchoInfo {
    anon: String,
    leaks: Vec<String>,
    exit_ip: String,
}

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

    // origin 是 httpbin 看到的来源 IP（代理出口 IP）；beeceptor 用 ip 字段。
    let origin = json
        .get("origin")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            json.get("ip")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })?;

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
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) proxy-probe/0.2")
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
