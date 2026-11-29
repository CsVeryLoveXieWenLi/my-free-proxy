mod country;
mod export;
mod model;
mod probe;
mod sources;
mod state;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::Parser;

use model::Key;

#[derive(Parser, Debug)]
#[command(name = "proxy-probe", version, about = "Free proxy scanner")]
struct Args {
    /// 上游列表配置文件
    #[arg(long, default_value = "sources.toml")]
    sources: String,
    /// 产物输出目录
    #[arg(long, default_value = "out")]
    out: String,
    /// 历史状态文件（JSONL）
    #[arg(long, default_value = "state.jsonl")]
    state: String,
    /// TCP 阶段并发
    #[arg(long, default_value_t = 1500)]
    concurrency: usize,
    /// 完整探测阶段并发
    #[arg(long, default_value_t = 500)]
    probe_concurrency: usize,
    /// TCP 连接超时（毫秒）
    #[arg(long, default_value_t = 3000)]
    tcp_timeout_ms: u64,
    /// 单轮最多探测多少个候选
    #[arg(long, default_value_t = 60000)]
    max_candidates: usize,
    /// 单个上游源最多采纳多少条（几 MB 的大列表动辄 20 万行）
    #[arg(long, default_value_t = 300000)]
    per_source_cap: usize,
    /// 上游去重后的总池子上限，超过就不再并入（控制内存）
    #[arg(long, default_value_t = 1000000)]
    max_upstream: usize,
    /// 只测前 N 个候选（0 = 全部，调试用）
    #[arg(long, default_value_t = 0)]
    limit: usize,
    /// 代理从上游消失后仍继续跟踪的天数
    #[arg(long, default_value_t = 6)]
    grace_days: i64,
    /// 上游列表拉取并发（大列表吃带宽，别开太大）
    #[arg(long, default_value_t = 6)]
    source_concurrency: usize,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// 候选选择：优先「当前存活」和「历史存活过」的，剩余名额对新增地址等距采样，
/// 避免大量垃圾源把每次运行的时间预算吃光。
///
/// 上游到百万级时，这里不能再用 sort（每元素都要分配字符串）或复制 HashSet，
/// 直接一次分区即可，O(n)。
fn select_candidates(pool: Vec<Key>, state: &state::State, cap: usize) -> Vec<Key> {
    if pool.len() <= cap {
        return pool;
    }

    let mut live: Vec<Key> = Vec::new();
    let mut known: Vec<Key> = Vec::new();
    let mut fresh: Vec<Key> = Vec::new();

    for key in pool {
        match state.map.get(&key) {
            Some(rec) if rec.probe.as_ref().map(|p| p.alive).unwrap_or(false) => live.push(key),
            Some(rec) if rec.ok > 0 => known.push(key),
            _ => fresh.push(key),
        }
    }

    let mut selected: Vec<Key> = Vec::with_capacity(cap);
    for key in live.into_iter().chain(known) {
        if selected.len() >= cap {
            break;
        }
        selected.push(key);
    }

    let need = cap - selected.len();
    if fresh.len() <= need {
        selected.extend(fresh);
        return selected;
    }

    let step = fresh.len() as f64 / need as f64;
    for i in 0..need {
        selected.push(fresh[(i as f64 * step) as usize].clone());
    }
    selected
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let started = Instant::now();
    std::fs::create_dir_all(&args.out)?;

    let mut state = state::State::load(&args.state)?;
    eprintln!("state loaded: {} records", state.map.len());

    let egress = probe::direct_egress_ip().await;
    match &egress {
        Some(ip) => eprintln!("egress ip: {ip}"),
        None => eprintln!("egress ip: unknown"),
    }

    let cfgs = sources::load_config(&args.sources)?;
    eprintln!("fetching {} sources...", cfgs.len());
    let sources::FetchResult {
        proxies,
        countries,
        stats,
    } = sources::fetch_all(
        &cfgs,
        args.source_concurrency,
        args.per_source_cap,
        args.max_upstream,
    )
    .await;
    for stat in &stats {
        match &stat.error {
            Some(err) => eprintln!("  [fail] {:<26} {err}", stat.name),
            None => eprintln!("  [ok]   {:<26} {}", stat.name, stat.count),
        }
    }

    let now_ts = now();
    let grace = args.grace_days * 86_400;

    // 上游已经不再列出、但仍在宽限期内的老代理继续跟踪
    let extra: Vec<Key> = state
        .map
        .iter()
        .filter(|(key, rec)| now_ts - rec.last_seen <= grace && !proxies.contains(*key))
        .map(|(key, _)| key.clone())
        .collect();

    // 百万级上游时这里不能 clone：直接把集合搬进 Vec
    let upstream_total = proxies.len();
    let mut pool: Vec<Key> = Vec::with_capacity(upstream_total + extra.len());
    pool.extend(proxies);
    pool.extend(extra);

    let cap = if args.limit > 0 {
        args.limit
    } else {
        args.max_candidates
    };
    let candidates = select_candidates(pool, &state, cap);

    for key in &candidates {
        let rec = state.map.entry(key.clone()).or_insert_with(|| state::Record {
            first_seen: now_ts,
            last_seen: now_ts,
            ..Default::default()
        });
        if rec.country.is_none() {
            rec.country = countries.get(key).cloned();
        }
    }

    eprintln!(
        "upstream unique: {}, candidates: {} (cap {cap})",
        upstream_total,
        candidates.len()
    );

    let phase1 = Instant::now();
    let alive_tcp = probe::tcp_pass(
        &candidates,
        args.concurrency,
        Duration::from_millis(args.tcp_timeout_ms),
    )
    .await;
    eprintln!(
        "tcp alive: {} / {} ({:.1}s)",
        alive_tcp.len(),
        candidates.len(),
        phase1.elapsed().as_secs_f64()
    );

    let phase2 = Instant::now();
    let results = probe::full_pass(&alive_tcp, args.probe_concurrency, egress.as_deref()).await;
    let alive = results.iter().filter(|r| r.probe.alive).count();
    eprintln!(
        "full probe: {alive} alive / {} ({:.1}s)",
        results.len(),
        phase2.elapsed().as_secs_f64()
    );

    state.apply(&candidates, &results, now_ts);
    state.prune(now_ts, args.grace_days);
    state.save(&args.state)?;

    let rows = export::build_rows(&state, now_ts);
    let meta = export::Meta {
        generated: now(),
        duration_secs: started.elapsed().as_secs(),
        upstream_unique: upstream_total,
        candidates: candidates.len(),
        tcp_alive: alive_tcp.len(),
        alive: rows.len(),
        sites: probe::SITES
            .iter()
            .map(|site| export::SiteMeta {
                id: site.id.to_string(),
                region: match site.region {
                    probe::Region::Global => "global".to_string(),
                    probe::Region::Cn => "cn".to_string(),
                },
            })
            .collect(),
        sources: stats
            .iter()
            .map(|s| export::SourceMeta {
                name: s.name.clone(),
                url: s.url.clone(),
                count: s.count,
                error: s.error.clone(),
            })
            .collect(),
    };
    export::write_all(&args.out, &rows, &meta)?;

    eprintln!(
        "done: {} usable proxies, {} state records, {:.1}s total",
        rows.len(),
        state.map.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}