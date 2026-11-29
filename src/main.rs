/// FNV-1a：把地址和种子混成一个稳定的排序键，用来做「每轮不同」的随机采样。
fn sample_rank(key: &Key, seed: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for byte in key.ip.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash ^= key.port as u64;
    hash = hash.wrapping_mul(0x100_0000_01b3);
    for byte in key.protocol.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

/// 候选选择：优先「当前存活」和「历史存活过」的，剩余名额从新增地址里**随机**取，
/// 避免每轮都抽到同一批长尾（等距采样在排序固定的集合上等于每轮抽同一片）。
fn select_candidates(pool: Vec<Key>, state: &state::State, cap: usize, seed: u64) -> Vec<Key> {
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

    let need = cap.saturating_sub(selected.len());
    if fresh.len() <= need {
        selected.extend(fresh);
        return selected;
    }

    eprintln!(
        "sampling: {} fresh in pool, taking {} (seed {})",
        fresh.len(),
        need,
        seed
    );

    let mut ranked: Vec<(u64, Key)> = fresh
        .into_iter()
        .map(|key| (sample_rank(&key, seed), key))
        .collect();
    ranked.sort_unstable_by_key(|(rank, _)| *rank);
    selected.extend(ranked.into_iter().take(need).map(|(_, key)| key));
    selected
}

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
    #[arg(long, default_value_t = 240000)]
    max_candidates: usize,
    /// 单个上游源最多采纳多少条（几 MB 的大列表动辄 20 万行）
    #[arg(long, default_value_t = 300000)]
    per_source_cap: usize,
    /// 上游去重后的总池子上限，超过就不再并入（控制内存）
    #[arg(long, default_value_t = 1000000)]
    max_upstream: usize,
    /// 随机采样种子，默认取当前小时（同一小时内结果可复现）
    #[arg(long, default_value_t = 0)]
    sample_seed: u64,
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
    let seed = if args.sample_seed > 0 {
        args.sample_seed
    } else {
        (now_ts / 3600) as u64
    };
    let candidates = select_candidates(pool, &state, cap, seed);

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

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: usize) -> Vec<Key> {
        (0..n)
            .map(|i| {
                Key::new(
                    format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256),
                    8080,
                    "http",
                    None,
                )
            })
            .collect()
    }

    #[test]
    fn sampling_changes_with_seed() {
        let state = crate::state::State::default();
        let a = select_candidates(pool(1000), &state, 100, 1);
        let b = select_candidates(pool(1000), &state, 100, 2);
        assert_eq!(a.len(), 100);
        // 独立均匀采样时理论重叠 = 100*100/1000 = 10；只要远小于 100 就说明不是同一片
        let overlap = a.iter().filter(|k| b.contains(k)).count();
        assert!(overlap < 40, "两个种子的重叠太多: {overlap}");
    }

    #[test]
    fn sampling_is_deterministic_for_same_seed() {
        let state = crate::state::State::default();
        let a = select_candidates(pool(500), &state, 50, 7);
        let b = select_candidates(pool(500), &state, 50, 7);
        let wa: Vec<String> = a.iter().map(|k| k.wire()).collect();
        let wb: Vec<String> = b.iter().map(|k| k.wire()).collect();
        assert_eq!(wa, wb);
    }
}
