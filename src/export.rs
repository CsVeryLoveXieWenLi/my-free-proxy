//! 输出：txt / csv / json / sqlite + 给网页用的紧凑索引。

use std::io::Write;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Serialize;

use crate::state::State;

#[derive(Serialize, Clone)]
pub struct Row {
    pub ip: String,
    pub port: u16,
    pub anon: String,
    pub country: Option<String>,
    pub http: bool,
    pub https: bool,
    pub latency_ms: u32,
    pub sites_ok: u32,
    pub uptime: f32,
    pub checks: u32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub exit_ip: Option<String>,
    pub score: u32,
}

fn anon_weight(anon: &str) -> f32 {
    match anon {
        "elite" => 1.0,
        "anonymous" => 0.7,
        "transparent" => 0.3,
        _ => 0.3,
    }
}

fn latency_weight(ms: u32) -> f32 {
    if ms == 0 {
        return 0.0;
    }
    (1.0 - (ms as f32 / 3000.0)).clamp(0.0, 1.0)
}

pub fn build_rows(state: &State, _now: i64) -> Vec<Row> {
    let total_judges = crate::probe::JUDGES.len().max(1) as f32;
    let mut rows: Vec<Row> = state
        .map
        .iter()
        .filter_map(|((ip, port), rec)| {
            let probe = rec.probe.as_ref()?;
            if !probe.alive {
                return None;
            }
            let uptime = if rec.checks == 0 {
                0.0
            } else {
                rec.ok as f32 / rec.checks as f32
            };
            let content_ratio = probe.content_ok as f32 / total_judges;
            let ms = probe.median_latency();
            let score = (uptime * 40.0
                + anon_weight(&probe.anon) * 20.0
                + content_ratio * 25.0
                + latency_weight(ms) * 15.0)
                .round() as u32;

            Some(Row {
                ip: ip.clone(),
                port: *port,
                anon: probe.anon.clone(),
                country: rec.country.clone(),
                http: probe.http_ok,
                https: probe.https_ok,
                latency_ms: ms,
                sites_ok: probe.content_ok,
                uptime,
                checks: rec.checks,
                first_seen: rec.first_seen,
                last_seen: rec.last_seen,
                exit_ip: probe.exit_ip.clone(),
                score,
            })
        })
        .collect();

    rows.sort_by(|a, b| b.score.cmp(&a.score).then(a.latency_ms.cmp(&b.latency_ms)));
    rows
}

#[derive(Serialize)]
pub struct Meta {
    pub generated: i64,
    pub duration_secs: u64,
    pub upstream_unique: usize,
    pub candidates: usize,
    pub tcp_alive: usize,
    pub alive: usize,
    pub sources: Vec<SourceMeta>,
}

#[derive(Serialize)]
pub struct SourceMeta {
    pub name: String,
    pub url: String,
    pub count: usize,
    pub error: Option<String>,
}

pub fn write_all(out_dir: &str, rows: &[Row], meta: &Meta) -> Result<()> {
    std::fs::create_dir_all(out_dir).with_context(|| format!("create {out_dir}"))?;
    let p = |name: &str| format!("{out_dir}/{name}");

    write_txt(&p("proxies.txt"), rows)?;
    write_csv(&p("proxies.csv"), rows)?;
    write_json(&p("proxies.json"), rows)?;
    write_db(&p("proxies.db"), rows)?;
    write_index(&p("index.json"), rows, meta)?;
    write_file(&p("meta.json"), &serde_json::to_vec_pretty(meta)?)?;
    Ok(())
}

fn write_file(path: &str, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("write {path}"))
}

fn write_txt(path: &str, rows: &[Row]) -> Result<()> {
    let mut file = std::fs::File::create(path)?;
    for row in rows {
        writeln!(file, "{}:{}", row.ip, row.port)?;
    }
    Ok(())
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn write_csv(path: &str, rows: &[Row]) -> Result<()> {
    let mut file = std::fs::File::create(path)?;
    writeln!(
        file,
        "ip,port,anon,country,http,https,latency_ms,sites_ok,uptime_pct,checks,first_seen,last_seen,exit_ip,score"
    )?;
    for row in rows {
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{:.2},{},{},{},{},{}",
            row.ip,
            row.port,
            row.anon,
            csv_escape(row.country.as_deref().unwrap_or("")),
            row.http as u8,
            row.https as u8,
            row.latency_ms,
            row.sites_ok,
            row.uptime * 100.0,
            row.checks,
            row.first_seen,
            row.last_seen,
            csv_escape(row.exit_ip.as_deref().unwrap_or("")),
            row.score
        )?;
    }
    Ok(())
}

fn write_json(path: &str, rows: &[Row]) -> Result<()> {
    write_file(path, &serde_json::to_vec(rows)?)
}

fn write_db(path: &str, rows: &[Row]) -> Result<()> {
    if std::path::Path::new(path).exists() {
        std::fs::remove_file(path).ok();
    }
    let conn = Connection::open(path).with_context(|| format!("open {path}"))?;
    conn.execute_batch(
        "CREATE TABLE proxies (
            ip          TEXT    NOT NULL,
            port        INTEGER NOT NULL,
            anon        TEXT    NOT NULL,
            country     TEXT,
            http        INTEGER NOT NULL,
            https       INTEGER NOT NULL,
            latency_ms  INTEGER NOT NULL,
            sites_ok    INTEGER NOT NULL,
            uptime      REAL    NOT NULL,
            checks      INTEGER NOT NULL,
            first_seen  INTEGER NOT NULL,
            last_seen   INTEGER NOT NULL,
            exit_ip     TEXT,
            score       INTEGER NOT NULL,
            PRIMARY KEY (ip, port)
        );
        CREATE INDEX idx_score ON proxies(score DESC);
        CREATE INDEX idx_anon  ON proxies(anon);
        CREATE INDEX idx_https ON proxies(https);",
    )?;

    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO proxies
             (ip, port, anon, country, http, https, latency_ms, sites_ok, uptime, checks, first_seen, last_seen, exit_ip, score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )?;
        for row in rows {
            stmt.execute(params![
                row.ip,
                row.port,
                row.anon,
                row.country.as_deref().unwrap_or(""),
                row.http,
                row.https,
                row.latency_ms,
                row.sites_ok,
                row.uptime,
                row.checks,
                row.first_seen,
                row.last_seen,
                row.exit_ip.as_deref().unwrap_or(""),
                row.score
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// 给 GitHub Pages 用的列式索引：字段名一次，之后全是数组，gzip 后体积很小。
fn write_index(path: &str, rows: &[Row], meta: &Meta) -> Result<()> {
    let fields = [
        "ip", "port", "anon", "cc", "http", "https", "ms", "sites", "uptime", "checks", "age",
        "exit", "score",
    ];
    let now = meta.generated;
    let data: Vec<Vec<serde_json::Value>> = rows
        .iter()
        .map(|row| {
            vec![
                serde_json::Value::String(row.ip.clone()),
                serde_json::json!(row.port),
                serde_json::Value::String(row.anon.clone()),
                serde_json::Value::String(row.country.clone().unwrap_or_default()),
                serde_json::json!(row.http as u8),
                serde_json::json!(row.https as u8),
                serde_json::json!(row.latency_ms),
                serde_json::json!(row.sites_ok),
                serde_json::json!((row.uptime * 100.0).round() as u32),
                serde_json::json!(row.checks),
                serde_json::json!(((now - row.first_seen).max(0) / 86_400) as u32),
                serde_json::Value::String(row.exit_ip.clone().unwrap_or_default()),
                serde_json::json!(row.score),
            ]
        })
        .collect();

    let payload = serde_json::json!({
        "generated": now,
        "count": rows.len(),
        "candidates": meta.candidates,
        "tcp_alive": meta.tcp_alive,
        "upstream_unique": meta.upstream_unique,
        "duration_secs": meta.duration_secs,
        "fields": fields,
        "rows": data,
    });
    write_file(path, &serde_json::to_vec(&payload)?)
}
