//! 输出：txt / csv / json / sqlite + 给网页用的紧凑索引。

use std::io::Write;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Serialize;

use crate::model::Key;
use crate::probe::{SiteResult, SITES};
use crate::state::State;

#[derive(Serialize, Clone)]
pub struct Row {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub auth: Option<String>,
    pub anon: String,
    pub country: Option<String>,
    pub region: Option<String>,
    pub isp: Option<String>,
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
    /// 与 SITES 同序
    pub sites: Vec<SiteResult>,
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
    let total_sites = SITES.len().max(1) as f32;
    let mut rows: Vec<Row> = state
        .map
        .iter()
        .filter_map(|(key, rec)| {
            let probe = rec.probe.as_ref()?;
            if !probe.alive {
                return None;
            }
            let uptime = if rec.checks == 0 {
                0.0
            } else {
                rec.ok as f32 / rec.checks as f32
            };
            let sites_ok = probe.sites_ok();
            let ms = probe.median_latency();
            let score = (uptime * 35.0
                + anon_weight(&probe.anon) * 15.0
                + (sites_ok as f32 / total_sites) * 30.0
                + latency_weight(ms) * 20.0)
                .round() as u32;

            Some(Row {
                ip: key.ip.clone(),
                port: key.port,
                protocol: key.protocol.clone(),
                auth: key.auth.clone(),
                anon: probe.anon.clone(),
                country: probe.geo.as_ref().and_then(|g| g.country.clone()),
                region: probe.geo.as_ref().and_then(|g| g.region.clone()),
                isp: probe.geo.as_ref().and_then(|g| g.isp.clone()),
                http: probe.http_ok,
                https: probe.https_ok,
                latency_ms: ms,
                sites_ok,
                uptime,
                checks: rec.checks,
                first_seen: rec.first_seen,
                last_seen: rec.last_seen,
                exit_ip: probe.exit_ip.clone(),
                score,
                sites: probe.sites.clone(),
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
    pub sites: Vec<SiteMeta>,
    pub sources: Vec<SourceMeta>,
}

#[derive(Serialize, Clone)]
pub struct SiteMeta {
    pub id: String,
    pub region: String,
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

fn txt_line(row: &Row) -> String {
    Key {
        ip: row.ip.clone(),
        port: row.port,
        protocol: row.protocol.clone(),
        auth: row.auth.clone(),
    }
    .txt_line()
}

fn write_txt(path: &str, rows: &[Row]) -> Result<()> {
    let mut file = std::fs::File::create(path)?;
    for row in rows {
        writeln!(file, "{}", txt_line(row))?;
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
    let mut header = String::from(
        "ip,port,protocol,auth,anon,country,region,isp,http,https,latency_ms,sites_ok,uptime_pct,checks,first_seen,last_seen,exit_ip,score",
    );
    for site in SITES {
        header.push_str(&format!(",ok_{0},ms_{0}", site.id));
    }
    writeln!(file, "{header}")?;

    for row in rows {
        let mut cols: Vec<String> = vec![
            row.ip.clone(),
            row.port.to_string(),
            row.protocol.clone(),
            csv_escape(row.auth.as_deref().unwrap_or("")),
            row.anon.clone(),
            csv_escape(row.country.as_deref().unwrap_or("")),
            csv_escape(row.region.as_deref().unwrap_or("")),
            csv_escape(row.isp.as_deref().unwrap_or("")),
            (row.http as u8).to_string(),
            (row.https as u8).to_string(),
            row.latency_ms.to_string(),
            row.sites_ok.to_string(),
            format!("{:.2}", row.uptime * 100.0),
            row.checks.to_string(),
            row.first_seen.to_string(),
            row.last_seen.to_string(),
            csv_escape(row.exit_ip.as_deref().unwrap_or("")),
            row.score.to_string(),
        ];
        let mut line = cols.join(",");
        cols.clear();

        for site in &row.sites {
            line.push_str(&format!(",{},{}", site.ok as u8, site.ms));
        }
        writeln!(file, "{line}")?;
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
            protocol    TEXT    NOT NULL,
            auth        TEXT    NOT NULL DEFAULT '',
            anon        TEXT    NOT NULL,
            country     TEXT,
            region      TEXT,
            isp         TEXT,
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
            PRIMARY KEY (ip, port, protocol, auth)
        );
        CREATE INDEX idx_score    ON proxies(score DESC);
        CREATE INDEX idx_anon     ON proxies(anon);
        CREATE INDEX idx_https    ON proxies(https);
        CREATE INDEX idx_protocol ON proxies(protocol);

        CREATE TABLE site_results (
            ip       TEXT    NOT NULL,
            port     INTEGER NOT NULL,
            protocol TEXT    NOT NULL,
            auth     TEXT    NOT NULL DEFAULT '',
            site     TEXT    NOT NULL,
            ok       INTEGER NOT NULL,
            ms       INTEGER NOT NULL,
            PRIMARY KEY (ip, port, protocol, auth, site)
        );
        CREATE INDEX idx_site ON site_results(site, ok);",
    )?;

    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO proxies
             (ip, port, protocol, auth, anon, country, region, isp, http, https, latency_ms, sites_ok, uptime, checks, first_seen, last_seen, exit_ip, score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        for row in rows {
            stmt.execute(params![
                row.ip,
                row.port,
                row.protocol,
                row.auth.as_deref().unwrap_or(""),
                row.anon,
                row.country.as_deref().unwrap_or(""),
                row.region.as_deref().unwrap_or(""),
                row.isp.as_deref().unwrap_or(""),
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
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO site_results (ip, port, protocol, auth, site, ok, ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for row in rows {
            for site in &row.sites {
                stmt.execute(params![
                    row.ip,
                    row.port,
                    row.protocol,
                    row.auth.as_deref().unwrap_or(""),
                    site.site,
                    site.ok,
                    site.ms
                ])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// 给 GitHub Pages 用的列式索引：字段名一次，之后全是数组。
/// 站点结果压成两个字符串列：位掩码 "1101000" 和逗号分隔的毫秒数。
fn write_index(path: &str, rows: &[Row], meta: &Meta) -> Result<()> {
    let fields = [
        "ip", "port", "protocol", "auth", "anon", "cc", "region", "isp", "http", "https", "ms",
        "sites", "uptime", "checks", "age", "exit", "score", "okmask", "sms",
    ];
    let now = meta.generated;
    let data: Vec<Vec<serde_json::Value>> = rows
        .iter()
        .map(|row| {
            let okmask: String = row
                .sites
                .iter()
                .map(|s| if s.ok { '1' } else { '0' })
                .collect();
            let sms: String = row
                .sites
                .iter()
                .map(|s| s.ms.to_string())
                .collect::<Vec<_>>()
                .join(",");
            vec![
                serde_json::Value::String(row.ip.clone()),
                serde_json::json!(row.port),
                serde_json::Value::String(row.protocol.clone()),
                serde_json::Value::String(row.auth.clone().unwrap_or_default()),
                serde_json::Value::String(row.anon.clone()),
                serde_json::Value::String(row.country.clone().unwrap_or_default()),
                serde_json::Value::String(row.region.clone().unwrap_or_default()),
                serde_json::Value::String(row.isp.clone().unwrap_or_default()),
                serde_json::json!(row.http as u8),
                serde_json::json!(row.https as u8),
                serde_json::json!(row.latency_ms),
                serde_json::json!(row.sites_ok),
                serde_json::json!((row.uptime * 100.0).round() as u32),
                serde_json::json!(row.checks),
                serde_json::json!(((now - row.first_seen).max(0) / 86_400) as u32),
                serde_json::Value::String(row.exit_ip.clone().unwrap_or_default()),
                serde_json::json!(row.score),
                serde_json::Value::String(okmask),
                serde_json::Value::String(sms),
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
        "sites": meta.sites,
        "fields": fields,
        "rows": data,
    });
    write_file(path, &serde_json::to_vec(&payload)?)
}