//! 跨运行持久化的历史状态：存活时长、累计成功次数都靠它。

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::probe::{Probe, ProbeResult};

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Record {
    pub first_seen: i64,
    pub last_seen: i64,
    #[serde(default)]
    pub checks: u32,
    #[serde(default)]
    pub ok: u32,
    #[serde(default)]
    pub streak: u32,
    /// 上游附带的归属地提示（不一定准确，仅用于筛选）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default)]
    pub probe: Option<Probe>,
}

#[derive(Serialize, Deserialize)]
struct StoredLine {
    k: String,
    #[serde(flatten)]
    rec: Record,
}

#[derive(Default)]
pub struct State {
    pub map: BTreeMap<(String, u16), Record>,
}

impl State {
    pub fn load(path: &str) -> Result<State> {
        let mut state = State::default();
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return Ok(state),
        };
        for line in BufReader::new(file).lines() {
            let line = line.context("read state line")?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(stored) = serde_json::from_str::<StoredLine>(&line) {
                if let Some((host, port)) = stored.k.rsplit_once(':') {
                    if let Ok(port) = port.parse::<u16>() {
                        state.map.insert((host.to_string(), port), stored.rec);
                    }
                }
            }
        }
        Ok(state)
    }

    pub fn save(&self, path: &str) -> Result<()> {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        let tmp = format!("{path}.tmp");
        {
            let mut file = std::fs::File::create(&tmp).with_context(|| format!("create {tmp}"))?;
            for ((host, port), rec) in self.map.iter() {
                let line = StoredLine {
                    k: format!("{host}:{port}"),
                    rec: rec.clone(),
                };
                serde_json::to_writer(&mut file, &line)?;
                file.write_all(b"\n")?;
            }
            file.flush()?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("rename {tmp} -> {path}"))?;
        Ok(())
    }

    /// 把本轮的探测结果写回状态。TCP 都没过的候选也要记一次失败，
    /// 否则“死掉的代理”会一直保留死亡前的 uptime。
    pub fn apply(&mut self, candidates: &[(String, u16)], results: &[ProbeResult], now: i64) {
        let mut by_key: HashMap<(&str, u16), &ProbeResult> = HashMap::new();
        for r in results {
            by_key.insert((r.ip.as_str(), r.port), r);
        }

        for key in candidates {
            let hit = by_key.get(&(key.0.as_str(), key.1)).copied();
            let rec = self
                .map
                .entry(key.clone())
                .or_insert_with(|| Record {
                    first_seen: now,
                    last_seen: now,
                    ..Default::default()
                });
            rec.checks += 1;
            match hit {
                Some(r) if r.probe.alive => {
                    rec.ok += 1;
                    rec.streak += 1;
                    rec.last_seen = now;
                    rec.probe = Some(r.probe.clone());
                }
                Some(r) => {
                    rec.streak = 0;
                    rec.probe = Some(r.probe.clone());
                }
                None => {
                    rec.streak = 0;
                    rec.probe = None;
                }
            }
        }
    }

    /// 丢掉太久没出现过的记录，避免状态文件无限膨胀。
    pub fn prune(&mut self, now: i64, grace_days: i64) {
        let cutoff = now - grace_days * 86_400;
        // 只保留“曾经活过”的记录：从没成功过的地址没有历史价值，
        // 留着只会让 state.jsonl 每一轮多出几万行（仓库和 checkout 都会变慢）。
        self.map.retain(|_, rec| rec.ok > 0 && rec.last_seen >= cutoff);
    }

}
