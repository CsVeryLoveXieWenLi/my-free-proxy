//! 跨运行持久化的历史状态：存活时长、累计成功次数都靠它。

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::Key;
use crate::probe::{Probe, ProbeResult, SITES};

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
    pub map: BTreeMap<Key, Record>,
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
            if let Ok(mut stored) = serde_json::from_str::<StoredLine>(&line) {
                // 站点集合变过（比如新增了 judge）时，旧记录里的站点结果对不上，
                // 直接丢掉探测详情、只保留历史计数，下一轮重新测。
                if let Some(probe) = &stored.rec.probe {
                    // 只比数量不够：站点改名/换序但数量不变时，旧结果会错配到新站点上。
                    let stale = probe.sites.len() != SITES.len()
                        || probe
                            .sites
                            .iter()
                            .zip(SITES.iter())
                            .any(|(site, judge)| site.site != judge.id);
                    if stale {
                        stored.rec.probe = None;
                    }
                }
                if let Some(key) = Key::parse(&stored.k) {
                    state.map.insert(key, stored.rec);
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
            for (key, rec) in self.map.iter() {
                let line = StoredLine {
                    k: key.wire(),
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
    /// 否则"死掉的代理"会一直保留死亡前的 uptime。
    pub fn apply(&mut self, candidates: &[Key], results: &[ProbeResult], now: i64) {
        let mut by_key: HashMap<&Key, &ProbeResult> = HashMap::new();
        for result in results {
            by_key.insert(&result.key, result);
        }

        for key in candidates {
            let hit = by_key.get(key).copied();
            let rec = self.map.entry(key.clone()).or_insert_with(|| Record {
                first_seen: now,
                last_seen: now,
                ..Default::default()
            });
            rec.checks += 1;
            match hit {
                Some(result) => {
                    let mut probe = result.probe.clone();
                    // ip-api / 回显端点经常偶发失败。一次没测到就把历史国家/匿名/出口 IP
                    // 全丢掉，会让"位置"列和评分每小时闪一次，所以缺失时沿用上一轮的值。
                    if let Some(prev) = rec.probe.take() {
                        Self::carry_over(&prev, &mut probe);
                    }
                    if probe.alive {
                        rec.ok += 1;
                        rec.streak += 1;
                        rec.last_seen = now;
                    } else {
                        rec.streak = 0;
                    }
                    rec.probe = Some(probe);
                }
                None => {
                    rec.streak = 0;
                    rec.probe = None;
                }
            }
        }
    }

    /// 新探测到的东西优先，缺的部分用上一轮补齐。
    fn carry_over(prev: &Probe, next: &mut Probe) {
        if next.geo.is_none() {
            next.geo = prev.geo.clone();
        }
        if next.anon == "unknown" && prev.anon != "unknown" {
            next.anon.clone_from(&prev.anon);
        }
        if next.exit_ip.is_none() {
            next.exit_ip.clone_from(&prev.exit_ip);
        }
        if next.leaks.is_empty() {
            next.leaks.clone_from(&prev.leaks);
        }
    }

    /// 只保留"曾经活过"的记录：从没成功过的地址没有历史价值，
    /// 留着只会让 state.jsonl 每轮多出几万行（仓库和 checkout 都会变慢）。
    pub fn prune(&mut self, now: i64, grace_days: i64) {
        let cutoff = now - grace_days * 86_400;
        self.map
            .retain(|_, rec| rec.ok > 0 && rec.last_seen >= cutoff);
    }
}
