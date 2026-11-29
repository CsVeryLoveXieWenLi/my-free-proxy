# proxy-probe

全网免费 HTTP 代理的**定时探测 + 多维打分**项目：GitHub Actions 每 6 小时拉取一批开源代理列表，去重后探测存活、匿名等级、延时、内容真实性、HTTP/HTTPS 支持，产出 txt/csv/json/sqlite，并同步到 GitHub Pages 供筛选下载。

## 指标定义

| 指标 | 判定方式 |
| --- | --- |
| 存活 | TCP 握手成功，**且**至少一个 judge 返回了预期内容（连上但挂住的不算） |
| 内容真实性 | 通过代理请求固定内容的端点，逐字节/关键字比对。返回 204 的端点额外要求 body ≤ 1KB（防止被塞进广告页） |
| 延时 | 每个 judge 的完整请求耗时（含 TCP + TLS + 首字节 + body），取中位数 |
| HTTP | 明文 judge 通过（gstatic / apple / firefox） |
| HTTPS | 通过代理 `CONNECT` 建立 TLS 并拿到预期内容（gstatic-tls） |
| 匿名等级 | **只用明文 HTTP 判**：judge 回显收到的请求头，出现 `X-Forwarded-For`/`Via`/`Forwarded` 等即为 `anonymous`；若其中包含本机出口 IP 则为 `transparent`；完全没有代理痕迹为 `elite` |
| 存活率 | 本项目自己的历史：`成功次数 / 探测次数`，跨运行累积 |
| 存活天数 | 首次看到（first_seen）至今 |
| 评分 | `存活率×40 + 匿名×20 + 内容通过率×25 + 延时×15` |

**必须在明文 HTTP 上判匿名**：HTTPS 走 CONNECT，请求头是端到端加密的，代理加没加 `X-Forwarded-For` 根本不可见。用 HTTPS 测匿名等于没测。

## 产物

数据分支 `data`（每次运行 force-push 成**单个 commit**，不累积历史）：

| 文件 | 说明 |
| --- | --- |
| `proxies.txt` | 每行 `ip:port`，按评分排序 |
| `proxies.csv` | `ip,port,anon,country,http,https,latency_ms,sites_ok,uptime_pct,checks,first_seen,last_seen,exit_ip,score` |
| `proxies.json` | 同上字段的 JSON 数组 |
| `proxies.db` | SQLite，表 `proxies`，带 score/anon/https 索引 |
| `index.json` | 给网页用的列式索引（字段名 + 数组行），gzip 后很小 |
| `meta.json` | 本轮耗时、候选数、每个上游源的成功/失败与条数 |
| `state.jsonl` | 历史状态（存活率、首次出现时间），**不要手动改** |

直链示例：

```
https://raw.githubusercontent.com/<user>/<repo>/data/proxies.txt
https://cdn.jsdelivr.net/gh/<user>/<repo>@data/proxies.csv
```

## 本地运行

```bash
cargo build --release

# 全量（几万条候选，视网络 5~15 分钟）
./target/release/proxy-probe --out out --state out/state.jsonl

# 小样本调试
./target/release/proxy-probe --out out --state out/state.jsonl --limit 500 \
  --concurrency 300 --probe-concurrency 60
```

参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--concurrency` | 1500 | TCP 快筛并发 |
| `--probe-concurrency` | 400 | 完整探测并发 |
| `--tcp-timeout-ms` | 3000 | TCP 超时 |
| `--max-candidates` | 60000 | 单轮候选上限（超出则对新增地址等距采样） |
| `--per-source-cap` | 25000 | 单个源最多采纳条数 |
| `--grace-days` | 6 | 代理从上游消失后仍继续跟踪的天数 |
| `--limit` | 0 | 硬性限制候选数（调试用） |

本地看网页：

```bash
mkdir -p site/data
cp -r web/. site/
cp out/index.json out/meta.json site/data/
python -m http.server -d site 8080
```

## 部署到 GitHub

1. 建仓库并推上去（`target/`、`out/`、`data/` 已在 .gitignore）。
2. **Settings → Pages → Source 选 "GitHub Actions"**（不是 branch）。
3. **Settings → Actions → General → Workflow permissions** 选 "Read and write permissions"。
4. 手动跑一次 `scan` workflow（Actions → scan → Run workflow），确认 `data` 分支和 Pages 都出来了。
5. 之后 `cron: "23 */6 * * *"` 自动执行。想更频繁就改 cron（注意 Actions 免费额度与排队延迟）。

工作流分工：

- `scan.yml`：编译 → 拉源 → 探测 → 推 `data` 分支 → 部署 Pages。
- `pages.yml`：只改 `web/**` 时单独重新部署页面（仍用最近一次的数据）。

## 为什么是两阶段

上游几万个地址里 95% 以上是死的。先做 3 秒超时的 TCP 握手（1500 并发，几万条 1 分钟内跑完），只对存活者做完整的 HTTP/TLS/内容检查，能把总耗时从小时级压到分钟级。真正的瓶颈是文件描述符和出站连接速率，不是 CPU。

## 已知偏差（重要）

1. **出口 IP 是 Azure 数据中心段**。很多代理会拒绝数据中心 IP，Cloudflare 也可能弹质询页。所以"死"里有一部分是"对我们死"。想要更真实的样本，可以偶尔换 `windows-latest` 或自建 runner 交叉验证。
2. **匿名判定依赖公开回显端点**（httpbin.org，备用 echo.free.beeceptor.com）。httpbingo.org **不能用**：它前面挂着 fly.io 的边缘代理，会给每个请求注入 `Via` / `X-Forwarded-For`，拿它判匿名会把所有代理误判成 transparent。另外实测大量免费代理对非特定域名直接返回 403/409（它们只服务某个源站），所以能拿到回显的样本只有百分之几，其余记 `unknown` —— 这是数据源的性质，不是漏检。
3. **内容真实性只能发现"明显的"劫持**（返回了非预期页面/状态码、TLS 证书异常）。能正常返回但不老实的代理检测不出来。
4. 实测只有约 4% 的存活代理能通过 2 个以上 judge，其余只能通一个站点。这类"单站代理"在页面上用 `站点通过` 列可以筛掉。
5. 部分上游会附带"国家"（proxifly 的 data.json 直接带 ISO 代码），是白拿的提示信息，未经校验，覆盖不全。
6. 首次运行时所有代理的存活率都不足为信（只有一次采样），页面上会显示"新"，跑几轮后才有意义。

## 两个踩过的坑（改代码前先看）

1. **连接池复用**：reqwest 默认按目标地址（这里是代理地址）复用连接。免费代理经常发完一两个请求就断，复用到的死连接会让后续请求**全部**失败——表现是"每个代理都只通过 1 个 judge"。必须设 `pool_max_idle_per_host(0)`。
2. **204 端点不能单独算存活**：一个对任何请求都回 204 的 sink 也能"通过"。所以 `generate_204` 只用来取延时（`Proof::LatencyOnly`），存活必须由内容型 judge（apple/firefox 的正文，或 TLS 下的 204）证明。

## 免责声明

本项目的代理全部来自公开列表，仅做可用性测量与聚合。免费代理中相当一部分是被入侵主机或开放中继，**不要用它传输任何敏感信息**，也不要用于违反目标站点服务条款的用途。使用者自行承担风险。
