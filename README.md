# proxy-probe

[![scan](https://github.com/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml/badge.svg?branch=master)](https://github.com/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml)
[![proxies](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FCsVeryLoveXieWenLi%2Fmy-free-proxy%2Fdata%2Findex.json&query=%24.count&label=proxies&suffix=%20alive&color=58a6ff&cacheSeconds=1800)](https://csverylovexiewenli.github.io/my-free-proxy/)
[![online](https://img.shields.io/badge/site-online-3fb950)](https://csverylovexiewenli.github.io/my-free-proxy/)
[![data](https://img.shields.io/badge/raw-txt%20%7C%20csv%20%7C%20json%20%7C%20db-6b7280)](https://github.com/CsVeryLoveXieWenLi/my-free-proxy/tree/data)

**在线筛选页：<https://csverylovexiewenli.github.io/my-free-proxy/>** · 数据直链：`https://raw.githubusercontent.com/CsVeryLoveXieWenLi/my-free-proxy/data/proxies.txt`

全网免费代理的**定时探测 + 多维打分**项目：GitHub Actions 由 Upstash QStash 每小时触发，拉取 107 个开源列表（HTTP / SOCKS4 / SOCKS4A / SOCKS5 / SOCKS5H，含带认证的条目），去重后逐个探测**每个站点**的连通性和延时，产出 txt/csv/json/sqlite，并同步到 GitHub Pages 供按站点组合筛选。

## 支持范围

| 维度 | 内容 |
| --- | --- |
| 代理协议 | `http`、`socks4`、`socks4a`、`socks5`、`socks5h`（自动从 `scheme://` 或源配置识别；同一 ip:port 不同协议算两条记录） |
| 认证 | `user:pass@ip:port`，探测时带上，产物里保留 |
| 探测站点 | `gstatic` `apple` `firefox` `gstatic-tls`（全球）· `miui` `hicloud` `vivo` `baidu` `baidu-tls` `sina` `sina-tls`（中国大陆） |
| 每站点指标 | 是否连通（严格内容校验）+ 该站点延时（ms）；大陆 7 个测速点，可单独按「能访问国内站点」筛选 |
| 地理/归属 | 国家（ISO 代码）、地区、运营商（来源）、出口 IP——由代理**自身**访问 ip-api 获取 |
| 聚合指标 | 存活、HTTP 可用、HTTPS 可用、匿名等级、跨运行存活率、存活天数、综合评分 |

注意：`http` / `https` 两列的含义是「这个代理想访问 **http 站点** / **https 站点** 是否可行」，与代理本身是 HTTP 还是 SOCKS 协议无关。SOCKS 代理同样测这两列。

## 上游配置（sources.toml）

每行按这个顺序解析：

1. **行内带 scheme**（`http://` / `socks4://` / `socks4a://` / `socks5://` / `socks5h://`）→ 以行内协议为准。所以 `monosans/all.txt`、`proxifly/all/data.txt` 这种混合列表**什么都不用配**，直接丢进去。
2. **纯 `ip:port`**（或 `user:pass@ip:port`）→ 用该条目 `protocol` 字段的值作为默认协议，不写就是 `http`。
3. **认证**：`user:pass@ip:port`，会自动带到探测请求和所有产物。

```toml
# 纯 ip:port 的 socks5 列表 → 必须声明默认协议
[[source]]
name = "TheSpeedX/socks5"
url  = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"
protocol = "socks5"

# 混合列表 → 不用声明，行内 scheme 会覆盖
[[source]]
name = "monosans/all-mixed"
url  = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt"
```

## 指标定义

| 指标 | 判定方式 |
| --- | --- |
| 存活 | TCP 握手成功，**且**至少一个内容型站点严格通过 |
| 内容真实性 | 逐字节/前缀比对固定内容（见下方「严格匹配」）；204 端点要求状态码正确**且 body 为空** |
| HTTP | `apple` / `firefox` / `baidu` / `sina` 任一通过（明文 HTTP 内容正确） |
| HTTPS | `gstatic-tls` / `baidu-tls` / `sina-tls` 通过（HTTP 代理走 CONNECT + TLS 验链） |
| 匿名等级 | **只用明文 HTTP 判**：judge 回显请求头，出现 `X-Forwarded-For`/`Via`/`Forwarded` 等即 `anonymous`；其中含本机出口 IP 则 `transparent`；无痕迹 `elite`；拿不到回显记 `unknown` |
| 存活率 | 本项目历史：`成功次数 / 探测次数`，跨运行累积 |
| 连续存活 | 连续多轮都存活的轮数（`streak`），比"记录天数"更能反映稳定性 |
| 综合评分 | `平滑存活率×35 + 匿名×15 + 站点通过率×30 + 延时×20`。平滑存活率 = `(ok+1)/(checks+2)`，避免新代理只测一次就满分；延时按对数归一（50ms→1、6s→0），因为免费代理中位数接近 2s，线性权重到 3s 就全归零；匿名 `unknown` 给 0.5 中性分（测不到不等于差） |

**严格匹配**是这里最容易被做错的地方。`firefox` 端点必须 `trim() == "success"`，`apple` 必须整页前缀相符，`baidu` 必须以 `User-agent: Baiduspider` 开头。用 `contains("success")` 这种宽松判断，会把 Cloudflare 边缘节点返回的 409 错误页（里面恰好有 successfully）全部误判成可用代理——实测 901 个 TCP 存活里有 224 个是这种假货。

## 产物

数据分支 `data`（每次运行 force-push 成**单个 commit**，不累积历史）：

| 文件 | 说明 |
| --- | --- |
| `proxies.txt` | 每行一个：http 无认证为 `ip:port`，socks 为 `socks5://ip:port`，带认证为 `scheme://user:pass@ip:port` |
| `proxies.csv` | 基础列（含 `protocol`、`auth`、`country`、`region`、`city`、`isp`、`asn`、`streak`、`tls_ok`、`mitm`）+ 每站点两列 `ok_<site>`、`ms_<site>`；带 UTF-8 BOM，Excel 直接打开不乱码 |
| `proxies.json` | 同上，`sites` 为对象数组 |
| `proxies.db` | SQLite：`proxies` 表 + `site_results(ip,port,protocol,auth,site,ok,ms)` 表 |
| `index.json` | 给网页用的列式索引（`fields` 里明确列出列名，前端按它映射），站点结果压成 `okmask`（如 `11010001101`）和 `sms` |
| `meta.json` | 本轮耗时、候选数、站点表、每个上游源的成功/失败与条数 |
| `state.jsonl` | 历史状态（键为 `user:pass@ip:port:protocol`），**不要手动改** |

CSV 表头：

```
ip,port,protocol,auth,anon,country,region,city,isp,asn,http,https,latency_ms,sites_ok,uptime_pct,checks,streak,tls_ok,mitm,first_seen,last_seen,exit_ip,score,ok_gstatic,ms_gstatic,...,ok_sina-tls,ms_sina-tls
```

`index.json` 的 `fields` 顺序：

```
ip,port,protocol,auth,anon,cc,region,city,isp,asn,http,https,ms,sites,uptime,checks,age,streak,tls,mitm,exit,score,okmask,sms
```

SQL 示例（同时能访问百度和 gstatic，且两者都 < 800ms）：

```sql
SELECT p.* FROM proxies p
  JOIN site_results a ON a.ip=p.ip AND a.port=p.port AND a.protocol=p.protocol
   AND a.auth=p.auth AND a.site='baidu' AND a.ok=1 AND a.ms<800
  JOIN site_results b ON b.ip=p.ip AND b.port=p.port AND b.protocol=p.protocol
   AND b.auth=p.auth AND b.site='gstatic' AND b.ok=1 AND b.ms<800
ORDER BY p.score DESC;
```

直链：

```
https://raw.githubusercontent.com/<user>/<repo>/data/proxies.txt
https://cdn.jsdelivr.net/gh/<user>/<repo>@data/proxies.csv
```

## 网页

控制台风格的三栏结构：顶部概览 → 工具栏 → 「列表 + 详情」。**不依赖外部字体/CDN**（System UI 字体栈，无 Google Fonts 请求），单文件、无构建步骤。

| 区域 | 内容 |
| --- | --- |
| 概览 | 左：大号可用数 + 候选/TCP 存活/上游/耗时；中：协议分布分段条 + 可点击图例；右：4 个快捷指标卡（大陆可达 / 高匿 / 双栈 / 多站点），**点卡片即应用预设**（预设与卡片同口径） |
| 工具栏 | 搜索（`/` 快捷聚焦）、匿名、国家、「筛选」弹层、预设分段、排序；多协议时第二行出现协议 chip |
| 筛选弹层 | 延时、存活率、天数、站点数、双栈，以及 11 个站点的「必须连通 + 延时上限」矩阵；点外部或 `Esc` 关闭 |
| 表格 | 代理 / 位置(国家+地区+运营商，没拿到地理信息时回退到出口 IP) / 匿名 / 能力(H+S，可疑 TLS 加 M 标) / 延迟 / 站点(11 格点阵 + x/11) / 存活率 / 评分(环形+数字) |
| 详情 | 未选中时显示**当前筛选的概览**（可用数、各站点通过数、Top 6、扫描信息）；点任意一行切换为：完整地址、复制 / cURL、国家/地区/城市/运营商/ASN/出口、TLS/MITM 标记、按「全球 / 中国大陆」分组的延时条（√ 比例）、存活率/连续存活 |

- **整屏布局**：页面本身不滚动，只有列表内部滚动；详情面板独立滚动。
- **虚拟滚动**：只渲染可视区的行，1200 行实测滚动窗口正确跟随，排序 ~150ms。
- **宽/窄自适应**：>1180px 详情面板常驻右侧；更窄时点行从右侧滑出，带模糊遮罩，`Esc` 关闭。
- **移动端**（<900px）：顶部一条「可用数 + 数据年龄 + 重置/概览」摘要；概览改成可展开浮层，不再占用列表高度；工具栏三行（搜索/筛选、匿名/国家/排序、预设）；表格变卡片列表（地址 / 匿名 / 位置 / 点阵 / 前 4 个站点 chip），375×667 首屏可见 3~4 张卡片。
- **亮/暗主题**：首帧前由内联脚本应用（不再闪一下深色），浅色主题写进 URL（`?theme=light`）方便分享；数据加载失败时主题按钮仍然可用。
- **数据年龄**：`live` 徽章按 `generated` 变色（>90 分钟黄、>6 小时红），不再把旧数据当实时。
- **可分享的链接**：筛选条件写进 URL；`?sel=ip:port:proto[#auth]` 会按虚拟滚动索引定位并滚动到可视区。
- **键盘**：`/` 聚焦搜索，↑/↓ 移动选中行（自动滚到可视区），Esc 关闭浮层/详情；行带 `role/aria-selected`。
- **导出**：复制 / TXT / CSV / JSON 按当前筛选结果生成；CSV 带 UTF-8 BOM、文件名带时间戳，JSON 不再重复 `sites` 字段。
- **容错**：meta 字段缺失时显示「—」而不是报错；`data/index.json` 拉取失败时给出原因 + 重试按钮。

## 本地运行

```bash
cargo build --release
cargo test --release          # 解析器单测

# 全量（默认 24 万候选，约 15~20 分钟）
./target/release/proxy-probe --out out --state out/state.jsonl

# 小样本调试
./target/release/proxy-probe --out out --state out/state.jsonl --limit 500 \
  --concurrency 300 --probe-concurrency 60

# 只验证上游 + 采样（不探测、不写产物），加源时先跑这个
./target/release/proxy-probe --dry-run --sources sources.toml
```

日志现在带 `[  123.4s]` 前缀，TCP / 完整探测每 5000 / 1000 条打一行进度和 ETA。

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--concurrency` | 1500 | TCP 快筛并发 |
| `--source-concurrency` | 6 | 上游列表拉取并发（几 MB 的大列表吃带宽，别开太大；失败会退避重试两次） |
| `--probe-concurrency` | 500 | 完整探测并发（每站点并发 3 条） |
| `--tcp-timeout-ms` | 3000 | TCP 超时 |
| `--max-candidates` | 240000 | 单轮候选上限（超出则对新增地址做带种子的随机采样） |
| `--per-source-cap` | 400000 | 单个源最多采纳条数（rix4uni 单文件约 30.7 万行） |
| `--max-upstream` | 1000000 | 上游去重后的池子上限（控制内存；到顶后停止并入） |
| `--sample-seed` | 0 | 采样种子，0 = 取当前小时；同一小时内结果可复现 |
| `--grace-days` | 6 | 代理从上游消失后仍继续跟踪的天数 |
| `--limit` | 0 | 硬性限制候选数（调试用） |
| `--dry-run` | false | 只拉上游、选候选并打印统计，不探测也不写产物 |

本地看网页：

```bash
mkdir -p site/data
cp -r web/. site/
cp out/index.json out/meta.json site/data/
python -m http.server -d site 8080
```

## 部署到 GitHub

1. 建仓库并推送（`target/`、`out*/`、`data/` 已在 .gitignore）。
2. **Settings → Pages → Source 选「GitHub Actions」**（不是 branch）。
3. **Settings → Actions → General → Workflow permissions 选「Read and write permissions」**。
4. 手动跑一次 `scan`（Actions → scan → Run workflow），确认 `data` 分支和 Pages 都出来了。
5. 定时触发用外部定时器（QStash / Cloudflare Cron / 任意常开机器），见 [infra/cron/README.md](infra/cron/README.md)。GitHub 自带的 `schedule` 是 best-effort，实测会丢任务，已移除。

## 候选采样（为什么不是全测）

几十万上游不可能每轮全测——24 万候选约 15~20 分钟，64 万要 40 分钟以上。所以每轮只取 `--max-candidates` 个：

- **当前存活 + 历史存活过** 的代理：每轮必测（稳定收益）；
- 其余新增地址：按 `--sample-seed`（默认当前小时）哈希排序后取前 N 个，**每轮抽到的是不同子集**。

> 早先版本用的是「排序后等距取」，而集合本身是按 ip:port 排好序的，等于**每小时都在测同一批 6 万个**，
> 剩下 57 万永远轮不到。现在换成带种子的哈希排序，24 万/轮 × 约 3 轮能覆盖完整池子。

## 加源 / 校验源（不用编译）

改 `sources.toml` 不需要重新编译，用这个脚本 1~2 分钟就能验证「能不能拉到 + 能不能解析」：

```bash
node scripts/check-sources.mjs                 # 直连
node scripts/check-sources.mjs --proxy socks5h://127.0.0.1:10808   # 走本地代理
node scripts/check-sources.mjs --concurrency 8 --timeout 90
```

输出每个源的 HTTP 状态、字节数、解析数、**新增数**（去掉已被前面源覆盖的），最后汇总去重总量和协议分布。

「新增」列很关键：fyvri / MADEVAL 这种大源能贡献十几万，而新加的小源往往只有个位数——说明池子已经覆盖到了。

脚本还会对两种可疑来源告警：

- 单源新增 > 15 万（体量异常）；
- 端口分布过于均匀（最大端口占比 < 12%）——真实代理列表会集中在 8080/3128/1080，均匀分布基本是随机生成的假数据。

> 踩过的坑：`mishakorzik/Free-Proxy` 的 `proxy.txt` 有 20MB / 100 万行，看着像大鱼，
> 实际是均匀随机的 IP:port（220 个 /8 各约 4k 条、端口也几乎均分），解析出 86 万个"公网地址"却没一个是真代理。
> 加进来会把 24 万/轮的采样预算全吃掉。
解析规则和 Rust 端完全一致（scheme → 协议、`user:pass@`、`#片段`、公网地址过滤）。

推 `sources.toml` 时 `.github/workflows/sources-check.yml` 也会自动跑一遍同样的检查（已加 `pipefail`，脚本非 0 退出会真的让 CI 失败）。

### 2026-12 加源实测：池子已经饱和

这轮把能找的公开列表基本都试了，结论很明确：**免费代理池高度同质，去重上限约 64 万**。

| 新源（2026-12 实测） | 解析条数 | 相对原 96 源的新增 |
| --- | --- | --- |
| Sevenworks/http | 162,646 | **0** |
| SoliSpirit/http | 144,302 | **11** |
| Sevenworks/socks5 | 132,143 | **0** |
| SoliSpirit/socks5 | 127,896 | **19** |
| r00tee/https | 5,019 | 0 |
| MADEVAL/https | 67,069 | 1,379 |
| adasd223/socks5 | 500 | 260 |

16 万行的大列表一条新地址都贡献不出来——它们和 fyvri / MADEVAL / rix4uni / MuRongPIG 是同一批扫描结果的不同镜像。所以这次只合并了**确有新增、且体积合理**的 12 个源（openproxylist、proxy-list.download、MADEVAL/https、adasd223、zloi-user/https、ALIILAPRO/socks4），没有把 15MB/小时的重复大列表塞进来；源总数从 96 增加到 **107**（顺手删掉一个重复 URL 的源），去重池从 63.8 万增加到 **约 64.7 万**（其中约 6.4k 来自把单源上限从 30 万放宽到 40 万，rix4uni 那个 30.7 万行的文件终于能完整吃下）。

> 如果目标是"池子再上一个量级"，只加列表是做不到的，需要换维度：给已知 IP 扩展常见端口、或接入独立扫描源/付费 API。这属于策略变更，等确认后再做。

## 为什么是两阶段

十几万候选里绝大多数是死的。先做 3 秒超时的 TCP 握手（默认 1500 并发，CI 用 2000；十几万条 1~2 分钟跑完），只对存活者做完整的站点探测。真正的瓶颈是文件描述符和出站连接速率。

## 三个踩过的坑（改代码前先看）

1. **连接池复用**：reqwest 默认按目标地址（这里是代理地址）复用连接。免费代理常发完一两个请求就断，复用到的死连接会让后续请求全部失败——表现是「每个代理都只通过 1 个站点」。必须 `pool_max_idle_per_host(0)`。
2. **宽松的内容判断会造假**：`contains("success")` 会把 Cloudflare 的 409 错误页判成通过。现在用 `TrimEq` / `StartsWith` / 空 body 的 204。
3. **别并发发 echo**：不少代理只允许一条并发连接，与站点探测并发的回显请求会抢掉第一个站点的连接。现在先测站点、再测匿名。

另外站点顺序按 `ip:port:protocol` 哈希轮转，否则「只撑得住前几个请求」的代理会永远让排在前面的站点占便宜，各站点通过率就没有可比性。

## 已知偏差

1. **出口 IP 是 Azure 数据中心段**。很多代理会拒绝数据中心 IP，所以「死」里有一部分是「对我们死」。
2. **匿名判定依赖公开回显端点**（httpbin.org，备用 echo.free.beeceptor.com）。httpbingo.org **不能用**：它前面挂着 fly.io 边缘代理，会给每个请求注入 `Via`/`X-Forwarded-For`，拿它判匿名会把所有代理误判成 transparent。大量代理对非特定域名直接返回 403/409，能拿到回显的样本很少，其余记 `unknown`。
3. **内容真实性只能发现「明显的」劫持**。能正常返回但不老实的代理检测不出来。
4. 实测约 2% 的 TCP 存活代理能通过严格内容校验，其中多数只通 1~3 个站点——这就是免费代理的真实水平。
5. **国家/地区来源由探测阶段获取**：通过代理本身访问 `ip-api.com`，拿到的是出口 IP 的归属，所以每个代理的请求来自不同源 IP，不会撞上 ip-api 的 45 次/分钟限流。查询失败时**沿用上一轮成功值**（不再整条清空），仍然没有就留空，不回退到上游给的值。实测线上能拿到国家的比例约 **28%**（2813 条里 2018 条为空），比早先文档写的 60~70% 低很多，这是免费代理的真实水平。
6. 大陆测速点用的是 `miui` / `hicloud` / `vivo` 的 captive-portal 204，以及 `baidu` / `sina` 的 robots.txt（http + https）。它们测的是「从代理的出口能不能访问国内站点」，不代表国内用户体验。
7. 免费列表里带认证的条目很少，实测样本里经常是 0；功能有，数据看运气。
8. 首次运行时存活率只有一次采样，页面显示「新」，跑几轮后才有意义；评分用了 `(ok+1)/(checks+2)` 平滑，不会让新代理直接满分。
9. **公开列表高度同质**：16 万行的 Sevenworks/http 相对现有源新增 0 条；去重上限约 64 万。继续加源主要提升冗余和轮换覆盖，不会显著放大池子。

## 免责声明

本项目的代理全部来自公开列表，仅做可用性测量与聚合。免费代理中相当一部分是被入侵主机或开放中继，**不要用它传输任何敏感信息**，也不要用于违反目标站点服务条款的用途。
