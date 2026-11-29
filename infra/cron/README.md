# 定时触发（外部）

GitHub 自带的 `schedule` 是 best-effort：高负载时会延迟甚至**整次丢弃**。
实测 9 个整点只跑了 1 次（20:43 才执行 20:23 的槽位，晚了 20 分钟），所以已从 `scan.yml` 里移除，
改成外部定时器调 `workflow_dispatch`。

> `scan.yml` 里有 45 分钟新鲜度守卫：距上次成功扫描不到 45 分钟就直接跳过。
> 所以 QStash 重试、手动连点、或者你临时换别的方式触发，都不会重复扫描。

## 当前方案：Upstash QStash

控制台 → **QStash → Schedules → Create**，填这几项：

| 字段 | 值 |
|---|---|
| Destination | `https://api.github.com/repos/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml/dispatches` |
| Method | `POST` |
| Headers | `Authorization: Bearer <PAT>`<br>`Accept: application/vnd.github+json`<br>`Content-Type: application/json` |
| Body | `{"ref":"master"}` |
| Cron | `5 * * * *`（UTC，每小时第 5 分钟） |

**PAT 要求**：fine-grained token，只授权 `my-free-proxy` 这一个仓库，权限 **Actions: Read and write**。
不要用 classic token 的 `repo` 全权限，也不要把 token 写进仓库。

免费额度是每天 500 条消息，每小时一次 = 每天 24 条，绰绰有余。

## 备选方案

**Cloudflare Workers Cron**（免费版 5 个 cron 触发器）

```bash
cd infra/cron
npx wrangler login
npx wrangler secret put GITHUB_TOKEN   # 粘贴 PAT
npx wrangler deploy                     # crons = ["5 * * * *"]
```

**cron-job.org**（零代码）：新建 cronjob，URL / Method / Headers / Body 同上，间隔选每小时。

**任意一台常开机器**：

```bash
curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.github+json" \
  -H "Content-Type: application/json" \
  https://api.github.com/repos/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml/dispatches \
  -d '{"ref":"master"}'
```

返回 **204** 即成功，几秒后 Actions 里会出现一条 `Manually run` 的记录。

## 怎么确认在跑

- QStash 控制台 → Logs，看每条 schedule 的响应码（204 正常）；
- GitHub → Actions，看新增的 `scan` 运行；
- 页面顶部的更新时间，间隔应该稳定在 1 小时左右。
