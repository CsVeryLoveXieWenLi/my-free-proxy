# 外部定时触发（可选）

GitHub 自带的 `schedule` 是 best-effort：高负载时会延迟甚至**整次丢弃**。实测 9 个整点只跑了 1 次。
用一个外部定时器调 `workflow_dispatch` 就稳定了，下面几种都是免费的。

> 工作流里已经有「45 分钟内刚扫过就跳过」的守卫，所以外部定时器和 GitHub 自带 schedule
> **可以同时开着**，不会重复扫描。

## 方案 A：Cloudflare Workers Cron（推荐，免费版 5 个 cron 触发器）

1. 建一个 fine-grained PAT：只勾选本仓库，权限 **Actions: Read and write**。
2. 安装并登录 wrangler：

```bash
cd infra/cron-worker
npx wrangler login
```

3. 写入 token（不会进仓库）：

```bash
npx wrangler secret put GITHUB_TOKEN
```

4. 部署：

```bash
npx wrangler deploy
```

之后每小时第 5 分钟会自动 dispatch 一次。看日志：`npx wrangler tail`。

## 方案 B：cron-job.org（零代码，5 分钟配好）

新建 cronjob：

- URL：`https://api.github.com/repos/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml/dispatches`
- Method：`POST`
- Headers：
  - `Authorization: Bearer <你的 PAT>`
  - `Accept: application/vnd.github+json`
  - `Content-Type: application/json`
- Body：`{"ref":"master"}`
- 间隔：每小时

## 方案 C：Upstash QStash（免费 500 条/天）

QStash 控制台 → Schedules → 新建，直接填上面的 URL、方法、headers、body，cron 表达式 `5 * * * *`。

## 自己验证

```bash
curl -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.github+json" \
  -H "Content-Type: application/json" \
  https://api.github.com/repos/CsVeryLoveXieWenLi/my-free-proxy/actions/workflows/scan.yml/dispatches \
  -d '{"ref":"master"}'
```

返回 204 就是成功，几秒后 Actions 里会出现一条 `Manually run` 的记录。
