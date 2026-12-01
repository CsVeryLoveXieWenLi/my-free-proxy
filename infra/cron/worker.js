// Cloudflare Worker：每小时调一次 GitHub 的 workflow_dispatch。
// 部署：wrangler secret put GITHUB_TOKEN -> wrangler deploy
export default {
  async scheduled(controller, env, ctx) {
    const url =
      "https://api.github.com/repos/" +
      env.REPO +
      "/actions/workflows/" +
      env.WORKFLOW +
      "/dispatches";

    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + env.GITHUB_TOKEN,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "proxy-probe-cron",
      },
      body: JSON.stringify({ ref: env.BRANCH }),
    });

    const body = await res.text();
    console.log("dispatch ->", res.status, body);
    // 抛错让 Cloudflare 的 cron 日志标红，不然失败是完全静默的。
    if (!res.ok) throw new Error("dispatch failed: " + res.status + " " + body);
  },

  async fetch() {
    return new Response("proxy-probe cron worker is alive\n");
  },
};
