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

    console.log("dispatch ->", res.status, await res.text());
  },

  async fetch() {
    return new Response("proxy-probe cron worker is alive\n");
  },
};
