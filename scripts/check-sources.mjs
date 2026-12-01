#!/usr/bin/env node
// 上游源体检脚本：只做「拉取 + 解析」，不探测、不编译。
// 用来快速迭代 sources.toml：加一个源跑一次，几十秒就知道能不能解析出地址。
//
//   node scripts/check-sources.mjs
//   node scripts/check-sources.mjs --proxy socks5h://127.0.0.1:10808
//   node scripts/check-sources.mjs --sources sources.toml --concurrency 8
//
// 解析规则与 Rust 端保持一致（scheme -> 协议、user:pass@、#片段、ip:port、公网地址过滤）。
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { promisify } from "node:util";
import net from "node:net";

const exec = promisify(execFile);

// ---------- 参数 ----------
const argv = process.argv.slice(2);
function arg(name, def) {
  const i = argv.indexOf("--" + name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
}
const SOURCES = arg("sources", "sources.toml");
const PROXY = arg("proxy", process.env.ALL_PROXY || "");
const CONCURRENCY = parseInt(arg("concurrency", "6"), 10);
const TIMEOUT = parseInt(arg("timeout", "180"), 10);
const QUIET = argv.includes("--quiet");

// ---------- 极简 TOML 解析（只认 [[source]] + key = "value"） ----------
function parseSources(text) {
  const out = [];
  let cur = null;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (line === "[[source]]") {
      if (cur) out.push(cur);
      cur = {};
      continue;
    }
    const m = line.match(/^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"$/);
    if (m && cur) cur[m[1]] = m[2];
  }
  if (cur) out.push(cur);
  return out;
}

// ---------- 与 Rust 端对齐的解析 ----------
const SCHEMES = [
  ["socks4a://", "socks4a"],
  ["socks4://", "socks4"],
  ["socks5h://", "socks5h"],
  ["socks5://", "socks5"],
  ["socks://", "socks5"],
  ["http://", "http"],
  ["https://", "http"],
];

function normalizeProtocol(raw) {
  switch ((raw || "").trim().toLowerCase()) {
    case "socks4": return "socks4";
    case "socks4a": return "socks4a";
    case "socks5":
    case "socks": return "socks5";
    case "socks5h": return "socks5h";
    default: return "http";
  }
}

// 必须和 src/sources.rs 的 is_public 保持一致：
// 排除私网/回环/链路本地/广播/组播/文档网段，但保留 CGNAT（Rust 端没有排除）。
function isPublicV4(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (p[0] === 0 || p[0] >= 224) return false;
  if (p[0] === 10 || p[0] === 127) return false;
  if (p[0] === 169 && p[1] === 254) return false;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
  if (p[0] === 192 && p[1] === 168) return false;
  if (p[0] === 192 && p[1] === 0 && p[2] === 2) return false;
  if (p[0] === 198 && p[1] === 51 && p[2] === 100) return false;
  if (p[0] === 203 && p[1] === 0 && p[2] === 113) return false;
  return true;
}

function isPublicV6(ip) {
  const s = ip.toLowerCase();
  if (s === "::" || s === "::1") return false;
  if (/^f[cd]/.test(s)) return false; // fc00::/7 唯一本地
  if (/^fe[89ab]/.test(s)) return false; // fe80::/10 链路本地
  if (/^ff/.test(s)) return false; // ff00::/8 组播
  return true;
}

function splitHostPort(s) {
  if (s.startsWith("[")) {
    const i = s.indexOf("]");
    if (i < 0) return null;
    const host = s.slice(1, i);
    const rest = s.slice(i + 1);
    if (!rest.startsWith(":")) return null;
    const port = parseInt(rest.slice(1).split(":")[0], 10);
    if (!port) return null;
    return { host, port };
  }
  const parts = s.split(":");
  if (parts.length < 2) return null;
  const port = parseInt(parts[1], 10);
  if (!port) return null;
  return { host: parts[0], port };
}

function parseOne(raw, defaultProtocol) {
  const line = raw.trim();
  if (!line || line.startsWith("#") || line.startsWith("//")) return null;

  let token = line.split(/[\s,;"]/).find((t) => t.length > 0);
  if (!token) return null;

  let protocol = null;
  for (const [prefix, p] of SCHEMES) {
    if (token.startsWith(prefix)) {
      protocol = p;
      token = token.slice(prefix.length);
      break;
    }
  }
  token = token.replace(/\/+$/, "");
  token = token.split("#")[0];

  const at = token.lastIndexOf("@");
  const auth = at > 0 ? token.slice(0, at) : null;
  if (at > 0) token = token.slice(at + 1);

  const hp = splitHostPort(token);
  if (!hp) return null;

  const kind = net.isIP(hp.host);
  if (kind === 0) return null;
  if (kind === 4 && !isPublicV4(hp.host)) return null;
  if (kind === 6 && !isPublicV6(hp.host)) return null;

  return {
    protocol: protocol || defaultProtocol,
    host: hp.host,
    port: hp.port,
    auth,
  };
}

function parseProxifly(body, cap) {
  let items;
  try {
    items = JSON.parse(body);
  } catch {
    return null;
  }
  if (!Array.isArray(items)) return null;
  const out = [];
  for (const e of items.slice(0, cap)) {
    if (!e || typeof e.ip !== "string" || !e.port) continue;
    const kind = net.isIP(e.ip);
    if (kind === 0) continue;
    if (kind === 4 && !isPublicV4(e.ip)) continue;
    if (kind === 6 && !isPublicV6(e.ip)) continue;
    out.push({ protocol: normalizeProtocol(e.protocol), host: e.ip, port: Number(e.port), auth: null });
  }
  return out;
}

function parseBody(body, cfg, cap) {
  const defProto = normalizeProtocol(cfg.protocol || "http");
  if ((cfg.format || "").toLowerCase() === "proxifly") return parseProxifly(body, cap);

  const out = [];
  for (const line of body.split("\n")) {
    if (out.length >= cap) break;
    const p = parseOne(line, defProto);
    if (p) out.push(p);
  }
  return out;
}

// ---------- 拉取 ----------
function fetchOne(cfg) {
  const args = ["-sS", "-L", "--max-time", String(TIMEOUT), "--retry", "2", "--retry-delay", "1"];
  if (PROXY) args.push("--proxy", PROXY);
  args.push("-H", "User-Agent: proxy-probe-check/1.0", "-w", "\n__META__%{http_code} %{size_download}", cfg.url);

  return exec("curl", args, { maxBuffer: 256 * 1024 * 1024, encoding: "utf8" })
    .then(({ stdout }) => {
      const i = stdout.lastIndexOf("\n__META__");
      const body = i >= 0 ? stdout.slice(0, i) : stdout;
      const meta = i >= 0 ? stdout.slice(i + 9).trim().split(" ") : ["000", "0"];
      return { body, code: meta[0], bytes: Number(meta[1] || 0) };
    })
    .catch((e) => ({ error: (e.stderr || e.message || "").trim().split("\n").pop() }));
}

async function pool(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  async function run() {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await worker(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

// ---------- main ----------
const cfgs = parseSources(readFileSync(SOURCES, "utf8"));
if (!cfgs.length) {
  console.error("没有解析到任何 [[source]]");
  process.exit(1);
}

const started = Date.now();
const rows = await pool(cfgs, CONCURRENCY, async (cfg) => {
  const t0 = Date.now();
  const r = await fetchOne(cfg);
  const ms = Date.now() - t0;
  if (r.error) return { cfg, ms, error: r.error };
  const parsed = parseBody(r.body, cfg, 400000);
  return { cfg, ms, code: r.code, bytes: r.bytes, parsed };
});

const seen = new Set();
const byProto = {};
let failed = 0, empty = 0, total = 0;

for (const row of rows) {
  if (row.error || row.code !== "200") { failed++; continue; }
  if (!row.parsed || !row.parsed.length) { empty++; continue; }

  let fresh = 0;
  const ports = new Map();
  for (const p of row.parsed) {
    ports.set(p.port, (ports.get(p.port) || 0) + 1);
    // 和 Rust 端一致：同一 ip:port:protocol 不同认证算两条记录
    const key = (p.auth ? p.auth + "@" : "") + p.host + ":" + p.port + ":" + p.protocol;
    if (seen.has(key)) continue;
    seen.add(key);
    byProto[p.protocol] = (byProto[p.protocol] || 0) + 1;
    total++;
    fresh++;
  }
  row.fresh = fresh;

  // 随机生成的假列表特征：端口分布极均匀
  if (row.parsed.length >= 100000) {
    const top = Math.max(...ports.values());
    row.portShare = top / row.parsed.length;
  }
}

if (!QUIET) {
  const w = Math.max(...rows.map((r) => r.cfg.name.length), 10);
  console.log(
    "源".padEnd(w) + "  code   bytes      parsed     新增     time"
  );
  for (const row of rows) {
    const name = row.cfg.name.padEnd(w);
    if (row.error || row.code !== "200") {
      console.log(name + "  " + (row.code || "ERR").padStart(4) + "   -          -         " + (row.error || "").slice(0, 60));
      continue;
    }
    console.log(
      name + "  " + row.code.padStart(4) + "   " +
      String(row.bytes).padStart(8) + "   " +
      String(row.parsed.length).padStart(7) + "   " +
      String(row.fresh).padStart(7) + "    " + row.ms + "ms"
    );
  }
  console.log("");
}

const secs = ((Date.now() - started) / 1000).toFixed(1);
console.log(
  "源 " + cfgs.length + " · 失败 " + failed + " · 空列表 " + empty +
  " · 去重地址 " + total + " · 用时 " + secs + "s" + (PROXY ? " · 经代理 " + PROXY : "")
);
console.log(
  "协议分布: " + Object.keys(byProto).map((k) => k + " " + byProto[k]).join(", ")
);

// 防坑：单源贡献过大 / 端口分布过于均匀，都可能是随机生成或历史归档
const suspects = rows.filter((r) => r.fresh > 150000 || (r.portShare !== undefined && r.portShare < 0.12));
if (suspects.length) {
  console.log("");
  console.log("⚠ 可疑来源（建议抽查，别直接加进 sources.toml）：");
  for (const s of suspects) {
    const why = s.portShare !== undefined && s.portShare < 0.12
      ? "端口分布过于均匀（最大端口仅占 " + Math.round(s.portShare * 100) + "%），疑似随机生成"
      : "单源新增 " + s.fresh + " 条，体量异常";
    console.log("  " + s.cfg.name + " — " + why);
  }
}

process.exit(failed > cfgs.length / 2 ? 1 : 0);