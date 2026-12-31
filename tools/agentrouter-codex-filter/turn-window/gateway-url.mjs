// 解析本机 Magpie 网关地址：环境变量 > 显式配置 > gateway.json 自动发现 > 默认 127.0.0.1:3425/v1。
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const DEFAULT_GATEWAY_URL = "http://127.0.0.1:3425/v1";

export function normalizeGatewayURL(value, fallback = DEFAULT_GATEWAY_URL) {
  const raw = String(value || "").trim().replace(/\/+$/, "");
  if (!raw) return fallback;
  try {
    const parsed = new URL(raw);
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) {
      return fallback;
    }
    const path = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${path || "/v1"}`;
  } catch {
    return fallback;
  }
}

function normalizeHost(host) {
  const h = String(host || "").trim();
  if (!h || h === "0.0.0.0" || h === "::" || h === "[::]") return "127.0.0.1";
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

function parseAddr(addr) {
  const raw = String(addr || "").trim();
  if (!raw) return null;
  if (/^https?:\/\//i.test(raw)) return normalizeGatewayURL(raw, null);
  const idx = raw.lastIndexOf(":");
  if (idx <= 0) return null;
  const host = normalizeHost(raw.slice(0, idx));
  const port = Number(raw.slice(idx + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return `http://${host}:${port}/v1`;
}

export function gatewayJSONCandidates(env = process.env) {
  const home = env.HOME || env.USERPROFILE || homedir();
  const out = [];
  if (env.XDG_CONFIG_HOME) out.push(join(env.XDG_CONFIG_HOME, "magpie", "gateway.json"));
  if (home) out.push(join(home, ".config", "magpie", "gateway.json"));
  if (env.APPDATA) out.push(join(env.APPDATA, "magpie", "gateway.json"));
  return [...new Set(out)];
}

export function gatewayURLFromFile(env = process.env) {
  for (const file of gatewayJSONCandidates(env)) {
    try {
      const data = JSON.parse(readFileSync(file, "utf8"));
      const url = parseAddr(data?.addr);
      if (url) return url;
    } catch {}
  }
  return null;
}

export function resolveGatewayURL(configured = "", env = process.env) {
  if (env.TURN_WINDOW_GATEWAY_URL) {
    return normalizeGatewayURL(env.TURN_WINDOW_GATEWAY_URL, DEFAULT_GATEWAY_URL);
  }
  if (configured) {
    return normalizeGatewayURL(configured, DEFAULT_GATEWAY_URL);
  }
  if (env.MAGPIE_ADDR) {
    const fromEnv = parseAddr(env.MAGPIE_ADDR);
    if (fromEnv) return fromEnv;
  }
  return gatewayURLFromFile(env) || DEFAULT_GATEWAY_URL;
}
