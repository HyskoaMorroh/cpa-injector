// Turn Window 本地控制与监控服务：随 Provider 插件宿主启动，负责页面、配置、目录与活动日志。
import http from "node:http";
import { chmodSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import { DEFAULT_SERVICE_PORT, publicConfigOf } from "./provider-config.mjs";

const PACKAGE_VERSION = (() => {
  try {
    return String(JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version || "unknown");
  } catch {
    return "unknown";
  }
})();

const UI_FILES = {
  html: new URL("./page/ui.html", import.meta.url),
  css: new URL("./page/ui.css", import.meta.url),
  js: new URL("./page/ui.js", import.meta.url),
};

const UI_FALLBACKS = {
  html: "<!doctype html><meta charset=\"utf-8\"><body style=\"font:14px system-ui;padding:24px\">页面资源缺失：page/ui.html</body>",
  css: "/* page/ui.css missing */",
  js: "/* page/ui.js missing */",
};

let uiCache = null;
function getUiSnapshot() {
  const stamps = [];
  for (const [k, url] of Object.entries(UI_FILES)) {
    try {
      const st = statSync(url);
      stamps.push(`${k}:${st.mtimeMs}:${st.size}`);
    } catch {
      stamps.push(`${k}:missing`);
    }
  }
  const key = stamps.join("|");
  if (uiCache && uiCache.key === key) return uiCache;
  const read = (k) => {
    try { return readFileSync(UI_FILES[k], "utf8"); } catch { return UI_FALLBACKS[k]; }
  };
  const html = read("html");
  const css = read("css");
  const js = read("js");
  const rev = createHash("sha1").update(`${PACKAGE_VERSION}\0${html}\0${css}\0${js}`).digest("hex").slice(0, 12);
  uiCache = { key, html, css, js, rev };
  return uiCache;
}

function readOrCreateToken(home) {
  const file = join(home, "page-token");
  try {
    const existing = readFileSync(file, "utf8").trim();
    if (/^[0-9a-f]{32,128}$/i.test(existing)) return existing;
  } catch {}
  const token = randomBytes(24).toString("hex");
  try {
    mkdirSync(home, { recursive: true, mode: 0o700 });
    writeFileSync(file, token, { mode: 0o600 });
    try { chmodSync(file, 0o600); } catch {}
  } catch {}
  return token;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function readJsonBody(req, limit = 256 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > limit) {
        reject(Object.assign(new Error("payload_too_large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) { resolve({}); return; }
      try { resolve(JSON.parse(text)); }
      catch { reject(Object.assign(new Error("invalid_json"), { status: 400 })); }
    });
    req.on("error", reject);
  });
}

const LOOPBACK_ORIGIN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const BASE_CORS = {
  "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
  "access-control-allow-headers": "content-type, x-tw-token",
  "access-control-max-age": "600",
};

function corsHeaders(req, token, preflight = false) {
  const origin = String(req?.headers?.origin || "");
  const authorized = preflight || safeEqual(req?.headers?.["x-tw-token"], token);
  if (origin && (LOOPBACK_ORIGIN.test(origin) || (origin === "null" && authorized))) {
    return { ...BASE_CORS, "access-control-allow-origin": origin, vary: "Origin" };
  }
  return { ...BASE_CORS };
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

export function startControlService({
  home,
  port = DEFAULT_SERVICE_PORT,
  configStore,
  getStatus,
  getCatalog,
  refreshCatalog,
  getActivity,
  clearActivity,
  getLimits,
  clearLimits,
  onConfigSaved,
}) {
  const token = readOrCreateToken(home);
  const TOKEN_HEADER = "x-tw-token";

  const renderPage = () => {
    const ui = getUiSnapshot();
    const html = ui.html
      .replace(/href="ui\.css(?:\?[^"]*)?"/, `href="ui.css?v=${ui.rev}"`)
      .replace(/src="ui\.js(?:\?[^"]*)?"/, `src="ui.js?v=${ui.rev}"`);
    const inject = `<script>window.__TW_PAGE_TOKEN__=${JSON.stringify(token)};window.__TW_VERSION__=${JSON.stringify(PACKAGE_VERSION)};</script>`;
    return html.includes("<head>") ? html.replace("<head>", `<head>${inject}`) : inject + html;
  };

  const server = http.createServer(async (req, res) => {
    try {
      if (!["127.0.0.1", "localhost"].some(host => req.headers.host === host + ":" + port)) {
        res.writeHead(403); res.end(); return;
      }
      const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
      const method = (req.method || "GET").toUpperCase();
      const path = url.pathname;
      const cors = corsHeaders(req, token, method === "OPTIONS");

      if (method === "OPTIONS") {
        res.writeHead(204, cors);
        res.end();
        return;
      }

      if (method === "GET" && (path === "/" || path === "/index.html" || path === "/ui.html")) {
        const body = renderPage();
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(body);
        return;
      }
      if (method === "GET" && path === "/ui.css") {
        res.writeHead(200, { "content-type": "text/css; charset=utf-8", "cache-control": "no-store" });
        res.end(getUiSnapshot().css);
        return;
      }
      if (method === "GET" && path === "/ui.js") {
        res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-store" });
        res.end(getUiSnapshot().js);
        return;
      }
      if (method === "GET" && path === "/health") {
        const ui = getUiSnapshot();
        sendJson(res, 200, { ok: true, version: PACKAGE_VERSION, uiRev: ui.rev, provider: "turn-window", port }, cors);
        return;
      }

      if (path.startsWith("/api/")) {
        const provided = req.headers[TOKEN_HEADER];
        if (!safeEqual(provided, token)) {
          sendJson(res, 401, { error: "unauthorized" }, cors);
          return;
        }

        if (method === "GET" && path === "/api/status") {
          const status = getStatus ? await getStatus() : {};
          sendJson(res, 200, { ok: true, version: PACKAGE_VERSION, ...status }, cors);
          return;
        }
        if (method === "GET" && path === "/api/config") {
          sendJson(res, 200, { ok: true, config: publicConfigOf(configStore.load()) }, cors);
          return;
        }
        if (method === "PUT" && path === "/api/config") {
          const patch = await readJsonBody(req);
          const saved = configStore.save(patch);
          if (onConfigSaved) await onConfigSaved(saved);
          sendJson(res, 200, { ok: true, config: publicConfigOf(saved) }, cors);
          return;
        }
        if (method === "GET" && path === "/api/catalog") {
          const catalog = getCatalog ? await getCatalog() : { channels: [], models: [] };
          sendJson(res, 200, { ok: true, ...catalog }, cors);
          return;
        }
        if (method === "POST" && path === "/api/catalog/refresh") {
          const catalog = refreshCatalog ? await refreshCatalog() : { channels: [], models: [] };
          sendJson(res, 200, { ok: true, ...catalog }, cors);
          return;
        }
        if (method === "GET" && path === "/api/activity") {
          const entries = getActivity ? getActivity() : [];
          sendJson(res, 200, { ok: true, entries }, cors);
          return;
        }
        if (method === "DELETE" && path === "/api/activity") {
          if (clearActivity) clearActivity();
          sendJson(res, 200, { ok: true }, cors);
          return;
        }
        if (method === "GET" && path === "/api/limits") {
          const limits = getLimits ? getLimits() : [];
          sendJson(res, 200, { ok: true, limits }, cors);
          return;
        }
        if (method === "DELETE" && path === "/api/limits") {
          const scope = url.searchParams.get("scope") || "";
          if (clearLimits) clearLimits(scope);
          sendJson(res, 200, { ok: true }, cors);
          return;
        }
        sendJson(res, 404, { error: "not_found" }, cors);
        return;
      }

      sendJson(res, 404, { error: "not_found" }, cors);
    } catch (err) {
      const status = Number.isInteger(err?.status) ? err.status : 500;
      sendJson(res, status, { error: err?.message || "internal_error" }, corsHeaders(req, token));
    }
  });

  let closed = false;
  let bindAttempts = 0;
  let retryTimer = null;

  const tryListen = () => {
    if (closed || server.listening) return;
    try { server.listen(port, "127.0.0.1"); } catch {}
  };

  server.on("error", (err) => {
    // 宿主热重启时新旧进程会短暂重叠占用端口，退避重试接管，避免旧进程退出后无人监听。
    // 旧 host 可能带着 3 分钟的在途请求才退出，不能在它退前就放弃重试。
    if (!closed && err?.code === "EADDRINUSE") {
      bindAttempts += 1;
      const delay = bindAttempts < 20 ? 300 : Math.min(5000, 1000 * Math.ceil(bindAttempts / 20));
      retryTimer = setTimeout(tryListen, delay);
      retryTimer.unref?.();
      return;
    }
    if (err) {
      try { console.error("[turn-window] page service error:", err.message); } catch {}
    }
  });

  server.once("listening", () => {
    const boundPort = server.address()?.port || port;
    try { console.error(`[turn-window] page service on http://127.0.0.1:${boundPort}`); } catch {}
  });

  tryListen();
  server.unref?.();

  return {
    server,
    port,
    token,
    close: () => new Promise((resolve) => {
      closed = true;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
      try { server.closeIdleConnections?.(); } catch {}
      if (!server.listening) { resolve(); return; }
      server.close(() => resolve());
    }),
  };
}
