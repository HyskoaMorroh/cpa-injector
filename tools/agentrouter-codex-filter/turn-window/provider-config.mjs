// 插件运行配置与原子持久化，支持全局默认值与按渠道独立覆盖。
import { chmodSync, closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { normalizeGatewayURL } from "./gateway-url.mjs";

export const DEFAULT_SERVICE_PORT = 3447;

export const CHANNEL_DEFAULTS = Object.freeze({
  enabled: true,
  limit: 105,
  foldTo: 0,
  countBy: "user",
  contextTokens: 0,
  digestChars: 600,
  digestBudget: 16000,
  pinFirst: true,
  toolHead: 220,
  mergeOriginal: false,
  summaryOn: false,
  summaryBackground: true,
  summaryModel: "",
  summaryFallbackModels: [],
  compactionPrompt: "",
  compactionPresets: [],
  compactionPromptEnabled: false,
  summaryTimeoutMs: 45000,
  summaryMinTurns: 4,
  retryOnLimit: true,
  maxRetries: 4,
  adaptiveLimits: true,
  qualityGuard: false,
  qualitySeedEnabled: false,
  qualityMinUserTurns: 2,
  qualityMinAssistantTurns: 15,
  qualityMaxAssistantTurns: 100,
  qualityMinToolCalls: 1,
  qualityMinOutputTokens: 512,
});

export const CONFIG_DEFAULTS = Object.freeze({
  version: 1,
  gatewayURL: "",
  gatewayKey: "",
  proxyAll: false,
  enabledChannels: [],
  servicePort: DEFAULT_SERVICE_PORT,
  requestTimeoutMs: 1800000,
  defaults: CHANNEL_DEFAULTS,
  channels: {},
});

export function defaultHome(env = process.env) {
  if (env.TURN_WINDOW_HOME) return String(env.TURN_WINDOW_HOME).trim();
  const base = env.XDG_DATA_HOME || join(env.HOME || env.USERPROFILE || homedir(), ".local", "share");
  return join(base, "magpie-turn-window");
}

function clampInt(value, fallback, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function cleanStringList(value) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.map(v => String(v || "").trim()).filter(Boolean))];
}

export function normalizeChannelConfig(raw, base = CHANNEL_DEFAULTS) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return {
    enabled: src.enabled === undefined ? base.enabled : Boolean(src.enabled),
    limit: clampInt(src.limit, base.limit, 2, 500),
    foldTo: clampInt(src.foldTo, base.foldTo, 0, 500),
    countBy: src.countBy === "assistant" || src.countBy === "user" ? src.countBy : base.countBy,
    contextTokens: clampInt(src.contextTokens, base.contextTokens, 0, 2000000),
    digestChars: clampInt(src.digestChars, base.digestChars, 80, 4000),
    digestBudget: clampInt(src.digestBudget, base.digestBudget, 500, 120000),
    pinFirst: src.pinFirst === undefined ? base.pinFirst : Boolean(src.pinFirst),
    toolHead: clampInt(src.toolHead, base.toolHead, 40, 2000),
    mergeOriginal: src.mergeOriginal === undefined ? base.mergeOriginal : Boolean(src.mergeOriginal),
    summaryOn: (src.summaryOn === undefined ? base.summaryOn : src.summaryOn) === true,
    summaryBackground: (src.summaryBackground === undefined ? base.summaryBackground : src.summaryBackground) === true,
    summaryModel: typeof src.summaryModel === "string" ? src.summaryModel.trim() : base.summaryModel,
    summaryFallbackModels: src.summaryFallbackModels !== undefined ? cleanStringList(src.summaryFallbackModels) : [...base.summaryFallbackModels],
    compactionPrompt: typeof src.compactionPrompt === "string" ? src.compactionPrompt.trim() : base.compactionPrompt,
    compactionPresets: src.compactionPresets !== undefined ? cleanStringList(src.compactionPresets) : [...base.compactionPresets],
    compactionPromptEnabled: (src.compactionPromptEnabled === undefined ? base.compactionPromptEnabled : src.compactionPromptEnabled) === true,
    summaryTimeoutMs: clampInt(src.summaryTimeoutMs, base.summaryTimeoutMs, 1000, 180000),
    summaryMinTurns: clampInt(src.summaryMinTurns, base.summaryMinTurns, 1, 200),
    retryOnLimit: src.retryOnLimit === undefined ? base.retryOnLimit : Boolean(src.retryOnLimit),
    maxRetries: clampInt(src.maxRetries, base.maxRetries, 0, 8),
    adaptiveLimits: src.adaptiveLimits === undefined ? base.adaptiveLimits : Boolean(src.adaptiveLimits),
    qualityGuard: (src.qualityGuard === undefined ? base.qualityGuard : src.qualityGuard) === true,
    qualitySeedEnabled: (src.qualitySeedEnabled === undefined ? base.qualitySeedEnabled : src.qualitySeedEnabled) === true,
    qualityMinUserTurns: clampInt(src.qualityMinUserTurns, base.qualityMinUserTurns, 0, 50),
    qualityMinAssistantTurns: clampInt(src.qualityMinAssistantTurns, base.qualityMinAssistantTurns, 0, 200),
    qualityMaxAssistantTurns: clampInt(src.qualityMaxAssistantTurns, base.qualityMaxAssistantTurns, 0, 500),
    qualityMinToolCalls: clampInt(src.qualityMinToolCalls, base.qualityMinToolCalls, 0, 50),
    qualityMinOutputTokens: clampInt(src.qualityMinOutputTokens, base.qualityMinOutputTokens, 0, 8192),
  };
}

export function normalizeConfig(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const defaults = normalizeChannelConfig(src.defaults, CHANNEL_DEFAULTS);
  const channels = {};
  if (src.channels && typeof src.channels === "object" && !Array.isArray(src.channels)) {
    for (const [id, value] of Object.entries(src.channels)) {
      const key = String(id || "").trim();
      if (!key || key === "turn-window") continue;
      channels[key] = normalizeChannelConfig(value, defaults);
    }
  }
  const gatewayRaw = typeof src.gatewayURL === "string" ? src.gatewayURL.trim() : "";
  return {
    version: 1,
    gatewayURL: gatewayRaw ? normalizeGatewayURL(gatewayRaw, "") : "",
    gatewayKey: typeof src.gatewayKey === "string" ? src.gatewayKey.trim() : "",
    proxyAll: src.proxyAll === undefined ? false : Boolean(src.proxyAll),
    enabledChannels: cleanStringList(src.enabledChannels).filter(id => id !== "turn-window"),
    servicePort: clampInt(src.servicePort, DEFAULT_SERVICE_PORT, 1024, 65535),
    requestTimeoutMs: clampInt(src.requestTimeoutMs, CONFIG_DEFAULTS.requestTimeoutMs, 5000, 3600000),
    defaults,
    channels,
  };
}

export function isChannelExposed(config, channelId) {
  const id = String(channelId || "").trim();
  if (!id || id === "turn-window") return false;
  const override = config.channels?.[id];
  if (override && override.enabled === false) return false;
  if (config.proxyAll) return true;
  return config.enabledChannels.includes(id) || Boolean(override?.enabled);
}

export function effectiveChannelConfig(config, channelId) {
  const override = channelId ? config.channels?.[channelId] : null;
  return normalizeChannelConfig(override || {}, config.defaults || CHANNEL_DEFAULTS);
}

export function publicConfigOf(config) {
  return {
    ...config,
    gatewayKey: "",
    hasGatewayKey: Boolean(config.gatewayKey),
  };
}

export function writeJsonAtomic(file, value) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const text = JSON.stringify(value, null, 2) + "\n";
  const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  let fd;
  try {
    fd = openSync(tmp, "w", 0o600);
    writeSync(fd, text, null, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmp, file);
    try { chmodSync(file, 0o600); } catch {}
  } catch (err) {
    if (fd !== undefined) { try { closeSync(fd); } catch {} }
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
}

export function createConfigStore(home = defaultHome()) {
  const file = join(home, "config.json");
  function load() {
    try {
      return normalizeConfig(JSON.parse(readFileSync(file, "utf8")));
    } catch {
      return normalizeConfig({});
    }
  }
  function save(patch) {
    const current = load();
    const nextRaw = { ...current, ...(patch && typeof patch === "object" ? patch : {}) };
    const replacement = typeof patch?.gatewayKey === "string" ? patch.gatewayKey.trim() : "";
    nextRaw.gatewayKey = replacement || (patch?.clearGatewayKey === true ? "" : current.gatewayKey);
    const normalized = normalizeConfig(nextRaw);
    writeJsonAtomic(file, normalized);
    return normalized;
  }
  return { home, file, load, save };
}
