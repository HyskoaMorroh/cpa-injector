// Shared by Bun hooks and the no-network gateway middleware.
// The page exposes the limit/counting rule, model order, attempts, timeout and cooldown.
// Everything else is derived here so a channel works without tuning.
export const CHANNEL_DEFAULTS = {
  limit: 105, foldTo: 0, countBy: "user", contextTokens: 0, digestChars: 600, digestBudget: 16000, toolHead: 120, pinFirst: true, mergeOriginal: false,
  debug: false, models: [], summaryModels: [], summaryModel: "", prepareAhead: -1, autoModelSettings: true,
  summaryFallbackModels: [], summaryTimeoutMs: 45000, summaryTotalMs: 120000, summaryRetries: 2, summaryMaxAttempts: 12,
  summaryBackground: true, summaryCooldownMs: 180000, summaryModelCooldownMs: 180000,
  summaryMinTurns: 4, summaryMaxChars: 1400, summaryInputChars: 12000, summaryInputTokens: 4500, summaryOutputTokens: 1200,
  summaryURL: "http://127.0.0.1:3430/v1/chat/completions", summaryKey: "",
};
// Verbatim share kept after each fold when foldTo is not set: 60% of the limit.
export const autoFoldTo = limit => Math.max(1, Math.min(limit - 1, Math.round(limit * 0.6)));
// Prepare the next fold's summary this many counted messages ahead when prepareAhead is not set.
export const autoPrepareAhead = limit => Math.max(1, Math.min(10, Math.round(limit * 0.05)));
const isMap = o => o && typeof o === "object" && !Array.isArray(o);
const lookup = (map, id) => Object.keys(map).find(key => key.toLowerCase() === id);
const number = (value, fallback, min, max) => Number.isFinite(value) ? Math.min(max, Math.max(min, Math.floor(value))) : fallback;
const strings = value => Array.isArray(value) ? value.filter(s => typeof s === "string" && s.trim()).map(s => s.trim()) : [];

export function channelOptions(options, provider) {
  const o = options || {};
  const id = String(provider || "").toLowerCase();
  if (isMap(o.providerConfigs)) {
    const key = lookup(o.providerConfigs, id);
    // Automation applies to an explicitly enabled profile, never to the provider catalog.
    // Ignore the retired autoEnroll flag, including values saved by older versions.
    if (!key || o.providerConfigs[key]?.enabled !== true) return null;
    const { summaryKey, summaryURL } = o;
    return { ...CHANNEL_DEFAULTS, ...(summaryKey !== undefined ? {summaryKey} : {}), ...(summaryURL !== undefined ? {summaryURL} : {}), ...o.providerConfigs[key] };
  }
  const list = strings(o.providers);
  if (!list.some(p => p.toLowerCase() === id)) return null;
  return { ...CHANNEL_DEFAULTS, ...o };
}

export function requestChannel(options, model) {
  const o = options || {};
  const name = String(model || "");
  const slash = name.indexOf("/");
  const prefix = slash > 0 ? name.slice(0, slash) : "";
  // Groups and bare/unknown names have no trustworthy provider before routing.
  if (!prefix || /^(auto|group)$/i.test(prefix)) return { id: "", options: null, reason: "routing_pending" };
  if (!isMap(o.providerConfigs)) {
    const selected = channelOptions(o, prefix);
    return { id: prefix, options: selected, reason: selected ? "" : "routing_pending" };
  }
  const key = lookup(o.providerConfigs, prefix.toLowerCase());
  if (!key) return { id: "", options: null, reason: "routing_pending" };
  const selected = channelOptions(o, key);
  return { id:key, options:selected, reason:selected ? "" : "channel_off" };
}

export function settings(options = {}) {
  const o = { ...CHANNEL_DEFAULTS, ...options };
  const n = (key, min, max) => number(o[key], CHANNEL_DEFAULTS[key], min, max);
  const limit = n("limit", 2, 200);
  const foldTo = Number.isFinite(o.foldTo) && o.foldTo >= 1 ? Math.min(limit - 1, Math.floor(o.foldTo)) : autoFoldTo(limit);
  const prepareAhead = Number.isFinite(o.prepareAhead) && o.prepareAhead >= 0 ? Math.min(50, Math.floor(o.prepareAhead)) : autoPrepareAhead(limit);
  return {
    ...o, limit, foldTo, prepareAhead, countBy: ["assistant", "auto"].includes(o.countBy) ? o.countBy : "user",
    contextTokens: n("contextTokens", 0, 2000000),
    digestChars: n("digestChars", 40, 4000), digestBudget: n("digestBudget", 200, 120000), toolHead: n("toolHead", 0, 2000),
    pinFirst: o.pinFirst !== false, mergeOriginal: o.mergeOriginal === true, models: strings(o.models),
    // Model summaries cannot be switched off; without a key or model the excerpt digest applies.
    summaryOn: true, summaryModel: typeof o.summaryModel === "string" ? o.summaryModel.trim() : "",
    summaryModels: strings(o.summaryModels), summaryFallbackModels: strings(o.summaryFallbackModels),
    summaryTimeoutMs: n("summaryTimeoutMs", 100, 180000), summaryTotalMs: n("summaryTotalMs", 100, 600000),
    summaryBackground: o.summaryBackground !== false, summaryCooldownMs: n("summaryCooldownMs", 0, 3600000), summaryModelCooldownMs: n("summaryModelCooldownMs", 0, 3600000),
    summaryRetries: n("summaryRetries", 1, 10), summaryMaxAttempts: n("summaryMaxAttempts", 1, 30), summaryMinTurns: n("summaryMinTurns", 1, 200),
    summaryMaxChars: n("summaryMaxChars", 160, 12000), summaryInputChars: n("summaryInputChars", 500, 120000),
    summaryInputTokens: n("summaryInputTokens", 128, 48000), summaryOutputTokens: n("summaryOutputTokens", 128, 8192),
  };
}

export function matchesModel(filters, model) {
  const name = String(model || "").toLowerCase();
  return !filters.length || filters.some(filter => name.includes(filter.toLowerCase()));
}
