'use strict';

// Data-only adapter for AgentRouter's makeProxy defaults. Never execute a
// JavaScript expression downloaded to discover configuration values.
const kinds = ['resource', 'rateLimit', 'transport', 'availability'];
const timers = ['heartbeatMs', 'idleTimeoutMs', 'deadlineMs'];
const invalid = () => { throw new Error('incompatible AgentRouter retry policy'); };
function validateRetryPolicy(policy) {
  const bounded = (n, max) => Number.isSafeInteger(n) && n > 0 && n <= max;
  if (!policy || !bounded(policy.maxRetries, 1000) || !policy.limits ||
      Object.keys(policy.limits).length !== kinds.length ||
      !kinds.every(k => bounded(policy.limits[k], policy.maxRetries)) ||
      !timers.every(k => bounded(policy[k], 0x7fffffff)) ||
      policy.heartbeatMs >= policy.idleTimeoutMs || policy.idleTimeoutMs >= policy.deadlineMs) return null;
  return Object.freeze({maxRetries:policy.maxRetries, limits:Object.freeze({...policy.limits}),
    heartbeatMs:policy.heartbeatMs, idleTimeoutMs:policy.idleTimeoutMs, deadlineMs:policy.deadlineMs});
}
function extractRetryPolicy(source) {
  const unique = (text, re) => {
    const matches = [...text.matchAll(re)];
    if (matches.length !== 1) invalid();
    return matches[0][1];
  };
  const maxRetries = Number(unique(source, /^const\s+MAX_RETRIES\s*=\s*(\d+)\s*;[ \t]*\r?$/gm));
  const object = unique(source, /^const\s+RETRY_LIMITS\s*=\s*Object\.freeze\(\{([^{}]*)\}\)\s*;[ \t]*\r?$/gm);
  const limits = Object.create(null);
  for (const part of object.trim().replace(/,$/, '').split(',')) {
    const match = /^\s*(\w+)\s*:\s*(\d+)\s*$/.exec(part);
    if (!match || !kinds.includes(match[1]) || Object.hasOwn(limits, match[1])) invalid();
    limits[match[1]] = Number(match[2]);
  }
  const signature = unique(source, /^function\s+makeProxy\(\{([\s\S]{1,3000}?)\}\)\s*\{/gm);
  const policy = {maxRetries, limits};
  for (const key of timers) {
    const pattern = new RegExp('(?:^|,)\\s*' + key + '\\s*=\\s*(\\d+)\\s*(?=,|$)', 'g');
    policy[key] = Number(unique(signature, pattern));
  }
  return validateRetryPolicy(policy) || invalid();
}
module.exports = {extractRetryPolicy, validateRetryPolicy};
