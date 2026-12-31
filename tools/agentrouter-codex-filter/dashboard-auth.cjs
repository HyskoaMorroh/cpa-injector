'use strict';

// Server-side authentication for the remote observatory.
//
// Passwords are verified against the real Sub2API login endpoint; the browser
// never talks to Sub2API directly. Only an opaque, HttpOnly session cookie is
// returned to the browser. Sub2API access/refresh tokens and passwords are
// discarded immediately after verification and are never logged or persisted.
// A server-side TOTP challenge bridges the optional second login step without
// exposing Sub2API's temporary token to the browser.

const {createHash, randomBytes, timingSafeEqual} = require('node:crypto');

const DASHBOARD_COOKIE = 'cpa_remote_dashboard';
const CHALLENGE_COOKIE = 'cpa_remote_login';
const DASHBOARD_COOKIE_PATH = '/__remote_filter__/';
const DEFAULT_SESSION_SECONDS = 12 * 60 * 60;
const CHALLENGE_SECONDS = 5 * 60;
const MAX_CHALLENGE_ATTEMPTS = 5;
const MAX_SESSIONS = 2048;
const MAX_CHALLENGES = 512;
const LOGIN_WINDOW_MS = 60 * 1000;
const DEFAULT_LOGIN_PER_MINUTE = 12;
const DEFAULT_GLOBAL_LOGIN_PER_MINUTE = 120;
const MAX_IDENTIFIER_CHARS = 320;
const MAX_PASSWORD_CHARS = 1024;

function opaqueHash(value) {
  return createHash('sha256').update(String(value)).digest('hex');
}

function newOpaqueToken() {
  return randomBytes(32).toString('base64url');
}

function tokenMatches(given, expected) {
  if (typeof given !== 'string' || typeof expected !== 'string' || !given || !expected) return false;
  const left = createHash('sha256').update(given).digest();
  const right = createHash('sha256').update(expected).digest();
  return timingSafeEqual(left, right);
}

function isHttpsRequest(req) {
  const forwarded = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return forwarded === 'https' || req?.socket?.encrypted === true;
}

function readCookie(req, name) {
  const header = String(req?.headers?.cookie || '');
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at < 0 || part.slice(0, at).trim() !== name) continue;
    let value = part.slice(at + 1).trim();
    try { value = decodeURIComponent(value); } catch { return ''; }
    return value;
  }
  return '';
}

function cookieHeader(req, name, value, maxAgeSeconds, {clear = false} = {}) {
  const attributes = ['Path=' + DASHBOARD_COOKIE_PATH, 'HttpOnly', 'SameSite=Strict',
    'Max-Age=' + (clear ? 0 : Math.max(0, Math.floor(maxAgeSeconds)))];
  if (isHttpsRequest(req)) attributes.push('Secure');
  return name + '=' + (clear ? '' : encodeURIComponent(value)) + '; ' + attributes.join('; ');
}

function buildSessionCookie(req, token, {clear = false, sessionSeconds = DEFAULT_SESSION_SECONDS} = {}) {
  return cookieHeader(req, DASHBOARD_COOKIE, token, sessionSeconds, {clear});
}

function buildChallengeCookie(req, token, {clear = false} = {}) {
  return cookieHeader(req, CHALLENGE_COOKIE, token, CHALLENGE_SECONDS, {clear});
}

function cleanText(value, max) {
  if (typeof value !== 'string') return '';
  const text = value.trim();
  if (!text || text.length > max) return '';
  // Avoid control characters while allowing ordinary email/username characters.
  if (/[\u0000-\u001f\u007f]/.test(text)) return '';
  return text;
}

function sanitizeUser(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const id = raw.id;
  if (typeof id !== 'number' && typeof id !== 'string') return null;
  const idText = String(id).trim();
  const email = cleanText(raw.email, MAX_IDENTIFIER_CHARS).toLowerCase();
  if (!idText || !email || !email.includes('@')) return null;
  const username = cleanText(raw.username, 120);
  const role = raw.role === 'admin' ? 'admin' : 'user';
  return {
    id: idText,
    email,
    username,
    role,
    isAdmin: role === 'admin',
    displayName: username ? username + ' (' + email + ')' : email
  };
}

function principalForSession(session, sessionKey) {
  const availableScopes = session.user.isAdmin ? ['own', 'all'] : ['own'];
  return {
    kind: 'user',
    sessionKey,
    isAdmin: session.user.isAdmin,
    user: {...session.user},
    availableScopes,
    defaultScope: session.user.isAdmin ? 'all' : 'own',
    displayName: session.user.displayName
  };
}

function operatorPrincipal() {
  return {
    kind: 'operator',
    sessionKey: null,
    isAdmin: true,
    user: null,
    availableScopes: ['all'],
    defaultScope: 'all',
    displayName: '运维令牌'
  };
}

function envelopeOk(json) {
  return json && typeof json === 'object' && (json.code === 0 || json.code === '0');
}

class DashboardAuth {
  constructor({
    directory = null,
    dashboardToken = '',
    upstream = '',
    sessionSeconds = DEFAULT_SESSION_SECONDS,
    fetchImpl = globalThis.fetch,
    timeoutMs = 5000,
    loginPerMinute = DEFAULT_LOGIN_PER_MINUTE,
    globalLoginPerMinute = DEFAULT_GLOBAL_LOGIN_PER_MINUTE,
    refreshMaxAgeMs = 15000,
    directoryWarmTimeoutMs = 3000,
    log = () => {},
    now = () => Date.now()
  } = {}) {
    this.directory = directory;
    this.dashboardToken = typeof dashboardToken === 'string' ? dashboardToken : '';
    this.upstream = typeof upstream === 'string' ? upstream : '';
    this.sessionSeconds = sessionSeconds;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
    this.loginPerMinute = loginPerMinute;
    this.globalLoginPerMinute = globalLoginPerMinute;
    this.refreshMaxAgeMs = refreshMaxAgeMs;
    this.directoryWarmTimeoutMs = directoryWarmTimeoutMs;
    this.log = log;
    this.now = now;
    this.sessions = new Map();
    this.challenges = new Map();
    this.loginHits = new Map();
    this.globalLoginHits = [];
  }

  logEvent(event, data = {}) {
    try { this.log(event, data); } catch {}
  }

  prune() {
    const now = this.now();
    for (const [key, session] of this.sessions) {
      if (!session || session.expiresAt <= now) this.sessions.delete(key);
    }
    for (const [key, challenge] of this.challenges) {
      if (!challenge || challenge.expiresAt <= now) this.challenges.delete(key);
    }
    for (const [ip, hits] of this.loginHits) {
      const recent = hits.filter(at => at > now - LOGIN_WINDOW_MS);
      if (recent.length) this.loginHits.set(ip, recent);
      else this.loginHits.delete(ip);
    }
    this.globalLoginHits = this.globalLoginHits.filter(at => at > now - LOGIN_WINDOW_MS);
  }

  consumeLoginBudget(clientIp) {
    this.prune();
    const now = this.now();
    if (this.globalLoginHits.length >= this.globalLoginPerMinute) return false;
    const key = String(clientIp || 'unknown').slice(0, 128);
    const hits = this.loginHits.get(key) || [];
    if (hits.length >= this.loginPerMinute) return false;
    hits.push(now);
    this.loginHits.set(key, hits);
    this.globalLoginHits.push(now);
    return true;
  }

  // Returns the authenticated principal or null. A present Authorization
  // header is authoritative: an invalid bearer token never falls back to a
  // cookie (the reverse proxy must not inject a stale header).
  authenticate(req) {
    const authorization = String(req?.headers?.authorization || '').trim();
    if (authorization) {
      const match = /^Bearer[ \t]+(.+)$/i.exec(authorization);
      if (!match || !this.dashboardToken) return null;
      return tokenMatches(match[1].trim(), this.dashboardToken) ? operatorPrincipal() : null;
    }
    const principal = this.sessionPrincipal(readCookie(req, DASHBOARD_COOKIE));
    return principal ? this.revalidate(principal) : null;
  }

  sessionPrincipal(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken || rawToken.length > 256) return null;
    const key = opaqueHash(rawToken);
    const session = this.sessions.get(key);
    if (!session) return null;
    if (session.expiresAt <= this.now()) {
      this.sessions.delete(key);
      return null;
    }
    return principalForSession(session, key);
  }

  // Reconcile a user session with the latest directory mapping. A fresh
  // mapping can revoke a deleted/disabled account, update a changed role and
  // grant all-users scope only while the account is currently an active admin.
  // Without a fresh mapping, browser sessions keep only the personal scope.
  revalidate(principal) {
    if (!principal || principal.kind !== 'user') return principal;
    if (!principal.sessionKey) return null;
    const session = this.sessions.get(principal.sessionKey);
    if (!session) return null;
    if (session.expiresAt <= this.now()) {
      this.sessions.delete(principal.sessionKey);
      return null;
    }
    let status = null;
    try { status = this.directory?.describe?.() || null; } catch {}
    const freshMapping = status?.configured === true && status?.status === 'ready'
      && typeof this.directory?.lookupUser === 'function';
    if (freshMapping) {
      let current = null;
      try { current = this.directory.lookupUser(session.user.id); } catch {}
      if (!current || (current.status && current.status !== 'active')) {
        this.sessions.delete(principal.sessionKey);
        return null;
      }
      const updated = sanitizeUser({
        id: current.userId ?? current.id,
        email: current.email,
        username: current.username,
        role: current.role
      });
      if (!updated) {
        this.sessions.delete(principal.sessionKey);
        return null;
      }
      if (updated.role !== session.user.role || updated.email !== session.user.email
          || updated.username !== session.user.username) {
        session.user = updated;
      }
    }
    const user = session.user;
    const availableScopes = freshMapping && user.isAdmin ? ['own', 'all'] : ['own'];
    return {
      ...principal,
      isAdmin: user.isAdmin,
      user: {...user},
      availableScopes,
      defaultScope: availableScopes.includes('all') ? 'all' : 'own',
      displayName: user.displayName
    };
  }

  sessionStillValid(principal, scope = null) {
    if (!principal) return false;
    if (principal.kind === 'operator') return !scope || scope === 'all';
    if (principal.kind !== 'user' || !principal.sessionKey) return false;
    const refreshed = this.revalidate(principal);
    if (!refreshed) return false;
    return !scope || refreshed.availableScopes.includes(scope);
  }

  hasPendingChallenge(req) {
    const raw = readCookie(req, CHALLENGE_COOKIE);
    if (!raw || raw.length > 256) return false;
    const challenge = this.challenges.get(opaqueHash(raw));
    if (!challenge) return false;
    if (challenge.expiresAt <= this.now()) {
      this.challenges.delete(opaqueHash(raw));
      return false;
    }
    return true;
  }

  createSession(user) {
    this.prune();
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) this.sessions.delete(oldest);
    }
    const rawToken = newOpaqueToken();
    // The key is the hash of the raw token delivered to the browser.
    const key = opaqueHash(rawToken);
    if (this.sessions.has(key)) return this.createSession(user);
    const session = {user: {...user}, createdAt: this.now(), expiresAt: this.now() + this.sessionSeconds * 1000};
    this.sessions.set(key, session);
    return {sessionToken: rawToken, sessionKey: key, principal: principalForSession(session, key)};
  }

  createChallenge({tempToken, email = ''}) {
    this.prune();
    if (this.challenges.size >= MAX_CHALLENGES) {
      const oldest = this.challenges.keys().next().value;
      if (oldest !== undefined) this.challenges.delete(oldest);
    }
    const raw = newOpaqueToken();
    const key = opaqueHash(raw);
    this.challenges.set(key, {
      tempToken,
      email: cleanText(email, MAX_IDENTIFIER_CHARS),
      createdAt: this.now(),
      expiresAt: this.now() + CHALLENGE_SECONDS * 1000,
      attempts: 0
    });
    return {challengeToken: raw, challengeKey: key};
  }

  async warmDirectory() {
    if (!this.directory || typeof this.directory.refreshNow !== 'function') return;
    let status = null;
    try { status = this.directory.describe?.() || null; } catch {}
    if (status && status.configured === false) return;
    const updatedAt = status?.updatedAt ? Date.parse(status.updatedAt) : NaN;
    const stale = !status?.ready || !Number.isFinite(updatedAt) || this.now() - updatedAt > this.refreshMaxAgeMs;
    if (!stale) return;
    const refresh = Promise.resolve().then(() => this.directory.refreshNow()).catch(() => false);
    await Promise.race([
      refresh,
      new Promise(resolve => {
        const timer = setTimeout(resolve, Math.max(0, this.directoryWarmTimeoutMs));
        timer.unref?.();
      })
    ]);
  }

  async completeLogin(user) {
    // Refresh the mapping before returning so a newly signed-in admin gets the
    // all-users scope immediately when the directory is healthy. If the user is
    // not yet visible in a ready mapping, keep the fresh session but grant only
    // the personal scope until a later refresh proves the role.
    await this.warmDirectory();
    const session = this.createSession(user);
    let principal = this.revalidate(session.principal);
    if (!principal) {
      principal = {...session.principal, availableScopes: ['own'], defaultScope: 'own'};
    }
    return {sessionToken: session.sessionToken, principal};
  }

  async postJson(pathname, payload, clientIp) {
    if (typeof this.fetchImpl !== 'function' || !this.upstream) {
      return {status: 0, ok: false, json: null, networkError: true};
    }
    let target;
    try { target = new URL(pathname, this.upstream); }
    catch { return {status: 0, ok: false, json: null, networkError: true}; }
    const headers = {'content-type': 'application/json', 'accept': 'application/json'};
    const ip = typeof clientIp === 'string' ? clientIp.trim() : '';
    if (ip) {
      headers['x-real-ip'] = ip;
      headers['x-forwarded-for'] = ip;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(100, this.timeoutMs));
    timer.unref?.();
    try {
      const response = await this.fetchImpl(target.origin + target.pathname + target.search, {
        method: 'POST', headers, body: JSON.stringify(payload), signal: controller.signal, redirect: 'error'
      });
      let json = null;
      try {
        const text = String(await response.text());
        if (text && text.length <= 1024 * 1024) json = JSON.parse(text);
      } catch {}
      return {status: Number(response.status) || 0, ok: !!response.ok, json};
    } catch {
      return {status: 0, ok: false, json: null, networkError: true};
    } finally {
      clearTimeout(timer);
    }
  }

  upstreamError(result) {
    if (!result || result.networkError || result.status === 0) return 'auth_unavailable';
    if (result.status === 429) return 'rate_limited';
    if (result.status >= 500) return 'auth_unavailable';
    if (result.status === 401 || result.status === 403 || result.status === 400) return 'invalid_credentials';
    return 'auth_unavailable';
  }

  async loginPassword({identifier, password, clientIp} = {}) {
    const userInput = cleanText(identifier, MAX_IDENTIFIER_CHARS);
    const secret = typeof password === 'string' ? password : '';
    if (!this.consumeLoginBudget(clientIp)) return {ok: false, code: 'rate_limited'};
    if (!userInput || !secret || secret.length > MAX_PASSWORD_CHARS) {
      return {ok: false, code: 'invalid_request'};
    }

    let email = userInput;
    if (this.directory && typeof this.directory.identify === 'function') {
      let identified = null;
      try { identified = await this.directory.identify(userInput); }
      catch { identified = null; }
      if (!identified || identified.ok !== true) {
        if (identified?.reason === 'directory_unavailable') return {ok: false, code: 'auth_unavailable'};
        return {ok: false, code: 'invalid_credentials'};
      }
      email = cleanText(identified.email, MAX_IDENTIFIER_CHARS);
      if (!email) return {ok: false, code: 'invalid_credentials'};
    } else if (!email.includes('@')) {
      // Username resolution requires the server-side Sub2API directory.
      return {ok: false, code: 'invalid_credentials'};
    }

    const result = await this.postJson('/api/v1/auth/login', {email, password: secret}, clientIp);
    const json = result.json;
    if (result.ok && envelopeOk(json) && json.data && typeof json.data === 'object') {
      if (json.data.requires_2fa === true) {
        const tempToken = typeof json.data.temp_token === 'string' ? json.data.temp_token : '';
        if (!tempToken) return {ok: false, code: 'auth_unavailable'};
        const challenge = this.createChallenge({tempToken, email});
        this.logEvent('dashboard-login-2fa-required', {});
        return {ok: true, requires2fa: true, challengeToken: challenge.challengeToken};
      }
      const user = sanitizeUser(json.data.user);
      if (!user) return {ok: false, code: 'auth_unavailable'};
      this.logEvent('dashboard-login-succeeded', {role: user.role, twoFactor: false});
      const completed = await this.completeLogin(user);
      return {ok: true, ...completed};
    }

    const code = this.upstreamError(result);
    this.logEvent('dashboard-login-failed', {code, twoFactor: false});
    return {ok: false, code};
  }

  async verifyTwoFactor({challengeToken, code, clientIp} = {}) {
    if (!this.consumeLoginBudget(clientIp)) return {ok: false, code: 'rate_limited'};
    const raw = typeof challengeToken === 'string' ? challengeToken : '';
    if (!raw || raw.length > 256) return {ok: false, code: 'challenge_expired', clearChallenge: true};
    const key = opaqueHash(raw);
    const challenge = this.challenges.get(key);
    if (!challenge || challenge.expiresAt <= this.now()) {
      this.challenges.delete(key);
      return {ok: false, code: 'challenge_expired', clearChallenge: true};
    }
    // Reserve the attempt before awaiting Sub2API so parallel guesses cannot
    // all observe the same counter value and exceed the five-attempt budget.
    if (challenge.attempts >= MAX_CHALLENGE_ATTEMPTS) {
      this.challenges.delete(key);
      return {ok: false, code: 'invalid_2fa', clearChallenge: true};
    }
    challenge.attempts++;
    const reservedAttempt = challenge.attempts;
    const totp = typeof code === 'string' ? code.replace(/\s+/g, '') : '';
    if (!/^\d{6}$/.test(totp)) {
      if (reservedAttempt >= MAX_CHALLENGE_ATTEMPTS) {
        this.challenges.delete(key);
        return {ok: false, code: 'invalid_2fa', clearChallenge: true};
      }
      return {ok: false, code: 'invalid_2fa'};
    }

    const result = await this.postJson('/api/v1/auth/login/2fa', {temp_token: challenge.tempToken, totp_code: totp}, clientIp);
    const json = result.json;
    if (result.ok && envelopeOk(json) && json.data && typeof json.data === 'object') {
      const user = sanitizeUser(json.data.user);
      if (user) {
        this.challenges.delete(key);
        this.logEvent('dashboard-login-succeeded', {role: user.role, twoFactor: true});
        const completed = await this.completeLogin(user);
        return {ok: true, ...completed};
      }
    }
    if (result.status === 429) {
      challenge.attempts = Math.max(0, challenge.attempts - 1);
      return {ok: false, code: 'rate_limited'};
    }
    if (result.networkError || result.status === 0 || result.status >= 500) {
      challenge.attempts = Math.max(0, challenge.attempts - 1);
      return {ok: false, code: 'auth_unavailable'};
    }
    if (reservedAttempt >= MAX_CHALLENGE_ATTEMPTS) {
      this.challenges.delete(key);
      return {ok: false, code: 'invalid_2fa', clearChallenge: true};
    }
    return {ok: false, code: 'invalid_2fa'};
  }

  logout(req) {
    const raw = readCookie(req, DASHBOARD_COOKIE);
    if (!raw || raw.length > 256) return {sessionKey: null};
    const key = opaqueHash(raw);
    const existed = this.sessions.delete(key);
    return {sessionKey: existed ? key : null};
  }

  stats() {
    this.prune();
    return {sessions: this.sessions.size, pendingChallenges: this.challenges.size};
  }
}

module.exports = {
  DashboardAuth,
  DASHBOARD_COOKIE,
  CHALLENGE_COOKIE,
  DASHBOARD_COOKIE_PATH,
  DEFAULT_SESSION_SECONDS,
  CHALLENGE_SECONDS,
  buildSessionCookie,
  buildChallengeCookie,
  readCookie,
  isHttpsRequest,
  sanitizeUser,
  tokenMatches
};
