'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DashboardAuth, DASHBOARD_COOKIE, CHALLENGE_COOKIE,
  buildSessionCookie, buildChallengeCookie
} = require('./dashboard-auth.cjs');

const ADMIN_EMAIL = 'root@example.test';
const ADMIN_USER = {id: 7, email: ADMIN_EMAIL, username: 'root', role: 'admin'};
const USER_EMAIL = 'alice@example.test';
const USER_USER = {id: 11, email: USER_EMAIL, username: 'alice', role: 'user'};

function fakeResponse(status, payload) {
  const text = payload === undefined ? '' : (typeof payload === 'string' ? payload : JSON.stringify(payload));
  return {ok: status >= 200 && status < 300, status, text: async () => text};
}

function makeDirectory(overrides = {}) {
  return {
    ready: true,
    configured: true,
    updatedAt: new Date().toISOString(),
    refreshed: 0,
    async identify(identifier) {
      if (String(identifier).includes('@')) return {ok: true, email: String(identifier).trim(), userId: null};
      if (String(identifier).toLowerCase() === 'root') return {ok: true, email: ADMIN_EMAIL, userId: '7'};
      if (String(identifier).toLowerCase() === 'alice') return {ok: true, email: USER_EMAIL, userId: '11'};
      return {ok: false, reason: 'invalid_identifier'};
    },
    describe() {
      return {configured: this.configured, ready: this.ready, updatedAt: this.updatedAt,
        status: this.ready ? 'ready' : 'syncing', userCount: 2, keyCount: 2,
        error: this.error || null};
    },
    async refreshNow() { this.refreshed++; this.updatedAt = new Date().toISOString(); return true; },
    tenantIdsForUser() { return ['a'.repeat(64)]; },
    lookupUser(id) {
      const key = String(id);
      if (key === '7') return {userId: 7, email: ADMIN_EMAIL, username: 'root', role: 'admin', isAdmin: true, status: 'active'};
      if (key === '11') return {userId: 11, email: USER_EMAIL, username: 'alice', role: 'user', isAdmin: false, status: 'active'};
      return null;
    },
    ...overrides
  };
}

function makeFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : null;
    calls.push({url, options, body});
    return handler(url, options, body);
  };
  return {fetchImpl, calls};
}

function authWith({fetchImpl, directory = makeDirectory(), ...options} = {}) {
  const logs = [];
  const auth = new DashboardAuth({
    directory,
    upstream: 'http://sub2api.test:8080',
    fetchImpl: fetchImpl || makeFetch(() => fakeResponse(401, {code: 401, message: 'invalid email or password'})).fetchImpl,
    loginPerMinute: 50,
    globalLoginPerMinute: 200,
    log: (event, data) => logs.push({event, data}),
    ...options
  });
  return {auth, logs, directory};
}

function requestWithCookie(cookieValue, name = DASHBOARD_COOKIE, extra = {}) {
  return {headers: {cookie: name + '=' + encodeURIComponent(cookieValue), ...extra}, socket: {}};
}

test('email login verifies against Sub2API and returns only an opaque HttpOnly session', async () => {
  const {fetchImpl, calls} = makeFetch(async (url, options, body) => {
    assert.match(url, /\/api\/v1\/auth\/login$/);
    assert.equal(body.email, ADMIN_EMAIL);
    assert.equal(body.password, 'correct horse battery staple');
    assert.equal(options.headers['x-real-ip'], '203.0.113.20');
    return fakeResponse(200, {code: 0, message: 'success', data: {
      access_token: 'ACCESS-TOKEN-SECRET', refresh_token: 'REFRESH-TOKEN-SECRET', token_type: 'Bearer', expires_in: 86400, user: ADMIN_USER
    }});
  });
  const {auth, logs} = authWith({fetchImpl, dashboardToken: 'operator-token-0123456789abcdef'});
  const result = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'correct horse battery staple', clientIp: '203.0.113.20'});
  assert.equal(result.ok, true);
  assert.equal(result.requires2fa, undefined);
  assert.equal(result.principal.kind, 'user');
  assert.equal(result.principal.isAdmin, true);
  assert.deepEqual(result.principal.availableScopes, ['own', 'all']);
  assert.equal(result.principal.defaultScope, 'all');
  assert.equal(result.principal.user.displayName, 'root (' + ADMIN_EMAIL + ')');
  assert.match(result.sessionToken, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(result.sessionToken.includes('ACCESS-TOKEN'), false);

  const sessionCookie = buildSessionCookie({headers: {'x-forwarded-proto': 'https'}}, result.sessionToken, {sessionSeconds: 43200});
  for (const attribute of ['Path=/__remote_filter__/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=43200', 'Secure']) {
    assert.equal(sessionCookie.includes(attribute), true, attribute);
  }
  assert.equal(sessionCookie.includes(result.sessionToken), true);
  assert.equal(sessionCookie.includes('operator-token'), false);

  const principal = auth.authenticate(requestWithCookie(result.sessionToken));
  assert.equal(principal.user.email, ADMIN_EMAIL);
  assert.equal(principal.sessionKey, result.principal.sessionKey);
  const exported = JSON.stringify(auth.stats());
  assert.equal(exported.includes(result.sessionToken), false);
  assert.equal(JSON.stringify(logs).includes('correct horse battery staple'), false);
  assert.equal(JSON.stringify(logs).includes('ACCESS-TOKEN-SECRET'), false);
  assert.equal(JSON.stringify(logs).includes('REFRESH-TOKEN-SECRET'), false);
  assert.equal(calls.length, 1);
});

test('username resolves to the canonical email before Sub2API login; role is taken from the verified response', async () => {
  const {fetchImpl, calls} = makeFetch(async (url, options, body) => {
    assert.equal(body.email, USER_EMAIL);
    return fakeResponse(200, {code: 0, data: {access_token: 'token', user: USER_USER}});
  });
  const {auth} = authWith({fetchImpl});
  const result = await auth.loginPassword({identifier: 'ALICE', password: 'pw', clientIp: '198.51.100.8'});
  assert.equal(result.ok, true);
  assert.equal(result.principal.isAdmin, false);
  assert.deepEqual(result.principal.availableScopes, ['own']);
  assert.equal(result.principal.defaultScope, 'own');
  assert.equal(calls[0].body.email, USER_EMAIL);
  assert.equal(auth.authenticate(requestWithCookie(result.sessionToken)).user.email, USER_EMAIL);
});

test('wrong credentials, unknown usernames and directory outages fail closed without leaking upstream detail', async () => {
  const bad = makeFetch(() => fakeResponse(401, {code: 401, message: 'invalid email or password', reason: 'INVALID_CREDENTIALS'})).fetchImpl;
  let {auth, logs} = authWith({fetchImpl: bad});
  let result = await auth.loginPassword({identifier: 'nobody@example.test', password: 'wrong', clientIp: '192.0.2.1'});
  assert.deepEqual(result, {ok: false, code: 'invalid_credentials'});
  assert.equal(JSON.stringify(logs).includes('nobody@example.test'), false);

  const unknownUser = makeFetch(() => fakeResponse(200, {code: 0, data: {access_token: 'x', user: USER_USER}}));
  ({auth} = authWith({fetchImpl: unknownUser.fetchImpl}));
  result = await auth.loginPassword({identifier: 'does-not-exist', password: 'pw', clientIp: '192.0.2.2'});
  assert.deepEqual(result, {ok: false, code: 'invalid_credentials'});
  assert.equal(unknownUser.calls.length, 0, 'unknown usernames must not reach the password endpoint');

  const unavailable = makeDirectory({
    ready: false, updatedAt: null,
    async identify(identifier) {
      return String(identifier).includes('@') ? {ok: true, email: String(identifier)} : {ok: false, reason: 'directory_unavailable'};
    }
  });
  const offline = makeFetch(() => fakeResponse(500, {code: 500, message: 'down'}));
  ({auth} = authWith({fetchImpl: offline.fetchImpl, directory: unavailable}));
  result = await auth.loginPassword({identifier: 'someone', password: 'pw', clientIp: '192.0.2.3'});
  assert.deepEqual(result, {ok: false, code: 'auth_unavailable'});

  // Email login still reaches Sub2API when the directory is unavailable.
  const emailToSub2api = makeFetch(() => fakeResponse(401, {code: 401, message: 'bad'}));
  ({auth} = authWith({fetchImpl: emailToSub2api.fetchImpl, directory: unavailable}));
  result = await auth.loginPassword({identifier: 'someone@example.test', password: 'pw', clientIp: '192.0.2.3'});
  assert.deepEqual(result, {ok: false, code: 'invalid_credentials'});
  assert.equal(emailToSub2api.calls.length, 1);

  const rateLimited = makeFetch(() => fakeResponse(429, {code: 429, message: 'too many'}));
  ({auth} = authWith({fetchImpl: rateLimited.fetchImpl}));
  result = await auth.loginPassword({identifier: 'someone@example.test', password: 'pw', clientIp: '192.0.2.4'});
  assert.deepEqual(result, {ok: false, code: 'rate_limited'});
});

test('two-factor login keeps the Sub2API temp token server-side and completes with a 6-digit code', async () => {
  const seen = [];
  const {fetchImpl} = makeFetch(async (url, options, body) => {
    seen.push({url, body});
    if (url.endsWith('/api/v1/auth/login')) {
      return fakeResponse(200, {code: 0, data: {requires_2fa: true, temp_token: 'TEMP-TOKEN-SECRET', user_email_masked: 'r***@example.test'}});
    }
    if (url.endsWith('/api/v1/auth/login/2fa')) {
      assert.equal(body.temp_token, 'TEMP-TOKEN-SECRET');
      assert.equal(body.totp_code, '123456');
      return fakeResponse(200, {code: 0, data: {access_token: 'ACCESS-2FA-SECRET', user: ADMIN_USER}});
    }
    throw new Error('unexpected URL');
  });
  const {auth, logs} = authWith({fetchImpl});
  const first = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.5'});
  assert.equal(first.ok, true);
  assert.equal(first.requires2fa, true);
  assert.equal(typeof first.challengeToken, 'string');
  assert.equal(first.sessionToken, undefined);
  assert.equal(JSON.stringify(first).includes('TEMP-TOKEN-SECRET'), false);
  assert.equal(auth.authenticate(requestWithCookie(first.challengeToken, CHALLENGE_COOKIE)), null);
  assert.equal(auth.hasPendingChallenge(requestWithCookie(first.challengeToken, CHALLENGE_COOKIE)), true);

  const invalid = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '12345', clientIp: '203.0.113.5'});
  assert.equal(invalid.ok, false);
  assert.equal(invalid.code, 'invalid_2fa');
  assert.notEqual(invalid.clearChallenge, true);

  const done = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '123456', clientIp: '203.0.113.5'});
  assert.equal(done.ok, true);
  assert.equal(done.principal.kind, 'user');
  assert.equal(auth.authenticate(requestWithCookie(done.sessionToken)).user.email, ADMIN_EMAIL);
  assert.equal(auth.hasPendingChallenge(requestWithCookie(first.challengeToken, CHALLENGE_COOKIE)), false);
  const replay = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '123456', clientIp: '203.0.113.5'});
  assert.equal(replay.ok, false);
  assert.equal(replay.code, 'challenge_expired');
  assert.equal(JSON.stringify(logs).includes('TEMP-TOKEN-SECRET'), false);
  assert.equal(JSON.stringify(logs).includes('ACCESS-2FA-SECRET'), false);
  assert.equal(seen.filter(call => call.url.endsWith('/login/2fa')).length, 1);
});

test('two-factor challenges expire and are discarded after repeated bad codes', async () => {
  let clock = 1_700_000_000_000;
  const {fetchImpl} = makeFetch(async url => {
    if (url.endsWith('/api/v1/auth/login')) {
      return fakeResponse(200, {code: 0, data: {requires_2fa: true, temp_token: 'temp'}});
    }
    return fakeResponse(401, {code: 401, message: 'invalid code'});
  });
  let {auth} = authWith({fetchImpl, now: () => clock});
  let first = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.6'});
  for (let attempt = 0; attempt < 5; attempt++) {
    const result = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '000000', clientIp: '203.0.113.6'});
    assert.equal(result.code, 'invalid_2fa');
    if (attempt === 4) assert.equal(result.clearChallenge, true);
  }
  const afterLock = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '000000', clientIp: '203.0.113.6'});
  assert.equal(afterLock.code, 'challenge_expired');

  ({auth} = authWith({fetchImpl, now: () => clock}));
  first = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.7'});
  clock += 5 * 60 * 1000 + 1;
  const expired = await auth.verifyTwoFactor({challengeToken: first.challengeToken, code: '123456', clientIp: '203.0.113.7'});
  assert.equal(expired.ok, false);
  assert.equal(expired.code, 'challenge_expired');
  assert.equal(expired.clearChallenge, true);
});

test('sessions expire and logout revokes them; master token is Bearer-only and never a browser fallback', async () => {
  let clock = 10_000_000;
  const token = 'operator-token-0123456789abcdef';
  const {auth} = authWith({
    fetchImpl: makeFetch(() => fakeResponse(200, {code: 0, data: {access_token: 'x', user: USER_USER}})).fetchImpl,
    dashboardToken: token, sessionSeconds: 300, now: () => clock
  });
  const login = await auth.loginPassword({identifier: USER_EMAIL, password: 'pw', clientIp: '192.0.2.50'});
  assert.equal(login.ok, true);
  assert.equal(auth.sessionStillValid(login.principal), true);
  assert.equal(auth.authenticate({headers: {authorization: 'Bearer ' + token}}).kind, 'operator');
  assert.equal(auth.authenticate({headers: {authorization: 'Bearer wrong-token-0123456789'}}), null);
  assert.equal(auth.authenticate({headers: {cookie: DASHBOARD_COOKIE + '=' + encodeURIComponent(login.sessionToken), authorization: 'Bearer wrong-token'}}), null,
    'invalid bearer must not fall back to the cookie');
  assert.equal(auth.authenticate(requestWithCookie(token)), null, 'the operator token is not accepted as a cookie');
  assert.equal(auth.authenticate({headers: {cookie: DASHBOARD_COOKIE + '=' + encodeURIComponent(login.sessionToken)}}).kind, 'user');

  clock += 301_000;
  assert.equal(auth.sessionStillValid(login.principal), false);
  assert.equal(auth.authenticate(requestWithCookie(login.sessionToken)), null);

  const second = await auth.loginPassword({identifier: USER_EMAIL, password: 'pw', clientIp: '192.0.2.51'});
  const logout = auth.logout(requestWithCookie(second.sessionToken));
  assert.equal(logout.sessionKey, second.principal.sessionKey);
  assert.equal(auth.authenticate(requestWithCookie(second.sessionToken)), null);
  assert.equal(auth.sessionStillValid(second.principal), false);
});

test('login rate limiting and invalid inputs are bounded without calling Sub2API', async () => {
  const {fetchImpl, calls} = makeFetch(() => fakeResponse(401, {code: 401}));
  const {auth} = authWith({fetchImpl, loginPerMinute: 2, globalLoginPerMinute: 10});
  const first = await auth.loginPassword({identifier: 'a@example.test', password: 'x', clientIp: '198.51.100.10'});
  const second = await auth.loginPassword({identifier: 'a@example.test', password: 'x', clientIp: '198.51.100.10'});
  const third = await auth.loginPassword({identifier: 'a@example.test', password: 'x', clientIp: '198.51.100.10'});
  assert.equal(first.code, 'invalid_credentials');
  assert.equal(second.code, 'invalid_credentials');
  assert.equal(third.code, 'rate_limited');
  assert.equal(calls.length, 2, 'rate-limited attempts must not reach Sub2API');

  const otherIp = await auth.loginPassword({identifier: 'a@example.test', password: 'x', clientIp: '198.51.100.11'});
  assert.equal(otherIp.code, 'invalid_credentials');
  const empty = await auth.loginPassword({identifier: '', password: '', clientIp: '198.51.100.12'});
  assert.equal(empty.code, 'invalid_request');
});

test('cookie helpers enforce path, SameSite, HttpOnly, expiry and optional Secure', () => {
  const http = buildSessionCookie({headers: {}}, 'opaque', {sessionSeconds: 123});
  assert.equal(http, 'cpa_remote_dashboard=opaque; Path=/__remote_filter__/; HttpOnly; SameSite=Strict; Max-Age=123');
  const https = buildSessionCookie({headers: {'x-forwarded-proto': 'https'}}, 'opaque', {clear: true});
  assert.match(https, /^cpa_remote_dashboard=;/);
  assert.match(https, /Max-Age=0/);
  assert.match(https, /; Secure$/);
  const challenge = buildChallengeCookie({socket: {encrypted: true}}, 'challenge');
  assert.match(challenge, /^cpa_remote_login=/);
  assert.match(challenge, /Max-Age=300/);
  assert.match(challenge, /; Secure$/);
});

test('existing sessions are revalidated for role changes, deletion and a stale directory', async () => {
  let role = 'admin';
  let present = true;
  let status = 'active';
  let directoryStatus = 'ready';
  const directory = makeDirectory({
    lookupUser(id) {
      if (!present) return null;
      const key = String(id);
      if (key === '7') return {userId: 7, email: ADMIN_EMAIL, username: 'root', role, isAdmin: role === 'admin', status};
      if (key === '11') return {userId: 11, email: USER_EMAIL, username: 'alice', role: 'user', isAdmin: false, status};
      return null;
    },
    describe() {
      return {configured: true, ready: directoryStatus === 'ready', status: directoryStatus,
        updatedAt: new Date().toISOString(), userCount: present ? 2 : 1, keyCount: 2,
        mappedTenantCount: 2, ambiguousTenantCount: 0, error: null};
    }
  });
  const {fetchImpl} = makeFetch(async () => fakeResponse(200, {code: 0, data: {access_token: 'x', user: ADMIN_USER}}));
  const {auth} = authWith({fetchImpl, directory});
  const login = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.30'});
  assert.equal(login.ok, true);
  assert.deepEqual(login.principal.availableScopes, ['own', 'all']);
  const cookie = requestWithCookie(login.sessionToken);

  role = 'user';
  let principal = auth.authenticate(cookie);
  assert.equal(principal.isAdmin, false);
  assert.deepEqual(principal.availableScopes, ['own']);
  assert.equal(auth.sessionStillValid(principal, 'all'), false);
  assert.equal(auth.sessionStillValid(principal, 'own'), true);

  role = 'admin';
  directoryStatus = 'degraded';
  principal = auth.authenticate(cookie);
  // No fresh mapping: the last verified role remains (here, the demoted user)
  // and admin-all stays unavailable until a successful refresh proves otherwise.
  assert.equal(principal.isAdmin, false);
  assert.deepEqual(principal.availableScopes, ['own'], 'a stale directory cannot authorize admin-all');
  assert.equal(auth.sessionStillValid(principal, 'all'), false);

  directoryStatus = 'ready';
  principal = auth.authenticate(cookie);
  assert.deepEqual(principal.availableScopes, ['own', 'all']);
  assert.equal(auth.sessionStillValid(principal, 'all'), true);

  status = 'disabled';
  assert.equal(auth.authenticate(cookie), null);
  assert.equal(auth.authenticate(cookie), null, 'the revoked session stays invalid');
  assert.equal(auth.sessionStillValid(principal, 'own'), false);

  // Deleted users are also revoked. A fresh login works while present, then
  // disappears from the directory on the next request.
  status = 'active';
  present = true;
  const again = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.31'});
  assert.deepEqual(again.principal.availableScopes, ['own', 'all']);
  present = false;
  assert.equal(auth.authenticate(requestWithCookie(again.sessionToken)), null);
});

test('parallel TOTP guesses cannot exceed the five-attempt challenge budget', async () => {
  let twoFactorCalls = 0;
  const {fetchImpl} = makeFetch(async (url) => {
    if (url.endsWith('/api/v1/auth/login')) {
      return fakeResponse(200, {code: 0, data: {requires_2fa: true, temp_token: 'temp-parallel'}});
    }
    if (url.endsWith('/api/v1/auth/login/2fa')) {
      twoFactorCalls++;
      await new Promise(resolve => setTimeout(resolve, 20));
      return fakeResponse(400, {code: 400, message: 'invalid code'});
    }
    throw new Error('unexpected URL');
  });
  const {auth} = authWith({fetchImpl, loginPerMinute: 100, globalLoginPerMinute: 500});
  const challenge = await auth.loginPassword({identifier: ADMIN_EMAIL, password: 'pw', clientIp: '203.0.113.90'});
  assert.equal(challenge.requires2fa, true);
  const attempts = await Promise.all(Array.from({length: 6}, (_, index) =>
    auth.verifyTwoFactor({challengeToken: challenge.challengeToken, code: String(100000 + index), clientIp: '203.0.113.90'})));
  assert.equal(twoFactorCalls, 5, 'only five guesses may reach Sub2API for one challenge');
  assert.equal(attempts.every(result => result.ok === false && result.code === 'invalid_2fa'), true);
  assert.equal(attempts.filter(result => result.clearChallenge === true).length >= 1, true);
  const after = await auth.verifyTwoFactor({challengeToken: challenge.challengeToken, code: '123456', clientIp: '203.0.113.90'});
  assert.equal(after.code, 'challenge_expired');
  assert.equal(twoFactorCalls, 5);
});
