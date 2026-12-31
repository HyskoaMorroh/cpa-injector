'use strict';

// Deterministic tests for the Sub2API user directory. Every case uses an
// ephemeral loopback HTTP server (or an injected fetch); no real Sub2API is
// contacted and no runtime config, state or data files are touched.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {createHash} = require('node:crypto');
const {Sub2apiDirectory, tenantIdForKey, TENANT_SALT} = require('./sub2api-directory.cjs');
const {listenTestServer} = require('./test-loopback.cjs');

const ADMIN_KEY = 'admin-secret-key-directory-0123456789abcdef';
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

const ALICE = {id: 1, email: 'Alice@Example.com', username: 'Alice', role: 'user'};
const BOB = {id: 2, email: 'bob@example.com', username: 'bobby', role: 'admin'};
const CAROL = {id: 3, email: 'carol@example.com', username: '  carol  ', role: 'user'};
const ALICE_KEY_1 = 'sk-alice-valid-key-0001';
const ALICE_KEY_2 = 'sk-alice-valid-key-0002';
const BOB_KEY = 'sk-bob-valid-key-0001';
const CAROL_KEY = 'sk-carol-valid-key-0001';

function user(id, email, username, role = 'user') {
  return {id, email, username, role};
}

function keyItem(userId, rawKey, id, name, extra = {}) {
  return {id, user_id: userId, key: rawKey, name, ...extra};
}

function tenantOf(rawKey) {
  return createHash('sha256').update('cpa-remote-tenant-v1\0' + rawKey).digest('hex');
}

async function waitFor(predicate, {timeoutMs = 4000, intervalMs = 10, label = 'condition'} = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await predicate();
    if (value) return value;
    await wait(intervalMs);
  }
  throw new Error('Timed out waiting for ' + label);
}

// Minimal Sub2API admin API stub. It records every request (so tests can
// assert auth headers, query shape and pagination) and can inject failures.
function createFixture(config = {}) {
  const state = {
    users: Array.isArray(config.users) ? config.users : [],
    keysByUser: config.keysByUser && typeof config.keysByUser === 'object' ? config.keysByUser : {},
    userPageSize: config.userPageSize ?? 1000,
    keyPageSize: config.keyPageSize ?? 1000,
    delayMs: config.delayMs ?? 0,
    keyDelayMs: config.keyDelayMs ?? config.delayMs ?? 0,
    usersStatus: config.usersStatus ?? 0,
    usersEnvelopeCode: config.usersEnvelopeCode ?? 0,
    usersMalformed: config.usersMalformed === true,
    usersInvalidJson: config.usersInvalidJson === true,
    keysStatusFor: typeof config.keysStatusFor === 'function' ? config.keysStatusFor : null,
    keysEnvelopeCodeFor: typeof config.keysEnvelopeCodeFor === 'function' ? config.keysEnvelopeCodeFor : null,
    keysMalformedFor: new Set((config.keysMalformedFor ?? []).map(String)),
    requests: [],
    activeKeyRequests: 0,
    maxActiveKeyRequests: 0
  };
  const sendRaw = (res, status, body) => {
    res.writeHead(status, {'content-type': 'application/json', 'content-length': Buffer.byteLength(body)});
    res.end(body);
  };
  const send = (res, status, payload) => {
    sendRaw(res, status, JSON.stringify(payload));
  };
  const pageOf = (items, page, size) => {
    const pageNumber = Math.max(1, Number(page) || 1);
    const pageSize = Math.max(1, Number(size) || 1);
    const start = (pageNumber - 1) * pageSize;
    return {
      items: items.slice(start, start + pageSize),
      total: items.length,
      page: pageNumber,
      page_size: pageSize,
      pages: Math.max(1, Math.ceil(items.length / pageSize))
    };
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const query = Object.fromEntries(url.searchParams);
    state.requests.push({method: req.method, url: req.url, pathname: url.pathname, query, headers: {...req.headers}});
    const usersPath = url.pathname === '/api/v1/admin/users';
    const keysMatch = /^\/api\/v1\/admin\/users\/([^/]+)\/api-keys$/.exec(url.pathname);
    if (!usersPath && !keysMatch) {
      send(res, 404, {code: 404, message: 'not found', data: null});
      return;
    }
    if (req.headers['x-api-key'] !== ADMIN_KEY) {
      send(res, 401, {code: 401, message: 'unauthorized', data: null});
      return;
    }
    if (usersPath) {
      if (state.delayMs) await wait(state.delayMs);
      if (state.usersStatus) {
        send(res, state.usersStatus, {code: state.usersStatus, message: 'failure', data: null});
        return;
      }
      if (state.usersInvalidJson) {
        sendRaw(res, 200, '{"code":0,"message":"success","data":');
        return;
      }
      if (state.usersEnvelopeCode) {
        send(res, 200, {code: state.usersEnvelopeCode, message: 'failure', data: null});
        return;
      }
      if (state.usersMalformed) {
        send(res, 200, {code: 0, message: 'success', data: {items: 'not-an-array', total: 1, pages: 1}});
        return;
      }
      send(res, 200, {code: 0, message: 'success', data: pageOf(state.users, query.page, state.userPageSize)});
      return;
    }
    const userId = decodeURIComponent(keysMatch[1]);
    state.activeKeyRequests += 1;
    state.maxActiveKeyRequests = Math.max(state.maxActiveKeyRequests, state.activeKeyRequests);
    try {
      if (state.keyDelayMs) await wait(state.keyDelayMs);
      const status = state.keysStatusFor ? state.keysStatusFor(userId) : 0;
      if (status) {
        send(res, status, {code: status, message: 'failure', data: null});
        return;
      }
      if (state.keysMalformedFor.has(userId)) {
        send(res, 200, {code: 0, message: 'success', data: {items: 'not-an-array'}});
        return;
      }
      const envelopeCode = state.keysEnvelopeCodeFor ? state.keysEnvelopeCodeFor(userId) : 0;
      if (envelopeCode) {
        send(res, 200, {code: envelopeCode, message: 'failure', data: null});
        return;
      }
      const items = Array.isArray(state.keysByUser[userId]) ? state.keysByUser[userId] : [];
      send(res, 200, {code: 0, message: 'success', data: pageOf(items, query.page, state.keyPageSize)});
    } finally {
      state.activeKeyRequests -= 1;
    }
  });
  return {server, state};
}

async function setup(t, fixtureConfig = {}, directoryOptions = {}) {
  const fixture = createFixture(fixtureConfig);
  const origin = await listenTestServer(fixture.server);
  const logs = [];
  const dir = new Sub2apiDirectory({
    upstream: origin,
    adminKey: ADMIN_KEY,
    timeoutMs: 2000,
    refreshIntervalMs: 60000,
    log: (event, data) => logs.push({event, data}),
    ...directoryOptions
  });
  t.after(async () => {
    dir.stop();
    await new Promise(resolve => {
      fixture.server.close(() => resolve());
      fixture.server.closeAllConnections?.();
    });
  });
  return {dir, logs, fixture, origin};
}

test('tenantIdForKey matches the existing SHA-256 tenant derivation', () => {
  assert.equal(TENANT_SALT, 'cpa-remote-tenant-v1');
  for (const rawKey of ['sk-test-tenant-secret-1', 'sk-another-key-0002', '', 'key with spaces']) {
    const expected = createHash('sha256').update('cpa-remote-tenant-v1\0' + rawKey).digest('hex');
    const actual = tenantIdForKey(rawKey);
    assert.equal(actual, expected);
    assert.match(actual, /^[a-f0-9]{64}$/);
  }
  assert.notEqual(tenantIdForKey('sk-test-tenant-secret-1'), tenantIdForKey('sk-test-tenant-secret-2'));
  assert.equal(tenantIdForKey('sk-test-tenant-secret-1').includes('sk-test'), false);
  assert.throws(() => tenantIdForKey(null), TypeError);
  assert.throws(() => tenantIdForKey(undefined), TypeError);
});

test('refreshNow paginates users and keys, maps owners, and resolves usernames and emails', async t => {
  const {dir, logs, fixture, origin} = await setup(t, {
    users: [ALICE, BOB, CAROL],
    userPageSize: 2,
    keyPageSize: 1,
    keysByUser: {
      '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main'), keyItem(1, ALICE_KEY_2, 102, 'alice-backup')],
      '2': [keyItem(2, BOB_KEY, 201, 'bob-main')],
      '3': [keyItem(3, CAROL_KEY, 301, 'carol-main')]
    }
  });
  assert.equal(await dir.refreshNow(), true);

  const status = dir.describe();
  assert.equal(status.configured, true);
  assert.equal(status.status, 'ready');
  assert.equal(status.ready, true);
  assert.equal(status.error, null);
  assert.equal(status.userCount, 3);
  assert.equal(status.keyCount, 4);
  assert.equal(status.mappedTenantCount, 4);
  assert.equal(status.ambiguousTenantCount, 0);
  assert.equal(status.refreshIntervalMs, 60000);
  assert.ok(Number.isFinite(Date.parse(status.updatedAt)));
  assert.ok(Number.isFinite(Date.parse(status.lastAttemptAt)));
  assert.ok(Date.parse(status.lastAttemptAt) <= Date.parse(status.updatedAt));

  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const requests = fixture.state.requests;
  assert.equal(requests.length, 6);
  for (const request of requests) {
    assert.equal(request.method, 'GET');
    assert.equal(request.headers['x-api-key'], ADMIN_KEY);
    assert.equal(request.headers.accept, 'application/json');
    assert.equal(request.headers.authorization, undefined);
    assert.equal(request.url.includes(ADMIN_KEY), false);
    assert.equal(request.url.includes('sk-'), false);
    assert.match(request.pathname, /^\/api\/v1\/admin\//);
    assert.equal(request.url.startsWith('/api/v1/admin/'), true);
  }
  const usersRequests = requests.filter(request => request.pathname === '/api/v1/admin/users');
  assert.deepEqual(usersRequests.map(request => request.query.page), ['1', '2']);
  for (const request of usersRequests) {
    assert.equal(request.query.page_size, '1000');
    assert.equal(request.query.include_subscriptions, 'false');
  }
  const keyRequests = requests.filter(request => request.pathname.endsWith('/api-keys'));
  assert.equal(keyRequests.length, 4);
  for (const request of keyRequests) {
    assert.equal(request.query.page_size, '1000');
    assert.equal(Object.hasOwn(request.query, 'include_subscriptions'), false);
  }
  const aliceKeyRequests = keyRequests.filter(request => request.pathname === '/api/v1/admin/users/1/api-keys');
  assert.deepEqual(aliceKeyRequests.map(request => request.query.page), ['1', '2']);
  assert.equal(keyRequests.filter(request => request.pathname === '/api/v1/admin/users/2/api-keys').length, 1);
  assert.equal(keyRequests.filter(request => request.pathname === '/api/v1/admin/users/3/api-keys').length, 1);

  const alice1Tenant = tenantIdForKey(ALICE_KEY_1);
  const alice2Tenant = tenantIdForKey(ALICE_KEY_2);
  const bobTenant = tenantIdForKey(BOB_KEY);
  const carolTenant = tenantIdForKey(CAROL_KEY);
  assert.equal(alice1Tenant, tenantOf(ALICE_KEY_1));
  assert.deepEqual(dir.lookupTenant(alice1Tenant), {
    userId: 1, email: 'Alice@Example.com', username: 'Alice', role: 'user',
    isAdmin: false, keyId: 101, keyName: 'alice-main'
  });
  const bobOwner = dir.lookupTenant(bobTenant);
  assert.equal(bobOwner.userId, 2);
  assert.equal(bobOwner.role, 'admin');
  assert.equal(bobOwner.isAdmin, true);
  assert.equal(bobOwner.keyName, 'bob-main');
  assert.equal(dir.lookupTenant(carolTenant).username, 'carol');
  assert.equal(dir.lookupTenant(carolTenant).isAdmin, false);
  assert.equal(dir.lookupTenant(tenantIdForKey('sk-unknown-key-0001')), null);
  assert.equal(dir.lookupTenant(''), null);
  assert.equal(dir.lookupTenant(null), null);
  assert.equal(dir.lookupTenant(123), null);

  assert.deepEqual(dir.tenantIds(), [alice1Tenant, alice2Tenant, bobTenant, carolTenant]);
  assert.deepEqual(dir.tenantIdsForUser(1), [alice1Tenant, alice2Tenant]);
  assert.deepEqual(dir.tenantIdsForUser('1'), [alice1Tenant, alice2Tenant]);
  assert.deepEqual(dir.tenantIdsForUser(2), [bobTenant]);
  assert.deepEqual(dir.tenantIdsForUser(999), []);
  assert.deepEqual(dir.tenantIdsForUser(''), []);
  const tenantIdsCopy = dir.tenantIds();
  tenantIdsCopy.pop();
  assert.equal(dir.tenantIds().length, 4);
  const userTenantsCopy = dir.tenantIdsForUser(1);
  userTenantsCopy.push('extra');
  assert.deepEqual(dir.tenantIdsForUser(1), [alice1Tenant, alice2Tenant]);
  assert.equal(dir.hasUser(1), true);
  assert.equal(dir.hasUser('2'), true);
  assert.equal(dir.hasUser(999), false);
  assert.equal(dir.userCount, 3);
  assert.equal(dir.lookupUser(1).email, 'Alice@Example.com');
  assert.equal(dir.lookupUser(2).isAdmin, true);
  assert.equal(dir.lookupUser(2).status, null);
  assert.equal(dir.lookupUser(999), null);
  assert.equal(dir.lookupUser(''), null);
  const ownerMap = dir.tenantOwners();
  assert.equal(ownerMap[alice1Tenant], 1);
  assert.equal(ownerMap[alice2Tenant], 1);
  assert.equal(ownerMap[bobTenant], 2);
  assert.equal(ownerMap[carolTenant], 3);
  ownerMap[alice1Tenant] = 999;
  assert.equal(dir.tenantOwners()[alice1Tenant], 1, 'tenantOwners returns a copy');

  const ownerCopy = dir.lookupTenant(alice1Tenant);
  ownerCopy.email = 'tampered@example.com';
  ownerCopy.isAdmin = true;
  assert.equal(dir.lookupTenant(alice1Tenant).email, 'Alice@Example.com');
  assert.equal(dir.lookupTenant(alice1Tenant).isAdmin, false);

  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.deepEqual(await dir.identify('  AlIcE  '), {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.deepEqual(await dir.identify('bobby'), {ok: true, email: 'bob@example.com', userId: 2});
  assert.deepEqual(await dir.identify('carol'), {ok: true, email: 'carol@example.com', userId: 3});
  assert.deepEqual(await dir.identify(' Alice@Example.com '), {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.deepEqual(await dir.identify('ALICE@EXAMPLE.COM'), {ok: true, email: 'ALICE@EXAMPLE.COM', userId: 1});
  assert.deepEqual(await dir.identify('nobody@example.com'), {ok: true, email: 'nobody@example.com', userId: null});
  assert.equal(fixture.state.requests.length, 6);

  assert.equal(logs.length, 1);
  assert.equal(logs[0].event, 'sub2api-directory-refreshed');
  assert.deepEqual(logs[0].data, {
    userCount: 3, keyCount: 4, mappedTenantCount: 4, ambiguousTenantCount: 0,
    skippedUserCount: 0, skippedKeyCount: 0, durationMs: logs[0].data.durationMs
  });
  assert.equal(Number.isInteger(logs[0].data.durationMs) && logs[0].data.durationMs >= 0, true);
});

test('identify refreshes once for a username missing from a ready directory', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  });
  assert.equal(await dir.refreshNow(), true);
  const userRequestCount = () => fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users').length;
  assert.equal(userRequestCount(), 1);

  const dave = user(4, 'dave@example.com', 'Dave', 'user');
  fixture.state.users = [ALICE, dave];
  fixture.state.keysByUser = {
    '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')],
    '4': [keyItem(4, 'sk-dave-valid-key-0001', 401, 'dave-main')]
  };
  assert.deepEqual(await dir.identify('dave'), {ok: true, email: 'dave@example.com', userId: 4});
  assert.equal(userRequestCount(), 2);

  assert.deepEqual(await dir.identify('nobody'), {ok: false, reason: 'invalid_identifier'});
  assert.equal(userRequestCount(), 3);
  assert.equal(dir.describe().status, 'ready');

  // A matching username resolves from the loaded mapping without another refresh.
  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.equal(userRequestCount(), 3);
});

test('ambiguous usernames fail closed while email login still resolves', async t => {
  const sharedOne = user(20, 'shared-one@example.com', 'SharedName', 'user');
  const sharedTwo = user(21, 'shared-two@example.com', ' sharedname ', 'user');
  const unique = user(22, 'unique@example.com', 'UniqueName', 'admin');
  const {dir, logs, fixture} = await setup(t, {
    users: [sharedOne, sharedTwo, unique],
    keysByUser: {
      '20': [keyItem(20, 'sk-shared-one-key-0001', 2001, 'shared-one')],
      '21': [keyItem(21, 'sk-shared-two-key-0001', 2101, 'shared-two')],
      '22': [keyItem(22, 'sk-unique-user-key-0001', 2201, 'unique')]
    }
  });
  assert.equal(await dir.refreshNow(), true);
  const userRequestCount = () => fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users').length;
  assert.equal(userRequestCount(), 1);

  assert.deepEqual(await dir.identify('sharedname'), {ok: false, reason: 'invalid_identifier'});
  assert.deepEqual(await dir.identify('SHAREDNAME'), {ok: false, reason: 'invalid_identifier'});
  assert.deepEqual(await dir.identify('  SharedName  '), {ok: false, reason: 'invalid_identifier'});
  // Ambiguous usernames never trigger a refresh or reveal that they exist.
  assert.equal(userRequestCount(), 1);
  assert.deepEqual(await dir.identify('UniqueName'), {ok: true, email: 'unique@example.com', userId: 22});
  assert.deepEqual(await dir.identify('  uniqueName  '), {ok: true, email: 'unique@example.com', userId: 22});
  assert.deepEqual(await dir.identify('shared-one@example.com'), {ok: true, email: 'shared-one@example.com', userId: 20});
  assert.deepEqual(await dir.identify('shared-two@example.com'), {ok: true, email: 'shared-two@example.com', userId: 21});
  assert.equal(userRequestCount(), 1);
  assert.equal(dir.lookupTenant(tenantOf('sk-shared-one-key-0001')).email, 'shared-one@example.com');
  assert.equal(JSON.stringify(logs).toLowerCase().includes('sharedname'), false);
  assert.equal(JSON.stringify(logs).toLowerCase().includes('uniquename'), false);
});

test('duplicate raw keys across users are ambiguous and excluded from both own views', async t => {
  const sharedKey = 'sk-shared-duplicate-key-0001';
  const aliceOwn = 'sk-alice-own-key-0001';
  const bobOwn = 'sk-bob-own-key-0001';
  const carolDup = 'sk-carol-duplicate-key-0001';
  const {dir, logs} = await setup(t, {
    users: [
      user(1, 'alice@example.com', 'alice', 'user'),
      user(2, 'bob@example.com', 'bob', 'user'),
      user(3, 'carol@example.com', 'carol', 'user')
    ],
    keysByUser: {
      '1': [keyItem(1, sharedKey, 101, 'shared-alice'), keyItem(1, aliceOwn, 102, 'alice-own')],
      '2': [keyItem(2, sharedKey, 201, 'shared-bob'), keyItem(2, bobOwn, 202, 'bob-own')],
      '3': [keyItem(3, carolDup, 301, 'carol-first'), keyItem(3, carolDup, 302, 'carol-second')]
    }
  });
  assert.equal(await dir.refreshNow(), true);

  const status = dir.describe();
  assert.equal(status.status, 'ready');
  assert.equal(status.userCount, 3);
  assert.equal(status.mappedTenantCount, 3);
  assert.equal(status.ambiguousTenantCount, 1);
  assert.equal(status.keyCount, 4);

  const sharedTenant = tenantIdForKey(sharedKey);
  const aliceOwnTenant = tenantIdForKey(aliceOwn);
  const bobOwnTenant = tenantIdForKey(bobOwn);
  const carolDupTenant = tenantIdForKey(carolDup);
  assert.equal(dir.lookupTenant(sharedTenant), null);
  assert.equal(dir.lookupTenant(aliceOwnTenant).userId, 1);
  assert.equal(dir.lookupTenant(bobOwnTenant).userId, 2);
  const carolOwner = dir.lookupTenant(carolDupTenant);
  assert.equal(carolOwner.userId, 3);
  assert.equal(carolOwner.keyId, 301);
  assert.equal(carolOwner.keyName, 'carol-first');

  assert.deepEqual(dir.tenantIds(), [aliceOwnTenant, bobOwnTenant, carolDupTenant]);
  assert.deepEqual(dir.tenantIdsForUser(1), [aliceOwnTenant]);
  assert.deepEqual(dir.tenantIdsForUser(2), [bobOwnTenant]);
  assert.deepEqual(dir.tenantIdsForUser(3), [carolDupTenant]);
  assert.equal(dir.tenantIds().includes(sharedTenant), false);
  for (const userId of [1, 2, 3]) {
    assert.equal(dir.tenantIdsForUser(userId).includes(sharedTenant), false);
  }
  assert.equal(dir.hasUser(1), true); // the owner stays known even though the shared key is hidden

  const refreshed = logs.filter(entry => entry.event === 'sub2api-directory-refreshed');
  assert.equal(refreshed.length, 1);
  assert.equal(refreshed[0].data.mappedTenantCount, 3);
  assert.equal(refreshed[0].data.ambiguousTenantCount, 1);
  assert.equal(refreshed[0].data.keyCount, 4);
  assert.equal(JSON.stringify(logs).includes(sharedKey), false);
  assert.equal(JSON.stringify(dir.describe()).includes(sharedKey), false);
});

test('a failed refresh keeps the previous mapping atomically and recovers', async t => {
  const bobOld = 'sk-bob-old-key-0001';
  const {dir, logs, fixture} = await setup(t, {
    users: [ALICE, {...BOB, username: 'bob'}],
    keysByUser: {
      '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')],
      '2': [keyItem(2, bobOld, 201, 'bob-main')]
    }
  });
  assert.equal(await dir.refreshNow(), true);
  const before = dir.describe();
  const beforeTenants = dir.tenantIds();
  const beforeAliceOwner = dir.lookupTenant(tenantIdForKey(ALICE_KEY_1));

  const aliceNew = 'sk-alice-new-key-0001';
  const carolNew = 'sk-carol-new-key-0001';
  const carol = user(3, 'carol@example.com', 'carol', 'user');
  fixture.state.users = [ALICE, {...BOB, username: 'bob'}, carol];
  fixture.state.keysByUser = {
    '1': [keyItem(1, aliceNew, 111, 'alice-new')],
    '2': [keyItem(2, bobOld, 201, 'bob-main')],
    '3': [keyItem(3, carolNew, 301, 'carol-new')]
  };
  fixture.state.keysStatusFor = userId => userId === '2' ? 500 : 0;

  assert.equal(await dir.refreshNow(), false);
  const after = dir.describe();
  assert.equal(after.status, 'degraded');
  assert.equal(after.ready, true);
  assert.equal(after.error, 'http-500');
  assert.equal(after.updatedAt, before.updatedAt);
  assert.equal(after.userCount, before.userCount);
  assert.equal(after.keyCount, before.keyCount);
  assert.equal(after.mappedTenantCount, before.mappedTenantCount);
  assert.equal(after.ambiguousTenantCount, 0);
  assert.ok(Date.parse(after.lastAttemptAt) >= Date.parse(before.lastAttemptAt));

  assert.deepEqual(dir.tenantIds(), beforeTenants);
  assert.deepEqual(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)), beforeAliceOwner);
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)).keyId, 101);
  assert.equal(dir.lookupTenant(tenantIdForKey(bobOld)).userId, 2);
  assert.equal(dir.lookupTenant(tenantIdForKey(aliceNew)), null);
  assert.equal(dir.lookupTenant(tenantIdForKey(carolNew)), null);
  assert.deepEqual(dir.tenantIdsForUser(1), [tenantIdForKey(ALICE_KEY_1)]);
  assert.deepEqual(dir.tenantIdsForUser(3), []);
  assert.equal(dir.hasUser(3), false);
  assert.equal(dir.hasUser(1), true);
  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'Alice@Example.com', userId: 1});

  // All three user key walks were attempted; the two successful walks were not
  // published because the third user's key endpoint failed.
  const failedKeyPaths = fixture.state.requests
    .filter(request => request.pathname.endsWith('/api-keys'))
    .slice(2) // skip the initial refresh's two key requests
    .map(request => request.pathname)
    .sort();
  assert.deepEqual(failedKeyPaths, [
    '/api/v1/admin/users/1/api-keys',
    '/api/v1/admin/users/2/api-keys',
    '/api/v1/admin/users/3/api-keys'
  ]);

  const errors = logs.filter(entry => entry.event === 'sub2api-directory-error');
  assert.equal(errors.length, 1);
  assert.deepEqual(errors[0].data, {code: 'http-500', hasPrevious: true});
  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-refreshed').length, 1);

  fixture.state.keysStatusFor = null;
  assert.equal(await dir.refreshNow(), true);
  const recovered = dir.describe();
  assert.equal(recovered.status, 'ready');
  assert.equal(recovered.ready, true);
  assert.equal(recovered.error, null);
  assert.equal(recovered.userCount, 3);
  assert.equal(recovered.mappedTenantCount, 3);
  assert.equal(dir.lookupTenant(tenantIdForKey(aliceNew)).userId, 1);
  assert.equal(dir.lookupTenant(tenantIdForKey(carolNew)).userId, 3);
  assert.equal(dir.lookupTenant(tenantIdForKey(bobOld)).userId, 2);
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)), null);
  assert.deepEqual(dir.tenantIds(), [tenantIdForKey(aliceNew), tenantIdForKey(bobOld), tenantIdForKey(carolNew)]);
  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-refreshed').length, 2);
});

test('a first refresh failure is degraded with no mapping, while email login stays available', async t => {
  const {dir, logs, fixture} = await setup(t, {
    users: [ALICE, {...BOB, username: 'bob'}],
    keysByUser: {
      '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')],
      '2': [keyItem(2, BOB_KEY, 201, 'bob-main')]
    },
    keysStatusFor: userId => userId === '2' ? 500 : 0
  });
  assert.equal(await dir.refreshNow(), false);
  const status = dir.describe();
  assert.equal(status.configured, true);
  assert.equal(status.status, 'degraded');
  assert.equal(status.ready, false);
  assert.equal(status.updatedAt, null);
  assert.equal(status.error, 'http-500');
  assert.equal(status.userCount, 0);
  assert.equal(status.keyCount, 0);
  assert.equal(status.mappedTenantCount, 0);
  assert.equal(status.ambiguousTenantCount, 0);
  assert.ok(Number.isFinite(Date.parse(status.lastAttemptAt)));
  assert.deepEqual(logs, [{event: 'sub2api-directory-error', data: {code: 'http-500', hasPrevious: false}}]);

  const requestCount = fixture.state.requests.length;
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)), null);
  assert.deepEqual(dir.tenantIds(), []);
  assert.deepEqual(dir.tenantIdsForUser(1), []);
  assert.equal(dir.hasUser(1), false);
  assert.equal(dir.userCount, 0);
  assert.deepEqual(await dir.identify('alice'), {ok: false, reason: 'directory_unavailable'});
  assert.deepEqual(await dir.identify('alice@example.com'), {ok: true, email: 'alice@example.com', userId: null});
  assert.equal(fixture.state.requests.length, requestCount);

  fixture.state.keysStatusFor = null;
  assert.equal(await dir.refreshNow(), true);
  assert.equal(dir.describe().status, 'ready');
  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'Alice@Example.com', userId: 1});
});

test('malformed users and masked or invalid keys are skipped without failing the refresh', async t => {
  const validAlice = user(1, 'alice@example.com', 'alice', 'user');
  const validBob = user(2, 'bob@example.com', '', 'user');
  const validCarol = user(3, 'carol@example.com', 'carol', 'admin');
  const validNullName = user(12, 'nullname@example.com', null, 'user');
  const users = [
    validAlice,
    null,
    {email: 'noid@example.com', username: 'noid', role: 'user'},
    validBob,
    {id: 9, username: 'noemail', role: 'user'},
    {id: 10, email: 'badrole@example.com', username: 'badrole', role: 3},
    {id: 11, email: '   ', username: 'blank', role: 'user'},
    {id: 1, email: 'dupe@example.com', username: 'dupe', role: 'user'},
    validCarol,
    validNullName
  ];
  const rejectedKeys = [
    'sk-****-masked',
    'sk-alice...masked',
    'sk-alice••••masked',
    'sk-alice…masked-key',
    'sk-alice masked key',
    'sk-alice.single-dot',
    'sk-belongs-to-bob-0001'
  ];
  const {dir, logs, fixture} = await setup(t, {
    users,
    userPageSize: 4,
    keyPageSize: 5,
    keysByUser: {
      '1': [
        keyItem(1, ALICE_KEY_1, 101, 'alice-main'),
        {id: 102, key: 'sk-alice-nouserid-key-0001', name: 'no-user-id'},
        keyItem('1', 'sk-alice-string-owner-0001', 104, 'string-owner'),
        {id: 110, user_id: 1, key: '', name: 'empty'},
        {id: 111, user_id: 1, key: '   ', name: 'blank'},
        {id: 112, user_id: 1, key: 'short', name: 'short'},
        {id: 113, user_id: 1, key: 'sk-****-masked', name: 'stars'},
        {id: 114, user_id: 1, key: 'sk-alice...masked', name: 'dots'},
        {id: 115, user_id: 1, key: 'sk-alice••••masked', name: 'bullets'},
        {id: 116, user_id: 1, key: 'sk-alice…masked-key', name: 'ellipsis'},
        {id: 117, user_id: 1, key: 'sk-alice masked key', name: 'space'},
        {id: 118, user_id: 2, key: 'sk-belongs-to-bob-0001', name: 'wrong-owner'},
        {id: 119, user_id: 1, key: 'sk-alice.single-dot', name: 'single-dot'},
        {id: 120, user_id: 1, key: 12345678, name: 'non-string'},
        null,
        {id: 121, user_id: 1, name: 'missing-key'}
      ],
      '2': [keyItem(2, BOB_KEY, 201, 'bob-main')],
      '3': [keyItem(3, CAROL_KEY, 301, 'carol-main')],
      '12': [keyItem(12, 'sk-nullname-valid-key-0001', 1201, 'nullname-main')]
    }
  });
  assert.equal(await dir.refreshNow(), true);

  const status = dir.describe();
  assert.equal(status.status, 'ready');
  assert.equal(status.userCount, 4);
  assert.equal(status.keyCount, 6);
  assert.equal(status.mappedTenantCount, 6);
  assert.equal(status.ambiguousTenantCount, 0);

  const usersRequests = fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users');
  assert.deepEqual(usersRequests.map(request => request.query.page), ['1', '2', '3']);
  const aliceKeyRequests = fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users/1/api-keys');
  assert.deepEqual(aliceKeyRequests.map(request => request.query.page), ['1', '2', '3', '4']);
  assert.equal(fixture.state.requests.filter(request => request.pathname.endsWith('/api-keys')).length, 7);

  const refreshed = logs.filter(entry => entry.event === 'sub2api-directory-refreshed');
  assert.equal(refreshed.length, 1);
  assert.equal(refreshed[0].data.userCount, 4);
  assert.equal(refreshed[0].data.skippedUserCount, 6);
  assert.equal(refreshed[0].data.skippedKeyCount, 13);
  assert.equal(refreshed[0].data.keyCount, 6);

  const noUserKeyOwner = dir.lookupTenant(tenantIdForKey('sk-alice-nouserid-key-0001'));
  assert.equal(noUserKeyOwner.userId, 1);
  assert.equal(noUserKeyOwner.keyId, 102);
  assert.equal(noUserKeyOwner.keyName, 'no-user-id');
  const stringOwner = dir.lookupTenant(tenantIdForKey('sk-alice-string-owner-0001'));
  assert.equal(stringOwner.userId, 1);
  assert.equal(stringOwner.keyId, 104);

  for (const rawKey of rejectedKeys.concat(['', '   ', 'short'])) {
    assert.equal(dir.lookupTenant(tenantIdForKey(rawKey)), null, 'unexpected mapping for ' + rawKey);
  }
  assert.equal(dir.lookupTenant(tenantIdForKey(BOB_KEY)).userId, 2);
  assert.equal(dir.lookupTenant(tenantIdForKey(CAROL_KEY)).userId, 3);
  assert.equal(dir.lookupTenant(tenantIdForKey('sk-nullname-valid-key-0001')).userId, 12);
  assert.equal(dir.tenantIds().length, 6);

  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'alice@example.com', userId: 1});
  assert.deepEqual(await dir.identify('carol'), {ok: true, email: 'carol@example.com', userId: 3});
  assert.deepEqual(await dir.identify('bob@example.com'), {ok: true, email: 'bob@example.com', userId: 2});
  // bob's stored username is empty, so the string "bob" is only an email local part.
  assert.deepEqual(await dir.identify('bob'), {ok: false, reason: 'invalid_identifier'});
});

test('refreshNow coalesces concurrent callers and identify awaits the in-flight refresh', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE, {...BOB, username: 'bob'}],
    keysByUser: {
      '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')],
      '2': [keyItem(2, BOB_KEY, 201, 'bob-main')]
    },
    delayMs: 30
  });
  const first = dir.refreshNow();
  const second = dir.refreshNow();
  assert.equal(first, second);
  const identified = dir.identify('alice');
  const [firstResult, secondResult, resolution] = await Promise.all([first, second, identified]);
  assert.equal(firstResult, true);
  assert.equal(secondResult, true);
  assert.deepEqual(resolution, {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.equal(fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users').length, 1);
  assert.equal(fixture.state.requests.filter(request => request.pathname.endsWith('/api-keys')).length, 2);
  assert.equal(dir.describe().status, 'ready');
});

test('identify performs at most one retry after awaiting an in-flight refresh', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]},
    delayMs: 25
  });
  const inFlight = dir.refreshNow();
  assert.deepEqual(await dir.identify('ghost'), {ok: false, reason: 'invalid_identifier'});
  assert.equal(await inFlight, true);
  // One awaited in-flight refresh plus exactly one retry.
  assert.equal(fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users').length, 2);
  assert.equal(fixture.state.requests.filter(request => request.pathname.endsWith('/api-keys')).length, 2);
  assert.equal(dir.describe().status, 'ready');
});

test('an unconfigured directory makes no admin requests and keeps email login available', async t => {
  const {dir, logs, fixture, origin} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  }, {adminKey: ''});
  assert.deepEqual(dir.describe(), {
    configured: false, status: 'unconfigured', ready: false, updatedAt: null, lastAttemptAt: null,
    userCount: 0, keyCount: 0, mappedTenantCount: 0, ambiguousTenantCount: 0, error: null,
    refreshIntervalMs: 60000
  });
  assert.deepEqual(await dir.identify('alice@example.com'), {ok: true, email: 'alice@example.com', userId: null});
  assert.deepEqual(await dir.identify('alice'), {ok: false, reason: 'directory_unavailable'});
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)), null);
  assert.deepEqual(dir.tenantIds(), []);
  assert.deepEqual(dir.tenantIdsForUser(1), []);
  assert.equal(dir.hasUser(1), false);
  assert.equal(dir.userCount, 0);

  assert.doesNotThrow(() => dir.start());
  await wait(60);
  dir.stop();
  assert.equal(fixture.state.requests.length, 0);
  assert.equal(logs.length, 0);

  assert.equal(await dir.refreshNow(), false);
  const failed = dir.describe();
  assert.equal(failed.status, 'unconfigured');
  assert.equal(failed.configured, false);
  assert.equal(failed.ready, false);
  assert.equal(failed.updatedAt, null);
  assert.equal(failed.error, 'admin_key_missing');
  assert.ok(Number.isFinite(Date.parse(failed.lastAttemptAt)));
  assert.equal(fixture.state.requests.length, 0);
  assert.deepEqual(logs, [{event: 'sub2api-directory-error', data: {code: 'admin_key_missing', hasPrevious: false}}]);

  dir.start();
  await wait(40);
  dir.stop();
  assert.equal(fixture.state.requests.length, 0);
  assert.equal(logs.length, 1);

  const blankLogs = [];
  const blank = new Sub2apiDirectory({
    upstream: origin,
    adminKey: '   ',
    log: (event, data) => blankLogs.push({event, data})
  });
  assert.equal(blank.describe().configured, false);
  assert.equal(blank.describe().status, 'unconfigured');
  assert.equal(await blank.refreshNow(), false);
  assert.equal(blank.describe().error, 'admin_key_missing');
  assert.equal(fixture.state.requests.length, 0);
  assert.deepEqual(blankLogs, [{event: 'sub2api-directory-error', data: {code: 'admin_key_missing', hasPrevious: false}}]);
  blank.stop();
});

test('a configured but not-yet-ready directory rejects usernames and skips refresh for emails', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  });
  const initial = dir.describe();
  assert.equal(initial.status, 'syncing');
  assert.equal(initial.ready, false);
  assert.equal(initial.lastAttemptAt, null);
  assert.deepEqual(await dir.identify('  alice@example.com  '), {ok: true, email: 'alice@example.com', userId: null});
  assert.deepEqual(await dir.identify('alice'), {ok: false, reason: 'directory_unavailable'});
  assert.equal(fixture.state.requests.length, 0);
  assert.equal(dir.describe().status, 'syncing');

  assert.equal(await dir.refreshNow(), true);
  assert.equal(dir.describe().status, 'ready');
  assert.deepEqual(await dir.identify('alice'), {ok: true, email: 'Alice@Example.com', userId: 1});
  assert.equal(fixture.state.requests.length, 2);
});

test('non-zero envelopes, malformed payloads, invalid JSON and key endpoint errors fail closed', async t => {
  const {dir, logs, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  });
  assert.equal(await dir.refreshNow(), true);
  const oldUpdatedAt = dir.describe().updatedAt;
  const oldTenants = dir.tenantIds();

  fixture.state.usersEnvelopeCode = 7;
  assert.equal(await dir.refreshNow(), false);
  assert.equal(dir.describe().error, 'invalid-envelope');
  assert.equal(dir.describe().status, 'degraded');
  assert.equal(dir.describe().ready, true);
  fixture.state.usersEnvelopeCode = 0;

  fixture.state.keysMalformedFor.add('1');
  assert.equal(await dir.refreshNow(), false);
  assert.equal(dir.describe().error, 'invalid-envelope');
  fixture.state.keysMalformedFor.delete('1');

  fixture.state.usersInvalidJson = true;
  assert.equal(await dir.refreshNow(), false);
  assert.equal(dir.describe().error, 'invalid-json');
  fixture.state.usersInvalidJson = false;

  fixture.state.keysEnvelopeCodeFor = () => 9;
  assert.equal(await dir.refreshNow(), false);
  assert.equal(dir.describe().error, 'invalid-envelope');
  fixture.state.keysEnvelopeCodeFor = null;

  fixture.state.keysStatusFor = () => 503;
  assert.equal(await dir.refreshNow(), false);
  assert.equal(dir.describe().error, 'http-503');
  fixture.state.keysStatusFor = null;

  const afterFailures = dir.describe();
  assert.equal(afterFailures.status, 'degraded');
  assert.equal(afterFailures.ready, true);
  assert.equal(afterFailures.updatedAt, oldUpdatedAt);
  assert.equal(afterFailures.userCount, 1);
  assert.equal(afterFailures.keyCount, 1);
  assert.equal(afterFailures.mappedTenantCount, 1);
  assert.deepEqual(dir.tenantIds(), oldTenants);
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)).userId, 1);
  assert.equal(dir.lookupTenant(tenantIdForKey('sk-anything-else-0001')), null);

  const errors = logs.filter(entry => entry.event === 'sub2api-directory-error');
  assert.deepEqual(errors.map(entry => entry.data.code),
    ['invalid-envelope', 'invalid-envelope', 'invalid-json', 'invalid-envelope', 'http-503']);
  assert.equal(errors.every(entry => entry.data.hasPrevious === true), true);
  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-refreshed').length, 1);

  assert.equal(await dir.refreshNow(), true);
  assert.equal(dir.describe().status, 'ready');
  assert.equal(dir.describe().error, null);
  assert.deepEqual(dir.tenantIds(), oldTenants);
});

test('start kicks an immediate refresh and stop clears the timer', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  }, {refreshIntervalMs: 60000});
  dir.start();
  await waitFor(() => dir.describe().ready, {label: 'initial directory refresh'});
  assert.equal(dir.lookupTenant(tenantIdForKey(ALICE_KEY_1)).userId, 1);
  const userRequestCount = () => fixture.state.requests.filter(request => request.pathname === '/api/v1/admin/users').length;
  assert.equal(userRequestCount(), 1);
  await wait(40);
  assert.equal(userRequestCount(), 1);
  dir.stop();
  dir.stop();
  await wait(40);
  assert.equal(userRequestCount(), 1);
  assert.equal(dir.describe().status, 'ready');
});

test('periodic refresh picks up directory changes and stop halts scheduling', async t => {
  const {dir, fixture} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]}
  }, {refreshIntervalMs: 25});
  dir.start();
  await waitFor(() => dir.describe().ready, {label: 'initial refresh'});

  const bob = {...BOB, username: 'bob'};
  const bobKey = 'sk-bob-periodic-key-0001';
  fixture.state.users = [ALICE, bob];
  fixture.state.keysByUser = {
    '1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')],
    '2': [keyItem(2, bobKey, 201, 'bob-main')]
  };
  await waitFor(() => dir.lookupTenant(tenantIdForKey(bobKey)), {timeoutMs: 4000, label: 'periodic directory refresh'});
  assert.equal(dir.lookupTenant(tenantIdForKey(bobKey)).userId, 2);

  dir.stop();
  await wait(120);
  const settledRequests = fixture.state.requests.length;
  await wait(150);
  assert.equal(fixture.state.requests.length, settledRequests);
  assert.equal(dir.lookupTenant(tenantIdForKey(bobKey)).userId, 2);
});

test('start tolerates failing refreshes without unhandled rejections', async t => {
  const {dir, logs} = await setup(t, {
    users: [ALICE],
    keysByUser: {'1': [keyItem(1, ALICE_KEY_1, 101, 'alice-main')]},
    usersStatus: 500
  }, {refreshIntervalMs: 20});
  assert.doesNotThrow(() => dir.start());
  await waitFor(() => logs.filter(entry => entry.event === 'sub2api-directory-error').length >= 2,
    {label: 'periodic refresh failures'});
  const status = dir.describe();
  assert.equal(status.status, 'degraded');
  assert.equal(status.ready, false);
  assert.equal(status.error, 'http-500');
  assert.equal(status.updatedAt, null);
  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-refreshed').length, 0);
  assert.equal(logs.every(entry => entry.data.hasPrevious === false), true);
  dir.stop();
  await wait(60);
});

test('per-user key fetches use bounded concurrency', async t => {
  const users = Array.from({length: 12}, (_, index) => user(
    index + 1, `user${index + 1}@example.com`, `user${index + 1}`, 'user'
  ));
  const keysByUser = Object.fromEntries(users.map(entry => [
    String(entry.id),
    [keyItem(entry.id, `sk-concurrent-user-${entry.id}-key-0001`, entry.id * 10, `key-${entry.id}`)]
  ]));
  const {dir, fixture} = await setup(t, {users, keysByUser, keyDelayMs: 40});
  assert.equal(await dir.refreshNow(), true);
  assert.equal(dir.describe().userCount, 12);
  assert.equal(dir.describe().mappedTenantCount, 12);
  assert.ok(fixture.state.maxActiveKeyRequests >= 2,
    'expected parallel key fetches, got ' + fixture.state.maxActiveKeyRequests);
  assert.ok(fixture.state.maxActiveKeyRequests <= 5,
    'expected at most 5 concurrent key fetches, got ' + fixture.state.maxActiveKeyRequests);
  assert.equal(fixture.state.requests.filter(request => request.pathname.endsWith('/api-keys')).length, 12);
});

test('timeout and network failures map to safe error codes', async () => {
  const timeoutLogs = [];
  const stalled = new Sub2apiDirectory({
    upstream: 'http://127.0.0.1:1',
    adminKey: ADMIN_KEY,
    fetchImpl: () => new Promise(() => {}),
    timeoutMs: 30,
    log: (event, data) => timeoutLogs.push({event, data})
  });
  assert.equal(await stalled.refreshNow(), false);
  assert.equal(stalled.describe().error, 'timeout');
  assert.equal(stalled.describe().status, 'degraded');
  assert.equal(stalled.describe().ready, false);
  assert.deepEqual(timeoutLogs, [{event: 'sub2api-directory-error', data: {code: 'timeout', hasPrevious: false}}]);
  assert.equal(JSON.stringify(timeoutLogs).includes(ADMIN_KEY), false);

  const networkLogs = [];
  const network = new Sub2apiDirectory({
    upstream: 'http://127.0.0.1:1',
    adminKey: ADMIN_KEY,
    // A thrown error message must never reach logs or describe().
    fetchImpl: async () => { throw new TypeError('simulated fetch failure with ' + ADMIN_KEY); },
    log: (event, data) => networkLogs.push({event, data})
  });
  assert.equal(await network.refreshNow(), false);
  assert.equal(network.describe().error, 'network-error');
  assert.deepEqual(networkLogs, [{event: 'sub2api-directory-error', data: {code: 'network-error', hasPrevious: false}}]);
  assert.equal(JSON.stringify(network.describe()).includes(ADMIN_KEY), false);

  const httpLogs = [];
  const rejected = new Sub2apiDirectory({
    upstream: 'http://127.0.0.1:1',
    adminKey: ADMIN_KEY,
    fetchImpl: async () => ({ok: false, status: 503, body: null}),
    log: (event, data) => httpLogs.push({event, data})
  });
  assert.equal(await rejected.refreshNow(), false);
  assert.equal(rejected.describe().error, 'http-503');
  assert.deepEqual(httpLogs, [{event: 'sub2api-directory-error', data: {code: 'http-503', hasPrevious: false}}]);
});

test('logs, describe(), owner lookups and the instance never expose secrets', async t => {
  const rawKeys = ['sk-LEAKCANARY-ALICE-0001', 'sk-LEAKCANARY-BOB-0001', 'sk-LEAKCANARY-SHARED-0001'];
  const emails = ['leakcanary-alice@example.invalid', 'leakcanary-bob@example.invalid'];
  const usernames = ['leakcanaryuser', 'leakcanaryother'];
  const userIds = [424242, 525252];
  const {dir, logs, fixture} = await setup(t, {
    users: [
      {id: userIds[0], email: emails[0], username: usernames[0], role: 'user'},
      {id: userIds[1], email: emails[1], username: usernames[1], role: 'user'}
    ],
    keysByUser: {
      '424242': [
        keyItem(424242, rawKeys[0], 9001, 'canary-alice'),
        keyItem(424242, rawKeys[2], 9002, 'canary-shared-a')
      ],
      '525252': [
        keyItem(525252, rawKeys[1], 9003, 'canary-bob'),
        keyItem(525252, rawKeys[2], 9004, 'canary-shared-b')
      ]
    }
  });
  assert.equal(await dir.refreshNow(), true);
  assert.deepEqual(await dir.identify('leakcanaryuser'), {ok: true, email: emails[0], userId: userIds[0]});
  assert.deepEqual(await dir.identify(emails[0]), {ok: true, email: emails[0], userId: userIds[0]});

  fixture.state.usersStatus = 503;
  assert.equal(await dir.refreshNow(), false);
  fixture.state.usersStatus = 0;
  assert.equal(await dir.refreshNow(), true);

  const describe = dir.describe();
  assert.deepEqual(Object.keys(describe).sort(), [
    'ambiguousTenantCount', 'configured', 'error', 'keyCount', 'lastAttemptAt', 'mappedTenantCount',
    'ready', 'refreshIntervalMs', 'status', 'updatedAt', 'userCount'
  ].sort());
  assert.equal(describe.status, 'ready');
  assert.equal(describe.ambiguousTenantCount, 1);
  assert.equal(describe.mappedTenantCount, 2);
  assert.equal(describe.keyCount, 3);

  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-refreshed').length, 2);
  assert.equal(logs.filter(entry => entry.event === 'sub2api-directory-error').length, 1);
  for (const entry of logs) {
    if (entry.event === 'sub2api-directory-refreshed') {
      assert.deepEqual(Object.keys(entry.data).sort(), [
        'ambiguousTenantCount', 'durationMs', 'keyCount', 'mappedTenantCount',
        'skippedKeyCount', 'skippedUserCount', 'userCount'
      ].sort());
    } else if (entry.event === 'sub2api-directory-error') {
      assert.deepEqual(Object.keys(entry.data).sort(), ['code', 'hasPrevious']);
    } else {
      assert.fail('unexpected log event: ' + entry.event);
    }
  }

  const owner = dir.lookupTenant(tenantIdForKey(rawKeys[0]));
  assert.ok(owner);
  assert.deepEqual(Object.keys(owner).sort(),
    ['email', 'isAdmin', 'keyId', 'keyName', 'role', 'userId', 'username'].sort());
  assert.equal(Object.values(owner).includes(rawKeys[0]), false);
  assert.equal(JSON.stringify(owner).includes(tenantIdForKey(rawKeys[0])), false);
  assert.equal(dir.lookupTenant(tenantIdForKey(rawKeys[2])), null);
  assert.equal(dir.tenantIds().includes(tenantIdForKey(rawKeys[2])), false);

  const logsJson = JSON.stringify(logs);
  const describeJson = JSON.stringify(describe);
  const instanceJson = JSON.stringify(dir);
  const forbidden = [
    ADMIN_KEY, ...rawKeys, ...emails, ...usernames,
    String(userIds[0]), String(userIds[1]),
    tenantIdForKey(rawKeys[0]), tenantIdForKey(rawKeys[2])
  ];
  for (const secret of forbidden) {
    assert.equal(logsJson.includes(secret), false, 'log leaked a secret');
    assert.equal(describeJson.includes(secret), false, 'describe leaked a secret');
    assert.equal(instanceJson.includes(secret), false, 'instance leaked a secret');
  }
  assert.equal(logsJson.toLowerCase().includes('leakcanary'), false);
  assert.equal(describeJson.toLowerCase().includes('leakcanary'), false);
  assert.equal(logsJson.includes('userId'), false);
  assert.equal(instanceJson, '{}');

  const identifiedJson = JSON.stringify([
    await dir.identify('leakcanaryuser'),
    await dir.identify('leakcanaryother'),
    await dir.identify(emails[1])
  ]);
  assert.equal(identifiedJson.includes(ADMIN_KEY), false);
  for (const rawKey of rawKeys) assert.equal(identifiedJson.includes(rawKey), false);
});
