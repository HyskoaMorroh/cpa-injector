'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const zlib = require('node:zlib');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {makeProxy, ADMIN, retryDelayMs, FILTER_VERSION} = require('./proxy.cjs');
const {retryPolicy:contract, delays:schedules} = require('./online-policy.cjs').build;
const budget = contract.limits;
const {SESSION_HEADER_NAMES, normalizeContextGuardOptions, SessionAffinityStore} =
  require('./context-guard.cjs');

const azureError = JSON.stringify({error: {type: 'invalid_request_error', code: 'cc_switch_upstream_error',
  message: 'CC Switch local proxy failed: The requested item was created under a different Azure OpenAI resource. Use the same resource that created the item to access it.'}});
const rateError = JSON.stringify({error: {code: 'rate_limit_exceeded', type: 'rate_limit_error',
  message: 'rate limit exceeded: Your requests to test-model for test-model in test-region have exceeded token rate limit'}});

const albPage = '<html> <head><title>400 Bad Request</title></head> <body bgcolor="white">'
  + '<center><h1>400 Bad Request</h1></center> <hr><center>alb</center> </body> </html>';
const albError = JSON.stringify({error: {code: 'cc_switch_upstream_error', type: 'invalid_request_error',
  message: 'CC Switch local proxy failed while handling Codex endpoint /responses. '
    + 'upstream_status: HTTP 400; cause: ' + albPage}});

test('ALB HTML 400 retries raw and CC Switch wrapped responses without client-visible errors', async t => {
  for (const wrapped of [false, true]) {
    await t.test(wrapped ? 'gzip CC Switch wrapper' : 'raw HTML', async t => {
      const bodies = [], rows = [];
      const {origin, health} = await fixture(t, async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        bodies.push(Buffer.concat(chunks));
        if (bodies.length <= 2) {
          const encoded = wrapped ? zlib.gzipSync(albError) : Buffer.from(albPage);
          res.writeHead(400, {'content-type': wrapped ? 'application/json' : 'text/html',
            ...(wrapped ? {'content-encoding': 'gzip'} : {})});
          res.write(encoded.subarray(0, 13)); res.end(encoded.subarray(13));
        } else {
          res.writeHead(200, {'content-type': 'text/event-stream'});
          res.end(sse('response.output_text.delta', {delta: 'alb_recovered'})
            + sse('response.completed', {response: {output: []}}));
        }
      }, (event, data) => rows.push({event, ...data}));
      const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true,"input":"offline-only"}'});
      const output = await response.text();
      assert.equal(response.status, 200);
      assert.match(output, /alb_recovered/);
      assert.match(output, /response.completed/);
      assert.doesNotMatch(output, /400 Bad Request|cc_switch_upstream_error|event: error/);
      assert.equal(bodies.length, 3);
      assert.ok(bodies.every(body => body.equals(bodies[0])));
      assert.equal((await health()).stats.transportRetries, 2);
      for (const event of ['http-error', 'retry-scheduled', 'retry-dispatched']) {
        assert.equal(rows.filter(row => row.event === event && row.errorCode === 'alb_bad_request').length, 2);
      }
    });
  }
});

test('ALB HTML 400 detection does not retry ordinary 400, other HTML, auth, or quota errors', async t => {
  const replies = [
    JSON.stringify({error: {type: 'invalid_request_error', message: 'invalid model'}}),
    albPage.replace('<center>alb</center>', '<center>other-server</center>'),
    albPage.replace('<title>400 Bad Request</title>', '<title>Invalid parameters</title>'),
    JSON.stringify({error: {code: 'invalid_api_key', message: albPage}}),
    JSON.stringify({error: {code: 'insufficient_quota', message: albPage}}),
    JSON.stringify({error: {code: 'invalid_request_error', message: albPage}}),
    JSON.stringify({error: {code: 'cc_switch_upstream_error', message: 'HTTP 400: invalid request'}})
  ];
  const calls = new Map();
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); calls.set(req.url, (calls.get(req.url) || 0) + 1);
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(replies[Number(new URL(req.url, 'http://localhost').searchParams.get('case'))]);
  });
  for (let index = 0; index < replies.length; index++) {
    const route = '/responses?case=' + index;
    await (await fetch(origin + route, {method: 'POST', body: '{}'})).text();
    assert.equal(calls.get(route), 1, 'case ' + index + ' must not retry');
  }
});

test('ALB HTML 400 shares the ten-retry transport budget and exposes the final error on exhaustion', async t => {
  let attempts = 0;
  const rows = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(albError);
  }, (event, data) => rows.push({event, ...data}), {heartbeatMs: 5});
  const output = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.equal(attempts, 1 + budget.transport);
  assert.equal((output.match(/event: error/g) || []).length, 1);
  assert.match(output, /400 Bad Request/);
  assert.doesNotMatch(output, /response.completed/);
  const state = await health();
  assert.equal(state.stats.transportRetries, budget.transport);
  assert.equal(state.stats.transportRetryExhausted, 1);
  assert.equal(state.stats.activeRequests, 0);
  assert.ok(rows.some(row => row.event === 'retry-exhausted' && row.errorCode === 'alb_bad_request'
    && row.kind === 'transport' && row.kindRetries === 10));
});

const disconnectedMessage = 'stream disconnected before completion: stream closed before response.completed';
const disconnectedError = {code: 'cc_switch_upstream_error', type: 'invalid_request_error',
  message: 'CC Switch local proxy failed: ' + disconnectedMessage};

test('explicit disconnected errors retry HTTP wrappers and SSE failures without rejected output', async t => {
  for (const variant of [400, 500, 502, 'error', 'response.failed']) {
    await t.test(String(variant), async t => {
      const bodies = [], rows = [];
      const isHttp = typeof variant === 'number';
      const {origin, health} = await fixture(t, async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        bodies.push(Buffer.concat(chunks));
        if (bodies.length <= 2 && isHttp) {
          const body = JSON.stringify({error: disconnectedError});
          res.writeHead(variant, {'content-type': 'application/json',
            ...(variant === 502 ? {'content-encoding': 'gzip'} : {})});
          res.end(variant === 502 ? zlib.gzipSync(body) : body);
        } else {
          res.writeHead(200, {'content-type': 'text/event-stream'});
          if (bodies.length <= 2) {
            res.end(sse('response.output_item.done', {item: {type: 'function_call', name: 'must_not_execute'}})
              + sse(variant, variant === 'error' ? disconnectedError : {response: {error: disconnectedError}}));
          } else res.end(sse('response.output_text.delta', {delta: 'disconnect_recovered'})
            + sse('response.completed', {response: {output: []}}));
        }
      }, (event, data) => rows.push({event, ...data}));
      const response = await fetch(origin + '/responses', {method: 'POST',
        body: '{"stream":true,"input":"offline-only"}'});
      const output = await response.text();
      assert.equal(response.status, 200);
      assert.match(output, /disconnect_recovered/);
      assert.match(output, /response.completed/);
      assert.doesNotMatch(output, /stream disconnected|cc_switch_upstream_error|event: error|must_not_execute/);
      assert.equal(bodies.length, 3);
      assert.ok(bodies.every(body => body.equals(bodies[0])));
      const stats = (await health()).stats;
      assert.equal(stats.transportRetries, 2);
      assert.equal(stats.transportRetryAccepted, 1);
      assert.equal(stats.streamRetryErrors, isHttp ? 0 : 2);
      assert.equal(rows.filter(row => row.event === 'retry-dispatched'
        && row.kind === 'transport' && row.errorCode === 'stream_incomplete').length, 2);
    });
  }
});

test('HTTP disconnected errors share the ALB transport allowance and return the final error on exhaustion', async t => {
  let attempts = 0;
  const rows = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(attempts === 1 ? 400 : 502, {'content-type': 'application/json'});
    res.end(attempts === 1 ? albError : JSON.stringify({error: disconnectedError}));
  }, (event, data) => rows.push({event, ...data}), {heartbeatMs: 5});
  const output = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.equal(attempts, 1 + budget.transport);
  assert.equal((output.match(/event: error/g) || []).length, 1);
  assert.ok(output.includes(disconnectedMessage));
  assert.doesNotMatch(output, /^event: response\.completed$/m);
  const stats = (await health()).stats;
  assert.equal(stats.transportRetries, budget.transport);
  assert.equal(stats.transportRetryExhausted, 1);
  assert.equal(stats.activeRequests, 0);
  assert.ok(rows.some(row => row.event === 'retry-exhausted' && row.kind === 'transport'
    && row.errorCode === 'stream_incomplete' && row.kindRetries === 10));
});

test('HTTP auth, quota, and ordinary 4xx failures do not retry despite disconnected wording', async t => {
  const replies = [
    {status: 502, error: {code: 'invalid_api_key', message: disconnectedMessage}},
    {status: 502, error: {code: 'insufficient_quota', message: disconnectedMessage}},
    {status: 502, error: {code: 'cc_switch_upstream_error', message: 'Quota exceeded: ' + disconnectedMessage}},
    {status: 400, error: {code: 'invalid_request_error', message: 'Invalid model'}},
    {status: 403, error: {code: 'forbidden', message: disconnectedMessage}}
  ];
  const calls = new Map();
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); calls.set(req.url, (calls.get(req.url) || 0) + 1);
    const reply = replies[Number(new URL(req.url, 'http://localhost').searchParams.get('case'))];
    res.writeHead(reply.status, {'content-type': 'application/json'});
    res.end(JSON.stringify(reply));
  });
  for (let index = 0; index < replies.length; index++) {
    const route = '/responses?case=' + index;
    const output = await (await fetch(origin + route, {method: 'POST', body: '{}'})).text();
    assert.ok(output.includes(replies[index].error.message));
    assert.equal(calls.get(route), 1, 'case ' + index + ' must not retry');
  }
  assert.equal((await health()).stats.transportRetries, 0);
});

test('generic relay 5xx bodies retry as transport failures and recover', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) {
      res.writeHead(502, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'cc_switch_upstream_error', message: 'Internal server error'}}));
    } else {
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('response.completed', {response: {output: []}}));
    }
  });
  const text = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.match(text, /response\.completed/);
  assert.equal(attempts, 2);
  assert.equal((await health()).stats.transportRetries, 1);
});

test('CC Switch forward failures retry as transport failures without client-visible errors', async t => {
  let attempts = 0;
  const rows = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) {
      res.writeHead(502, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'cc_switch_forward_failed',
        message: 'forward to upstream failed: connect ECONNRESET'}}));
    } else {
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('response.output_text.delta', {delta: 'forward_recovered'})
        + sse('response.completed', {response: {output: []}}));
    }
  }, (event, data) => rows.push({event, ...data}));
  const output = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.match(output, /forward_recovered/);
  assert.doesNotMatch(output, /event: error|cc_switch_forward_failed/);
  assert.equal(attempts, 2);
  assert.equal((await health()).stats.transportRetries, 1);
  assert.ok(rows.some(row => row.event === 'http-error' && row.kind === 'transport'
    && row.errorCode === 'stream_incomplete'));
});

test('bad_response stream errors are retried before any content reaches the client', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(attempts === 1
      ? sse('response.created', {response: {id: 'bad', output: []}})
        + sse('error', {code: 'bad_response', message: 'malformed upstream payload'})
      : sse('response.output_text.delta', {delta: 'clean_run'})
        + sse('response.completed', {response: {output: []}}));
  });
  const text = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.match(text, /clean_run/);
  assert.doesNotMatch(text, /bad_response|event: error/);
  assert.equal(attempts, 2);
  assert.equal((await health()).stats.transportRetries, 1);
});

test('response.failed without details retries invisibly; explicit business errors still fail once', async t => {
  let attempts = 0;
  const calls = {}, events = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); calls[req.url] = (calls[req.url] || 0) + 1;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (req.url.includes('quota') || req.url.includes('auth')) {
      const error = req.url.includes('quota') ? {code: 'insufficient_quota', message: 'Quota exceeded'}
        : {code: 'invalid_api_key', message: 'No available channels for this key'};
      res.end('event: response.failed\ndata: ' + JSON.stringify({type: 'response.failed', response: {error}}) + '\n\n');
    } else if (++attempts <= 2) {
      res.write('event: response.output_item.done\ndata: {"item":{"type":"function_call","name":"must_not_execute"}}\n\n');
      res.end('event: response.failed\ndata: {"type":"response.failed","response":{"status":"failed","error":null}}\n\n');
    } else res.end('event: response.completed\ndata: {"type":"response.completed"}\n\n');
  }, (event, data) => events.push({event, ...data}));
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const output = await response.text();
  assert.match(output, /response.completed/);
  assert.doesNotMatch(output, /response.failed|must_not_execute/);
  assert.equal(attempts, 3);
  assert.equal((await health()).stats.transportRetries, 2);
  assert.equal(events.filter(x => x.errorCode === 'upstream_failed_without_details').length, 2);
  for (const kind of ['quota', 'auth']) {
    await (await fetch(origin + '/responses?' + kind, {method: 'POST', body: '{"stream":true}'})).text();
    assert.equal(calls['/responses?' + kind], 1);
  }
});

test('persistent response.failed without details exhausts the existing transport allowance', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.failed\ndata: {"response":{"status":"failed","error":{}}}\n\n');
  });
  const output = await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.doesNotMatch(output, /response.completed/);
  assert.match(output, /upstream_failed_without_details/);
  assert.match(output, /without error details/);
  assert.equal(attempts, 1 + budget.transport);
  assert.equal((await health()).stats.transportRetryExhausted, 1);
});

async function fixture(t, handler, log = () => {}, options = {}) {
  const upstream = http.createServer(handler);
  const {listenTestServer} = require('./test-loopback.cjs');
  await listenTestServer(upstream);
  // Short waits exercise the real retry loop; policy waits are checked separately.
  // Only tests that require a committed SSE heartbeat shorten its interval.
  // All other tests keep the production timing and original HTTP status.
  const proxy = makeProxy({getUpstream: () => 'http://127.0.0.1:' + upstream.address().port, log,
    retryDelay: () => 10, ...options});
  const origin = await listenTestServer(proxy);
  t.after(async () => {
    proxy.closeAllConnections(); upstream.closeAllConnections();
    await Promise.all([new Promise(resolve => proxy.close(resolve)), new Promise(resolve => upstream.close(resolve))]);
  });
  return {origin, health: async () => (await fetch(origin + ADMIN + '/health')).json()};
}

test('cross-resource rejection degrades lazy history once, then retries invisibly and streams immediately', {timeout: 10000}, async t => {
  const received = [];
  let finish;
  const gate = new Promise(resolve => { finish = resolve; });
  t.after(() => finish());
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received.push({body: Buffer.concat(chunks), headers: req.headers, path: req.url});
    if (received.length <= 2) {
      const encoded = zlib.gzipSync(azureError);
      res.writeHead(400, {'content-type': 'application/json', 'content-encoding': 'gzip'});
      res.write(encoded.subarray(0, 15)); res.end(encoded.subarray(15));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write('event: response.output_text.delta\ndata: {"delta":"recovered"}\n\n');
    await gate;
    res.end('event: response.completed\ndata: {"done":true}\n\n');
  });
  const history = {model: 'offline-only', store: false, stream: true, reasoning: {effort: 'xhigh'},
    include: ['reasoning.encrypted_content'], input: [
    {type: 'reasoning', id: 'rs_keep', encrypted_content: 'fixture', summary: []},
    {type: 'message', id: 'msg_remove', role: 'user', content: 'continue'},
    {type: 'function_call', id: 'fc_remove', name: 'lookup', call_id: 'call_keep', arguments: '{}'},
    {type: 'function_call_output', call_id: 'call_keep', output: 'done'},
    {type: 'web_search_call', id: 'ws_keep_history', status: 'completed', action: {type: 'search', queries: ['keep']}}
  ]};
  const response = await fetch(origin + '/responses?session=original', {method: 'POST', headers: {
    authorization: 'Bearer test-only', 'x-session-id': 'same-session'
  }, body: JSON.stringify(history)});
  assert.equal(response.status, 200);
  const reader = response.body.getReader();
  // Heartbeats from the backoff window may arrive first; content still streams
  // as soon as the upstream produces it, long before the gate is released.
  let streamed = '';
  const streamingDeadline = Date.now() + 3000;
  while (Date.now() < streamingDeadline && !streamed.includes('recovered')) {
    const part = await reader.read();
    if (part.done) break;
    streamed += Buffer.from(part.value).toString();
  }
  assert.match(streamed, /recovered/);
  assert.doesNotMatch(streamed, /response\.completed/);
  finish();
  let tail = '';
  for (;;) { const part = await reader.read(); if (part.done) break; tail += Buffer.from(part.value); }
  assert.match(tail, /response\.completed/);
  assert.equal(received.length, 3);
  // The first attempt keeps reasoning continuity and codex's own history intact.
  const lazyBody = JSON.parse(received[0].body);
  assert.equal(lazyBody.store, false);
  assert.deepEqual(lazyBody.include, ['reasoning.encrypted_content']);
  assert.equal(lazyBody.input[0].type, 'reasoning');
  assert.equal(lazyBody.input[0].encrypted_content, 'fixture');
  assert.equal(lazyBody.input[1].id, 'msg_remove');
  assert.equal(lazyBody.input[4].id, 'ws_keep_history');
  assert.equal(lazyBody.reasoning.effort, 'xhigh');
  assert.equal(lazyBody.input[2].call_id, lazyBody.input[3].call_id);
  // After the cross-resource error the degraded attempts use the v10 stripped body.
  for (const attempt of received.slice(1)) {
    assert.deepEqual(attempt.body, received[1].body);
    assert.equal(attempt.headers.authorization, 'Bearer test-only');
    assert.equal(attempt.headers['x-session-id'], 'same-session');
    assert.equal(attempt.path, '/responses?session=original');
  }
  const stripped = JSON.parse(received[1].body);
  assert.equal(stripped.input.some(item => item.type === 'reasoning'), false);
  assert.equal(stripped.input[0].id, undefined);
  assert.equal(stripped.input.at(-1).id, 'ws_keep_history');
  assert.deepEqual(stripped.include, []);
  assert.equal(stripped.input[1].call_id, stripped.input[2].call_id);
  const state = await health();
  assert.equal(state.stats.resourceRetries, 2);
  assert.equal(state.stats.resourceRetryAccepted, 1);
  assert.equal(state.stats.reasoningKept, 1);
  assert.equal(state.stats.removedReasoningItems, 1);
  assert.equal(state.stats.activeRequests, 0);
});

test('generic different OpenAI resource error is classified as resource', {timeout: 10000}, async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'invalid_request_error',
        message: 'The requested item was created under a different *** OpenAI resource. Use the same resource that created the item to access it.'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'recovered'}) + sse('response.completed', {done: true}));
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify({
    model: 'gpt-6.1-sol-agt', stream: true,
    input: [{type: 'reasoning', id: 'rs_old', encrypted_content: 'fixture'}]
  })});
  assert.equal(response.status, 200);
  assert.match(await response.text(), /recovered/);
  assert.equal(attempts, 2);
  const state = await health();
  assert.equal(state.stats.resourceRetries, 1);
  assert.equal(state.stats.resourceRetryAccepted, 1);
});

test('permanent resource rejection exhausts five retries and preserves the final upstream error', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(400, {'content-type': 'application/json', 'x-last-attempt': String(attempts)});
    res.end(azureError);
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{}'});
  assert.equal(response.status, 400, 'non-streaming responses preserve the upstream error status');
  assert.equal(await response.text(), azureError);
  assert.equal(response.headers.get('x-last-attempt'), '6');
  assert.equal(attempts, 1 + budget.resource);
  const state = await health();
  assert.equal(state.stats.resourceRetries, budget.resource);
  assert.equal(state.stats.resourceRetryExhausted, 1);
});

test('unrelated failures are forwarded once; buffered target error is retried', async t => {
  const counts = new Map();
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    const status = Number(new URL(req.url, 'http://local').searchParams.get('status'));
    const body = req.url.includes('quote')
      ? JSON.stringify({error: {type: 'other_error', message: JSON.parse(azureError).error.message}})
      : status === 400 ? '{"error":{"type":"invalid_request_error","message":"invalid model"}}' : azureError;
    res.writeHead(status, {'content-type': status === 200 ? 'text/event-stream' : 'application/json'});
    res.end(status === 200 ? 'event: error\ndata: ' + body + '\n\n' : body);
  }, () => {}, {heartbeatMs: 5});
  for (const route of ['/responses?status=400', '/responses?status=400&quote=1', '/responses?status=402',
    '/responses?status=200']) {
    const response = await fetch(origin + route, {method: 'POST', body: route.includes('status=200') ? '{"stream":true}' : '{}'});
    assert.equal(response.status, Number(new URL(route, origin).searchParams.get('status')));
    assert.ok(await response.text());
    assert.equal(counts.get(route), route.includes('status=200') ? 6 : 1);
  }
  assert.equal((await health()).stats.resourceRetries, budget.resource);
});

test('errors arriving with delivered content are not replayed and pass through once', async t => {
  const counts = new Map();
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.output_text.delta\ndata: {"delta":"committed"}\n\n'
      + 'event: error\ndata: ' + JSON.stringify({error: {type: 'other_error',
        message: JSON.parse(azureError).error.message}}) + '\n\n');
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.match(text, /committed/);
  assert.match(text, /event: error/);
  assert.equal(counts.get('/responses'), 1);
  assert.equal((await health()).stats.resourceRetries, 0);
});

test('canceling during the backoff cancels the scheduled retry', {timeout: 5000}, async t => {
  let attempts = 0, scheduled;
  const waiting = new Promise(resolve => { scheduled = resolve; });
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(400, {'content-type': 'application/json'}); res.end(azureError);
  }, event => { if (event === 'retry-scheduled') scheduled(); }, {retryDelay: () => 200});
  const req = http.request(origin + '/responses', {method: 'POST'});
  req.on('error', () => {}); req.end('{}');
  await waiting;
  req.destroy();
  await new Promise(resolve => setTimeout(resolve, 1200));
  assert.equal(attempts, 1);
  const state = await health();
  assert.equal(state.stats.resourceRetries, 0);
  assert.equal(state.stats.activeRequests, 0);
});

test('oversized error is preserved and interrupted HTTP error retries as transport failure', {timeout: 5000}, async t => {
  const counts = new Map();
  const oversized = JSON.stringify({error: {...JSON.parse(azureError).error, extra: 'x'.repeat(100000)}});
  const {origin, health} = await fixture(t, async (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    res.writeHead(400, {'content-type': 'application/json'});
    if (req.url.includes('partial')) {
      res.write(azureError);
      await new Promise(resolve => setTimeout(resolve, 20));
      res.destroy();
    } else res.end(oversized);
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{}'});
  assert.equal(await response.text(), oversized);
  const partial = await fetch(origin + '/responses?partial=1', {method: 'POST', body: '{}'});
  assert.equal(partial.status, 502);
  await partial.text();
  assert.deepEqual([...counts.values()], [1, 11]);
  assert.equal((await health()).stats.resourceRetries, 0);
  assert.equal((await health()).stats.transportRetries, budget.transport);
});

test('retry waits plateau beyond the old five-retry limit and honor server minimums', () => {
  assert.deepEqual(Array.from({length: schedules.RESOURCE.length}, (_, i) => retryDelayMs('resource', i, {}, 0, () => 0)),
    schedules.RESOURCE);
  assert.deepEqual(Array.from({length: schedules.RATE.length}, (_, i) => retryDelayMs('rateLimit', i, {}, 0, () => 0)),
    schedules.RATE);
  assert.equal(retryDelayMs('rateLimit', 0, {'retry-after': '90'}, 0, () => 0.5), 90500);
  assert.equal(retryDelayMs('resource', 0, {'x-ms-retry-after-ms': '15000'}), 15000);
  assert.equal(retryDelayMs('rateLimit', 0, {'retry-after': 'Thu, 22 Oct 2026 07:01:30 GMT'},
    Date.parse('2026-10-22T07:00:00Z'), () => 0), 90000);
  assert.equal(retryDelayMs('rateLimit', 0, {'retry-after': 'invalid'}, 0, () => 0), schedules.RATE[0]);
  assert.equal(retryDelayMs('rateLimit', schedules.RATE.length + 1, {}, 0, () => 0), schedules.RATE.at(-1));
  assert.equal(retryDelayMs('transport', schedules.TRANSPORT.length + 1, {}, 0, () => 0), schedules.TRANSPORT.at(-1));
  assert.equal(retryDelayMs('availability', schedules.AVAILABILITY.length + 1, {}, 0, () => 0), schedules.AVAILABILITY.at(-1));
});

test('mixed HTTP throttling and resource rejections preserve the request', async t => {
  const bodies = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(Buffer.concat(chunks));
    if (bodies.length <= 5) {
      res.writeHead(bodies.length % 2 ? 429 : 400, {'content-type': 'application/json', 'retry-after': '30'});
      res.end(bodies.length % 2 ? rateError : azureError);
    } else { res.writeHead(200, {'content-type': 'application/json'}); res.end('{"status":"completed","ok":true}'); }
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify({input: 'keep'})});
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {status:'completed',ok: true});
  assert.equal(bodies.length, 6);
  for (const body of bodies) assert.deepEqual(body, bodies[0]);
  const state = await health();
  assert.equal(state.stats.resourceRetries, 2);
  assert.equal(state.stats.rateLimitRetries, 3);
  assert.equal(state.stats.resourceRetryAccepted, 1);
  assert.equal(state.stats.rateLimitRetryAccepted, 1);
});

test('HTTP throttling stays invisible through empty progress keepalives', async t => {
  let attempts = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) { res.writeHead(429, {'content-type': 'application/json'}); res.end(rateError); }
    else { res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end('event: response.completed\ndata: {"type":"response.completed","response":{"output":[]}}\n\n'); }
  }, () => {}, {heartbeatMs: 5});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^text\/event-stream/);
  const text = await response.text();
  assert.match(text, /response.in_progress/);
  assert.match(text, /response.completed/);
  assert.doesNotMatch(text, /rate limit|event: error/);
  assert.equal(attempts, 2);
});

function sse(type, value, newline = '\n') {
  return 'event: ' + type + newline + 'data: ' + JSON.stringify({type, ...value}) + newline + newline;
}

test('buffered incomplete SSE is preserved and logged without retry or synthetic completion', async t => {
  const rows = [];
  const body = sse('response.incomplete', {response: {status: 'incomplete',
    incomplete_details: {reason: 'max_output_tokens'},
    usage: {input_tokens: 80123, output_tokens: 1208, total_tokens: 81331,
      output_tokens_details: {reasoning_tokens: 348}}}});
  let attempts = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(body);
  }, (event, data) => rows.push({event, ...data}), {bufferMode: 'buffer'});
  const response = await fetch(origin + '/responses', {method: 'POST',
    body: JSON.stringify({model: 'offline-test', stream: true, max_output_tokens: 4096, input: 'offline-only'})});
  assert.equal(response.status, 200);
  assert.equal(await response.text(), body);
  assert.equal(attempts, 1);
  assert.equal(rows.filter(row => row.event === 'response-incomplete').length, 1);
  assert.deepEqual(rows.find(row => row.event === 'response-incomplete'), {
    event: 'response-incomplete', requestId: rows.find(row => row.event === 'request-started').requestId,
    reason: 'max_output_tokens', source: 'sse-buffered',
    usage: {input_tokens: 80123, output_tokens: 1208, total_tokens: 81331, reasoning_tokens: 348}
  });
  assert.equal(rows.find(row => row.event === 'request-started').maxOutputTokens, 4096);
  assert.equal(rows.some(row => row.event === 'retry-dispatched' || row.event === 'transport-error'), false);
  assert.equal(rows.find(row => row.event === 'request-finished').outcome, 'failed');
  assert.doesNotMatch(body, /response\.completed/);
});

test('streamed incomplete SSE is preserved and is not mislabeled as a transport disconnect', async t => {
  const rows = [];
  const body = sse('response.output_text.delta', {delta: 'partial output'})
    + sse('response.incomplete', {response: {status: 'incomplete',
      incomplete_details: {reason: 'max_output_tokens'}, usage: {input_tokens: 90, output_tokens: 12, total_tokens: 102}}});
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); res.writeHead(200, {'content-type': 'text/event-stream'}); res.end(body);
  }, (event, data) => rows.push({event, ...data}), {bufferMode: 'stream'});
  const response = await fetch(origin + '/responses', {method: 'POST',
    body: JSON.stringify({model: 'offline-test', stream: true, input: 'offline-only'})});
  assert.equal(await response.text(), body);
  assert.deepEqual(rows.filter(row => row.event === 'response-incomplete').map(row => row.source), ['sse-streamed']);
  assert.equal(rows.some(row => row.event === 'transport-error' && row.code === 'stream_closed_after_forward'), false);
  assert.equal(rows.find(row => row.event === 'request-finished').outcome, 'failed');
});

test('non-SSE incomplete JSON is preserved with a failed outcome', async t => {
  const rows = [];
  const body = JSON.stringify({id: 'resp_offline', status: 'incomplete',
    incomplete_details: {reason: 'max_output_tokens'}, output: [{type: 'message', content: [{type: 'output_text', text: 'partial'}]}]});
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); res.writeHead(200, {'content-type': 'application/json'}); res.end(body);
  }, (event, data) => rows.push({event, ...data}));
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"model":"offline-test","input":"offline-only"}'});
  assert.equal(response.status, 200);
  assert.equal(await response.text(), body);
  assert.equal(rows.filter(row => row.event === 'response-incomplete').length, 1);
  assert.equal(rows.find(row => row.event === 'response-incomplete').source, 'json');
  assert.equal(rows.some(row => row.event === 'retry-dispatched'), false);
  assert.equal(rows.find(row => row.event === 'request-finished').outcome, 'failed');
});

test('gzip fragmented SSE resource/rate rejections are intercepted before any model output', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, async (req, res) => {
    req.resume(); attempts++;
    let text;
    if (attempts <= 2) {
      const error = JSON.parse(attempts === 1 ? rateError : azureError).error;
      text = sse('response.created', {response: {id: 'failed_' + attempts, output: []}}, '\r\n')
        + sse('response.failed', {response: {error, output: []}}, '\r\n');
    } else text = sse('response.created', {response: {id: 'success', output: []}})
      + sse('response.output_text.delta', {delta: '恢复成功'})
      + sse('response.completed', {response: {output: []}});
    const zipped = zlib.gzipSync(text);
    res.writeHead(200, {'content-type': 'text/event-stream', 'content-encoding': 'gzip', 'content-length': zipped.length});
    res.write(zipped.subarray(0, 25));
    await new Promise(resolve => setTimeout(resolve, 5));
    res.end(zipped.subarray(25));
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-encoding'), null);
  const text = await response.text();
  assert.match(text, /恢复成功/);
  assert.match(text, /success/);
  assert.doesNotMatch(text, /failed_1|failed_2|rate limit|different Azure|response.failed/);
  assert.equal(attempts, 3);
  const state = await health();
  assert.equal(state.stats.streamRetryErrors, 2);
  assert.equal(state.stats.resourceRetries, 1);
  assert.equal(state.stats.rateLimitRetries, 1);
});

test('errors before the first content event are retried; tool output from failed attempts is discarded', async t => {
  const counts = new Map();
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    res.writeHead(200, {'content-type': 'text/event-stream'});
    // A tool item without any delta still belongs to the retryable window.
    res.end(sse('response.created', {response: {output: []}})
      + sse('response.output_item.added', {item: {type: 'function_call', call_id: 'keep'}})
      + (counts.get(req.url) === 1 ? sse('error', JSON.parse(rateError).error)
        : sse('response.completed', {response: {output: []}})));
  });
  const response = await fetch(origin + '/responses?tool=1', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.doesNotMatch(text, /rate limit exceeded/);
  assert.equal(counts.get('/responses?tool=1'), 2);
  assert.equal((text.match(/event: response.output_/g) || []).length, 1);
  assert.equal((await health()).stats.rateLimitRetries, 1);
});

test('quota errors are not retried and streaming exhaustion returns a terminal error', async t => {
  let rateAttempts = 0, quotaAttempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume();
    if (req.url.includes('quota')) {
      quotaAttempts++;
      res.writeHead(429, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'insufficient_quota', type: 'rate_limit_error', message: 'Quota exceeded'}}));
    } else {
      rateAttempts++;
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('error', JSON.parse(rateError).error));
    }
  }, () => {}, {heartbeatMs: 5});
  const quota = await fetch(origin + '/responses?quota=1', {method: 'POST', body: '{}'});
  assert.equal(quota.status, 429); await quota.text();
  assert.equal(quotaAttempts, 1);
  const rate = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.equal(rate.status, 200);
  const text = await rate.text();
  assert.equal((text.match(/event: error/g) || []).length, 1);
  assert.equal(rateAttempts, 1 + budget.rateLimit);
  const state = await health();
  assert.equal(state.stats.rateLimitRetries, budget.rateLimit);
  assert.equal(state.stats.rateLimitRetryExhausted, 1);
  assert.equal(state.stats.activeRequests, 0);
});

test('server delay beyond total deadline is never shortened into an early retry', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(429, {'content-type': 'application/json', 'retry-after': '2000'}); res.end(rateError);
  }, () => {}, {retryDelay: retryDelayMs});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{}'});
  assert.equal(response.status, 429); await response.text();
  assert.equal(attempts, 1);
  assert.equal((await health()).stats.rateLimitRetryExhausted, 1);
});

test('heartbeat terminal handles JSON null, nested and malformed provider errors', async t => {
  for (const strict of [true,false]) for (const [payload,code,message] of [
    [null,'upstream_error','Upstream returned HTTP 401'],
    [{response:{status:'failed',error:{code:'invalid_api_key',message:'Test rejection'}}},'invalid_api_key','Test rejection'],
    [{error:{type:['invalid'],code:123,message:{reason:'denied'}}},'123','Upstream returned HTTP 401'],
    [{error:{type:'  ',code:[],message:' '}},'upstream_error','Upstream returned HTTP 401'],
    ['Rejected','upstream_error','Rejected'],
  ]) {
    let calls=0;
    const {origin,health}=await fixture(t,(req,res)=>{
      req.resume(); calls++;
      setTimeout(()=>{res.writeHead(401,{'content-type':'application/json'});res.end(JSON.stringify(payload));},55);
    },()=>{},{heartbeatMs:5});
    const response=await fetch(origin+'/v1/responses',{method:'POST',headers:{'user-agent':strict?'codex_cli_rs':'generic-client'},body:'{"stream":true}',signal:AbortSignal.timeout(3000)});
    const text=await response.text();
    const frames=text.split('\n').filter(line=>line.startsWith('data:')).map(line=>JSON.parse(line.slice(5)));
    const last=frames.at(-1), detail=strict?last.response.error:last;
    assert.equal(calls,1); assert.equal((await health()).stats.activeRequests,0);
    assert.equal(frames.filter(v=>v.type!=='response.in_progress').length,1);
    assert.equal(last.type,strict?'response.failed':'error');
    assert.equal(typeof detail.type,'string');assert.ok(detail.type.trim());
    assert.equal(detail.code,code);assert.equal(detail.message,message);
    if (strict) assert.equal(last.response.id,frames[0].response.id);
  }
});

test('opaque ping and operation evidence veto replay even when a later frame is transient',async t=>{
  for (const [event,field] of [['ping','tool_calls'],['ping','result'],['ping','opaque'],['response.failed','tool_call'],['response.failed','function_call'],['response.failed','refusal'],['response.failed','result'],['response.failed','part'],['response.in_progress','tool_call'],['ping','plain']]) {
    let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;res.writeHead(200,{'content-type':'text/event-stream'});
      if (calls>1) return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
      const extra=field==='plain'?{}:{[field]:field==='tool_calls'?[{id:'attempt'}]:'evidence'};
      const first=event==='response.failed'?'':sse(event,event==='ping'?extra:{response:extra});
      res.end(first+sse('response.failed',{response:{status:'failed',error:{code:'server_error',message:'Retryable server error'},...(event==='response.failed'?extra:{})}}));
    },()=>{},{heartbeatMs:1000,bufferMode:'buffer'});
    const reply=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
    const text=await reply.text();assert.equal(calls,field==='plain'?2:1,event+' '+field);assert.equal(text.includes('response.completed'),field==='plain');
  }
});

test('Codex receives one failed terminal with the actual cause after an SSE heartbeat', async t => {
  for (const [key, value] of [['originator','codex_cli_rs'],['user-agent','Codex Desktop/1.2.3'],['x-codex-turn-metadata','{}']]) {
    let calls = 0;
    const {origin} = await fixture(t,(req,res)=>{
      calls++; req.resume();
      setTimeout(()=>{
        res.writeHead(401,{'content-type':'application/json'});
        res.end(JSON.stringify({error:{type:'authentication_error',code:'invalid_api_key',message:'Test rejection'}}));
      }, 60);
    },()=>{},{heartbeatMs:5});
    const response=await fetch(origin+'/v1/responses',{method:'POST',headers:{[key]:value},body:'{"stream":true}'});
    const text=await response.text();
    assert.equal(calls,1);
    const data=text.split('\n').filter(line=>line.startsWith('data:')).map(line=>JSON.parse(line.slice(5)));
    assert.equal(data[0].type,'response.in_progress');
    assert.equal(data.filter(frame=>frame.type==='response.failed').length,1);
    assert.doesNotMatch(text,/event: (?:error|response.completed)/);
    const last=data.at(-1);
    assert.equal(last.response.id,data[0].response.id);
    assert.equal(last.response.status,'failed');
    assert.equal(last.response.error.code,'invalid_api_key');
    assert.equal(last.response.error.message,'Test rejection');
    assert.deepEqual(last.response.output,[]);
  }
});

test('Sub2API stream read failures retry before delivery but respect vetoes and client bindings', async t=>{
  for (const code of ['upstream_stream_read_error','upstream_stream_truncated']) {
    for (const bound of ['none','veto','stored','hosted','partial']) {
      let attempts=0;
      const {origin}=await fixture(t,(req,res)=>{
        req.resume(); attempts++;
        res.writeHead(200,{'content-type':'text/event-stream',...(bound==='veto'?{'x-should-retry':'false'}:{})});
        if (attempts>1) return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
        const prefix=bound==='hosted'?sse('response.web_search_call.in_progress',{item_id:'x'}):'';
        res.end(prefix+sse('response.failed',{response:{status:'failed',output:bound==='partial'?[{type:'message',content:[{type:'output_text',text:'partial'}]}]:[],error:{type:'upstream_error',code,message:'Gateway interrupted'}}}));
      });
      const reply=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:true,store:bound==='stored'})});
      const text=await reply.text();
      assert.equal(attempts,bound==='none'?2:1,code+' '+bound);
      assert.equal(text.includes('response.completed'),bound==='none');
    }
  }
});

test('HTTP retry exhaustion after heartbeat uses a valid Responses error event', async t => {
  let attempts = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(429, {'content-type': 'application/json'}); res.end(rateError);
  }, () => {}, {heartbeatMs: 5});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.equal(attempts, 1 + budget.rateLimit);
  const errors = text.split('\n').filter(x => x.startsWith('data:')).map(x => JSON.parse(x.slice(5))).filter(x => x.type === 'error');
  assert.equal(errors.length, 1);
  assert.equal(errors[0].type, 'error');
  assert.equal(errors[0].code, 'rate_limit_exceeded');
});

test('failed response output is discarded and never delivered to client tools', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.failed', {response: {error: JSON.parse(rateError).error,
      output: [{type: 'function_call', call_id: 'already_executed'}]}}));
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.doesNotMatch(await response.text(), /already_executed/);
  assert.equal(attempts, 1 + budget.rateLimit);
  assert.equal((await health()).stats.rateLimitRetries, budget.rateLimit);
});

test('stream closes after buffered reasoning and tools, then recovers without failed output', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (attempts === 1) {
      res.end(sse('response.output_item.added', {item: {type: 'reasoning', summary: []}})
        + sse('response.output_item.done', {item: {type: 'function_call', call_id: 'discard_failed_tool'}}));
    } else res.end(sse('response.output_text.delta', {delta: 'only_success'})
      + sse('response.completed', {response: {output: []}}));
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.match(text, /only_success/);
  assert.doesNotMatch(text, /discard_failed_tool|reasoning|event: error/);
  assert.equal(attempts, 2);
  assert.equal((await health()).stats.transportRetries, 1);
});

test('a long upstream SSE gap after the first delta does not truncate the response', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write(sse('response.created', {response: {status: 'in_progress'}}));
    res.write(sse('response.output_text.delta', {delta: 'kept'}));
    setTimeout(() => res.end(sse('response.completed', {response: {output: []}})), 100);
  }, () => {}, {idleTimeoutMs: 1000, streamIdleTimeoutMs: 40, heartbeatMs: 5});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.match(text, /response.output_text.delta/);
  assert.match(text, /response.completed/);
  assert.equal(attempts, 1);
  assert.equal((await health()).stats.transportRetries, 0);
});

test('request log IDs expose the active classified policy and final exhaustion', async t => {
  const rows = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); res.writeHead(429, {'content-type': 'application/json'}); res.end(rateError);
  }, (event, data) => rows.push({event, ...data}));
  await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  const ids = new Set(rows.filter(x => x.requestId !== undefined).map(x => x.requestId));
  assert.equal(ids.size, 1);
  assert.equal(rows.filter(x => x.event === 'retry-dispatched').length, contract.maxRetries);
  assert.ok(rows.some(x => x.event === 'request-started' && x.maxRetries === contract.maxRetries
    && x.deadlineMs === contract.deadlineMs && x.retryLimits.rateLimit === budget.rateLimit));
  assert.ok(rows.some(x => x.event === 'retry-exhausted' && x.errorCode === 'rate_limit'
    && x.maxRetries === contract.maxRetries && x.kindRetries === budget.rateLimit && x.maxKindRetries === budget.rateLimit));
  assert.ok(rows.some(x => x.event === 'request-finished' && x.outcome === 'failed'));
});

test('HTTP 503 no available channel and SSE failure retry invisibly with a shared budget', async t => {
  let attempts = 0;
  const rows = [];
  const unavailable = {error: {type: 'invalid_request_error', code: 'cc_switch_upstream_error',
    message: 'CC Switch local proxy failed: 上游错误 (503): {"error":{"message":"分组 azure-test 下模型 offline-mock 无可用渠道（distributor）","type":"server_error"}}'}};
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    if (attempts === 1) {
      res.writeHead(503, {'content-type': 'application/json', 'content-encoding': 'gzip'});
      res.end(zlib.gzipSync(JSON.stringify(unavailable)));
    } else {
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(attempts === 2 ? sse('error', {code: 'no_available_channel', message: 'No available channels'})
        : sse('response.completed', {response: {output: []}}));
    }
  }, (event, data) => rows.push({event, ...data}));
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.match(text, /response.completed/);
  assert.doesNotMatch(text, /event: error|无可用渠道|no_available_channel/);
  assert.equal(attempts, 3);
  const state = (await health()).stats;
  assert.equal(state.availabilityRetries, 2);
  assert.equal(state.availabilityRetryAccepted, 1);
  assert.equal(state.streamRetryErrors, 1);
  assert.ok(rows.some(x => x.event === 'http-error' && x.errorCode === 'no_available_channel'));
  assert.ok(rows.some(x => x.event === 'request-finished' && x.outcome === 'success'));
  assert.deepEqual(Array.from({length: schedules.AVAILABILITY.length}, (_, i) => retryDelayMs('availability', i, {}, 0, () => 0)),
    schedules.AVAILABILITY);
  assert.equal(retryDelayMs('availability', 0, {'retry-after': '80'}, 0, () => 0), 80000);
});

test('persistent unavailable channel exhausts ten retries; quota, auth, and unrelated 503 do not retry', async t => {
  const counts = new Map();
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    const quota = req.url.includes('quota'), auth = req.url.includes('auth'), unrelated = req.url.includes('other');
    res.writeHead(auth ? 401 : 503, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {code: quota ? 'insufficient_quota' : auth ? 'invalid_api_key' : 'server_error',
      message: quota ? 'No available channels: quota exhausted' : unrelated ? 'Internal server error' : 'No available channels'}}));
  }, () => {}, {heartbeatMs: 5});
  for (const route of ['/responses?quota', '/responses?auth']) {
    await (await fetch(origin + route, {method: 'POST', body: '{}'})).text();
    assert.equal(counts.get(route), 1);
  }
  // Unknown 503 bodies are generic transport failures and retry to exhaustion.
  await (await fetch(origin + '/responses?other', {method: 'POST', body: '{}'})).text();
  assert.equal(counts.get('/responses?other'), 1 + budget.transport);
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.equal((text.match(/event: error/g) || []).length, 1);
  assert.equal(counts.get('/responses'), 1 + budget.availability);
  const stats = (await health()).stats;
  assert.equal(stats.availabilityRetries, budget.availability);
  assert.equal(stats.availabilityRetryExhausted, 1);
  assert.equal(stats.activeRequests, 0);
});

test('extended SSE rate-limit recovery stays invisible beyond five retries', async t => {
  let attempts = 0;
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(attempts <= 8
      ? sse('response.output_item.added', {item: {type: 'function_call', call_id: 'discard_' + attempts}})
        + sse('error', JSON.parse(rateError).error)
      : sse('response.output_text.delta', {delta: 'recovered_after_eight'})
        + sse('response.completed', {response: {output: []}}));
  }, () => {}, {heartbeatMs: 5});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.match(text, /response.in_progress/);
  assert.match(text, /recovered_after_eight/);
  assert.match(text, /response.completed/);
  assert.doesNotMatch(text, /discard_|event: error|rate_limit|response.failed/);
  assert.equal(attempts, 9);
  const state = await health();
  assert.equal(state.filterVersion, FILTER_VERSION);
  assert.equal(state.retryPolicy.maxRetries, contract.maxRetries);
  assert.equal(state.stats.rateLimitRetries, 8);
  assert.equal(state.stats.rateLimitRetryAccepted, 1);
});

test('mixed failures retain per-kind backoff and cannot multiply the total budget', async t => {
  let attempts = 0;
  const waits = [], rows = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    const error = attempts <= 5 ? JSON.parse(azureError).error
      : attempts <= 15 ? {code: 'no_available_channel', message: 'No available channels'}
      : attempts <= 20 ? JSON.parse(rateError).error
      : {code: 'stream_incomplete', message: 'Stream disconnected before completion'};
    res.end(sse('error', error));
  }, (event, data) => rows.push({event, ...data}), {
    heartbeatMs: 5,
    retryDelay: (kind, index) => { waits.push({kind, index}); return 10; }
  });
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.equal((text.match(/event: error/g) || []).length, 1);
  assert.equal(attempts, 1 + contract.maxRetries);
  assert.deepEqual(waits.filter(x => x.kind === 'availability').map(x => x.index),
    Array.from({length: 10}, (_, i) => i));
  assert.deepEqual(waits.filter(x => x.kind === 'rateLimit').map(x => x.index), [0, 1, 2, 3, 4]);
  const stats = (await health()).stats;
  assert.equal(stats.resourceRetries + stats.availabilityRetries + stats.rateLimitRetries + stats.transportRetries, contract.maxRetries);
  assert.equal(stats.transportRetries, 0);
  assert.ok(rows.some(x => x.event === 'retry-exhausted' && x.retries === contract.maxRetries && x.kindRetries === 0));
});

test('lazy history forwards unchanged codex requests byte-for-byte', async t => {
  const bodies = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(Buffer.concat(chunks));
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {output: [], usage: {
      input_tokens: 120, output_tokens: 45, input_tokens_details: {cached_tokens: 100}}}}));
  });
  // Codex itself always sends store:false plus include reasoning.encrypted_content.
  const original = JSON.stringify({model: 'gpt-test', store: false, stream: true,
    include: ['reasoning.encrypted_content'],
    input: [
      {type: 'message', id: 'msg_1', role: 'user', content: 'hi'},
      {type: 'reasoning', id: 'rs_1', encrypted_content: 'cipher', summary: []},
      {type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'shell', arguments: '{}'}
    ]});
  const response = await fetch(origin + '/responses', {method: 'POST', body: original});
  assert.equal(response.status, 200);
  assert.equal(bodies.length, 1);
  assert.ok(bodies[0].equals(Buffer.from(original)));
  const state = await health();
  assert.equal(state.stats.reasoningKept, 1);
  assert.equal(state.stats.removedReasoningItems, 0);
  assert.equal(state.stats.removedItemIds, 0);
});

test('streamed completion survives arbitrary UTF-8 and SSE chunk boundaries', async t => {
  const events = [];
  const delta = sse('response.output_text.delta', {delta: '开始'});
  // A named SSE event is sufficient; data.type is optional.
  const terminal = 'event: response.completed\r\ndata: ' + JSON.stringify({response: {
    output: [{type: 'message', content: '结束'}], usage: {input_tokens: 9, output_tokens: 4}
  }}) + '\r\n\r\n';
  const {origin} = await fixture(t, async (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write(delta);
    await new Promise(resolve => setTimeout(resolve, 5));
    const bytes = Buffer.from(terminal);
    for (let offset = 0; offset < bytes.length; offset += 3) {
      res.write(bytes.subarray(offset, offset + 3));
      await new Promise(resolve => setTimeout(resolve, 1));
    }
    res.end();
  }, () => {}, {recorder: {observe: (event, data) => events.push({event, ...data})}});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"store":false,"stream":true}'});
  const output = await response.text();
  // A short upstream delay may cross the local heartbeat interval. The
  // heartbeat is a valid Responses SSE event and must not change the
  // upstream delta or terminal payload.
  assert.equal(output.replace(/^event: response\.in_progress\ndata: .*?\n\n/, ''), delta + terminal);
  assert.equal(events.filter(row => row.event === 'response-usage').length, 1);
  assert.deepEqual(events.find(row => row.event === 'response-usage').usage, {input_tokens: 9, output_tokens: 4});
  assert.equal(events.find(row => row.event === 'request-finished').outcome, 'success');
});

test('ordinary delta text cannot impersonate a terminal event or cause replay', async t => {
  let attempts = 0;
  const events = [];
  const {origin} = await fixture(t, async (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write(sse('response.output_text.delta', {delta: 'first'}));
    await new Promise(resolve => setTimeout(resolve, 5));
    res.end(sse('response.output_text.delta', {delta: 'literal response.completed here'})
      + sse('response.output_item.done', {item: {type: 'function_call', call_id: 'only_once'}}));
  }, () => {}, {recorder: {observe: (event, data) => events.push({event, ...data})}});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await response.text();
  assert.equal((text.match(/only_once/g) || []).length, 1);
  assert.equal(attempts, 1);
  assert.equal(events.filter(row => row.event === 'response-usage').length, 0);
  assert.equal(events.find(row => row.event === 'request-finished').outcome, 'failed');
});

test('untyped SSE data is ignored and a same-chunk named completion is recognized', async t => {
  const events = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('data: {}\n\ndata: null\n\ndata: 7\n\ndata: {"type":7}\n\n'
      + sse('response.output_text.delta', {delta: 'valid'})
      + 'event: response.completed\ndata: {"response":{"usage":{"input_tokens":1,"output_tokens":2}}}\n\n');
  }, () => {}, {recorder: {observe: (event, data) => events.push({event, ...data})}});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  assert.match(await response.text(), /valid/);
  assert.equal(events.find(row => row.event === 'request-finished').outcome, 'success');
  assert.equal(events.filter(row => row.event === 'response-usage').length, 1);
});

test('completion without deltas records forwarding and usage exactly once', async t => {
  const events = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {output: [], usage: {input_tokens: 2, output_tokens: 0}}}));
  }, () => {}, {recorder: {observe: (event, data) => events.push({event, ...data})}});
  await (await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'})).text();
  assert.equal(events.filter(row => row.event === 'forwarded').length, 1);
  assert.equal(events.filter(row => row.event === 'response-usage').length, 1);
  assert.equal(events.find(row => row.event === 'request-finished').outcome, 'success');
});

test('HTTP authentication status and either business error field prevent retries', async t => {
  const counts = new Map();
  const cases = [
    {status: 401, error: {code: 'server_error', message: 'Unauthorized'}},
    {status: 403, error: {code: 'cc_switch_forward_failed', message: 'Forbidden'}},
    {status: 502, error: {code: 'server_error', type: 'authentication_error', message: 'Denied'}},
    {status: 503, error: {code: 'server_error', type: 'insufficient_quota', message: 'Exhausted'}}
  ];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    const selected = cases[Number(req.url.split('=')[1])];
    res.writeHead(selected.status, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: selected.error}));
  });
  for (let index = 0; index < cases.length; index++) {
    const route = '/responses?case=' + index;
    const response = await fetch(origin + route, {method: 'POST', body: '{}'});
    assert.equal(response.status, cases[index].status);
    await response.text();
    assert.equal(counts.get(route), 1);
  }
});

test('SSE event names cannot overwrite top-level authentication or quota classifications', async t => {
  const cases = [
    {event: 'error', detail: {code: 'server_error', type: 'authentication_error', message: 'Unauthorized'}},
    {event: 'response.failed', detail: {code: 'invalid_api_key', message: 'Unauthorized'}},
    {event: 'response.failed', detail: {code: 'server_error', type: 'authentication_error', message: 'Unauthorized'}},
    {event: 'error', detail: {code: 'server_error', type: 'insufficient_quota', message: 'Exhausted'}}
  ];
  const counts = new Map(), events = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); counts.set(req.url, (counts.get(req.url) || 0) + 1);
    const url = new URL(req.url, 'http://local');
    const selected = cases[Number(url.searchParams.get('case'))];
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (url.searchParams.has('after')) res.write(sse('response.output_text.delta', {delta: 'already delivered'}));
    res.end('event: ' + selected.event + '\ndata: ' + JSON.stringify(selected.detail) + '\n\n');
  }, (event, data) => events.push({event, ...data}));
  for (const after of [false, true]) {
    for (let index = 0; index < cases.length; index++) {
      const route = '/responses?case=' + index + (after ? '&after=1' : '');
      const response = await fetch(origin + route, {method: 'POST', body: '{"stream":true}'});
      await response.text();
      assert.equal(counts.get(route), 1, route);
    }
  }
  assert.equal(events.filter(row => row.event === 'retry-scheduled').length, 0);
  assert.equal(events.filter(row => row.event === 'stream-error' && row.kind !== 'other').length, 0);
});

test('dashboard pushes fresh snapshots while the recorder version is unchanged', {timeout: 5000}, async t => {
  let snapshots = 0;
  const {origin} = await fixture(t, (req, res) => { req.resume(); res.end(); }, () => {}, {
    token: 'offline-control-token', recorder: {snapshot: () => ({version: 1, samples: ++snapshots})}
  });
  const controller = new AbortController();
  try {
    const response = await fetch(origin + ADMIN + '/ui/stream', {
      headers: {'x-filter-token': 'offline-control-token'}, signal: controller.signal
    });
    const reader = response.body.getReader();
    let received = '';
    while ((received.match(/event: snapshot/g) || []).length < 2) {
      const next = await reader.read();
      assert.equal(next.done, false);
      received += Buffer.from(next.value).toString();
    }
    assert.match(received, /"samples":1/);
    assert.match(received, /"samples":2/);
  } finally { controller.abort(); }
});

test('official runtime configuration 503 fails fast instead of retrying as a transient relay error', async t => {
  let attempts = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    attempts++;
    res.writeHead(503, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: 'official_cpa_runtime_source_or_request_invalid'}));
  }, () => {}, {retryDelay: () => 10});
  const response = await fetch(origin + '/responses', {method: 'POST', body: '{}'});
  const text = await response.text();
  assert.equal(response.status, 503);
  assert.equal(attempts, 1, 'configuration/runtime error must not consume transport retries');
  assert.match(text, /official_cpa_runtime_source_or_request_invalid/);
});

test('maxActive rejects excess Responses requests with 429 without opening another upstream stream', {timeout: 10000}, async t => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let firstStarted;
  const started = new Promise(resolve => { firstStarted = resolve; });
  const {origin} = await fixture(t, async (req, res) => {
    req.resume();
    firstStarted();
    await gate;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {output: []}}));
  }, () => {}, {maxActive: 1});
  const first = fetch(origin + '/responses', {method: 'POST', body: '{}'});
  await started;
  const second = await fetch(origin + '/responses', {method: 'POST', body: '{}'});
  const secondText = await second.text();
  assert.equal(second.status, 429);
  assert.match(secondText, /filter_concurrency_limit/);
  release();
  const firstResponse = await first;
  await firstResponse.text();
  assert.equal(firstResponse.status, 200);
});

test('an explicit hard turn-limit rejection is learned and returned after one attempt', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-hard-turn-terminal-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  fs.writeFileSync(learnedPath, JSON.stringify({version: 1, models: {'offline-hard-limit': {
    turnLimit: null, inputItemLimit: 800, hardInputItemLimit: 1000,
    observedAt: '2026-12-20T00:00:00.000Z', source: 'fixture'}}}), 'utf8');
  const seen = [], rows = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({session: req.headers['session-id'] || '', body: Buffer.concat(chunks).toString('utf8')});
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded', type: 'invalid_request_error',
      message: 'session reached 105 model turns'}}));
  }, (event, data) => rows.push({event, ...data}), {contextGuardLearnedPath: learnedPath});
  const body = JSON.stringify({model: 'offline-hard-limit', stream: true,
    input: [{type: 'message', role: 'user', content: 'continue'}]});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'hard-limit-session'}, body});
  const text = await response.text();
  assert.ok([200, 400].includes(response.status), 'the streaming request keeps an allowed transport status');
  assert.match(text, /session_turn_limit_exceeded/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].session, 'hard-limit-session');
  const forwarded = JSON.parse(seen[0].body);
  assert.equal(forwarded.model, 'offline-hard-limit');
  assert.deepEqual(forwarded.input, JSON.parse(body).input);
  assert.equal(forwarded.store, false);
  assert.equal((await health()).stats.contextGuardLimitRejections, 1);
  const rule = JSON.parse(fs.readFileSync(learnedPath, 'utf8')).models['offline-hard-limit'];
  assert.equal(rule.hardTurnLimit, 105);
  assert.equal(rule.turnLimit, 89);
  assert.equal(rule.inputItemLimit, 800);
  assert.equal(rule.hardInputItemLimit, 1000);
  assert.ok(rows.some(row => row.event === 'context-guard-learned' && row.hardTurnLimit === 105));
  assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected' && row.retryable === false));
  assert.ok(!rows.some(row => row.event === 'context-guard-session-rotated'));
});

test('model-turn refusals fold complete tool rounds and respect disabled excerpts', async t => {
  for (const mode of ['tool-rounds', 'verbatim', 'cannot-fit']) await t.test(mode, async t => {
    const input = [{type:'message',role:'system',content:'instructions'},
      {type:'message',role:'user',content:'first'}, {type:'message',role:'user',content:'second'}];
    for (let i=0;i<105;i++) input.push({type:'function_call',call_id:'call-'+i,name:'fixture',arguments:'{}'},
      {type:'function_call_output',call_id:'call-'+i,output:mode === 'cannot-fit' ? 'x'.repeat(2500) : 'result-'+i});
    input.push({type:'message',role:'user',content:'continue'});
    const seen = [], rows = [];
    const {origin} = await fixture(t, async (req,res) => {
      const parts = [];
      for await (const chunk of req) parts.push(chunk);
      seen.push(JSON.parse(Buffer.concat(parts)));
      res.writeHead(seen.length === 1 ? 400 : 200, {'content-type':'application/json'});
      res.end(JSON.stringify(seen.length === 1 ? {error:{message:'本会话累计调用已达 105 次上限'}}
        : {status:'completed',output:[],usage:{total_tokens:2}}));
    }, (event,data) => rows.push({event,...data}), {getContextGuardConfig:()=>({enabled:false,
      ...(mode === 'tool-rounds' ? {} : {turnWindow:{allowExcerpts:false,digestBudget:30000}})})});
    const out = await fetch(origin+'/responses', {method:'POST', body:JSON.stringify({model:'m',input})});
    const payload = await out.json();
    assert.deepEqual(seen[0].input,input);
    if (mode === 'cannot-fit') {
      assert.equal(seen.length,1);
      assert.equal(out.status,400);
      assert.match(payload.error.message,/105/);
      return;
    }
    assert.equal(out.status,200);
    assert.equal(payload.status,'completed');
    assert.equal(seen.length,2);
    const second = seen[1].input;
    assert.ok(second.length<input.length);
    assert.deepEqual(second.slice(-3),input.slice(-3));
    assert.deepEqual(second.filter(x=>x.type==='function_call').map(x=>x.call_id),
      second.filter(x=>x.type==='function_call_output').map(x=>x.call_id));
    assert.ok(rows.find(row=>row.event==='context-guard-limit-rejected' && row.hardTurnLimit===105 && row.localFold));
    if (mode === 'verbatim') assert.match(JSON.stringify(second),/verbatim/);
  });
});

test('hard turn-limit rejection leaves every supported session header unchanged', async t => {
  assert.equal(SESSION_HEADER_NAMES.length, 7);
  for (const alias of SESSION_HEADER_NAMES) {
    await t.test(alias, async t => {
      const seen = [];
      const {origin} = await fixture(t, async (req, res) => {
        for await (const _chunk of req) {}
        seen.push(Object.fromEntries(SESSION_HEADER_NAMES.map(name => [name, req.headers[name] || ''])));
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded', message: 'session reached 105 model turns'}}));
      });
      const original = 'preserve-' + alias;
      const response = await fetch(origin + '/responses', {method: 'POST',
        headers: {'content-type': 'application/json', [alias]: original},
        body: JSON.stringify({model: 'offline-only', stream: true,
          input: [{type: 'message', role: 'user', content: 'continue'}]})});
      assert.equal(response.status, 400);
      assert.match(await response.text(), /session_turn_limit_exceeded/);
      assert.equal(seen.length, 1);
      assert.equal(seen[0][alias], original);
    });
  }
});

test('SSE response.failed hard turn limit is terminal and retains the upstream error', async t => {
  const seen = [], rows = [];
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({session: req.headers['session-id'] || '', body: Buffer.concat(chunks).toString('utf8')});
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.created', {response: {id: 'resp_hard_turn_1', status: 'in_progress', output: []}})
      + sse('response.failed', {response: {status: 'failed', error: {
        code: 'session_turn_limit_exceeded', type: 'invalid_request_error', message: 'session reached 105 model turns'}}}));
  }, (event, data) => rows.push({event, ...data}));
  const body = JSON.stringify({model: 'offline-only', stream: true,
    input: [{type: 'message', role: 'user', content: 'continue'}]});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'sse-hard-limit-session'}, body});
  const text = await response.text();
  assert.equal(response.status, 502);
  assert.match(text, /session_turn_limit_exceeded/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].session, 'sse-hard-limit-session');
  const forwarded = JSON.parse(seen[0].body);
  assert.equal(forwarded.model, 'offline-only');
  assert.deepEqual(forwarded.input, JSON.parse(body).input);
  assert.equal(forwarded.store, false);
  assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected' && row.retryable === false));
  assert.ok(!rows.some(row => row.event === 'context-guard-session-rotated'));
});

test('SSE response.failed 1000-item limit trims once with notice and retries before any content', async t => {
  const bodies = [], rows = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (bodies.length === 1) {
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        type: 'invalid_request_error',
        message: 'Invalid input: Maximum of 1000 items allowed in input. Request id: x'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}));
  const input = Array.from({length: 1100}, (_, i) => ({type: 'message',
    role: i % 2 ? 'assistant' : 'user', content: 'x' + i}));
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({model: 'offline-only', stream: true, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /response\.completed/);
  assert.equal(bodies.length, 2);
  assert.ok(bodies[1].input.length < 1000, 'the retry stays below the observed 1000-item hard limit');
  assert.equal(bodies[1].input[0].role, 'developer');
  assert.match(JSON.stringify(bodies[1].input[0]), /Automatic recovery/);
  assert.equal((await health()).stats.contextGuardInputTrims, 1);
  assert.ok(rows.some(row => row.event === 'context-guard-input-trimmed' && row.removed > 0));
});

test('SSE hard turn-limit learning preserves the item cap without replaying', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-sse-limit-learn-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  fs.writeFileSync(learnedPath, JSON.stringify({version: 1, models: {'offline-sse-limit': {
    turnLimit: null, inputItemLimit: 800, hardInputItemLimit: 1000,
    observedAt: '2026-12-20T00:00:00.000Z', source: 'fixture'}}}), 'utf8');
  const seen = [], rows = [];
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({session: req.headers['session-id'] || '', body: Buffer.concat(chunks).toString('utf8')});
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.failed', {response: {status: 'failed', error: {
      code: 'session_turn_limit_exceeded', message: 'current model has reached 105 model turns'}}}));
  }, (event, data) => rows.push({event, ...data}), {contextGuardLearnedPath: learnedPath});
  const body = JSON.stringify({model: 'offline-sse-limit', stream: true,
    input: [{type: 'message', role: 'user', content: 'continue'}]});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'sse-learn-session'}, body});
  const text = await response.text();
  assert.equal(response.status, 502);
  assert.match(text, /session_turn_limit_exceeded/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].session, 'sse-learn-session');
  const forwarded = JSON.parse(seen[0].body);
  assert.equal(forwarded.model, 'offline-sse-limit');
  assert.deepEqual(forwarded.input, JSON.parse(body).input);
  assert.equal(forwarded.store, false);
  const rule = JSON.parse(fs.readFileSync(learnedPath, 'utf8')).models['offline-sse-limit'];
  assert.equal(rule.turnLimit, 89);
  assert.equal(rule.hardTurnLimit, 105);
  assert.equal(rule.inputItemLimit, 800);
  assert.equal(rule.hardInputItemLimit, 1000);
  assert.ok(rows.some(row => row.event === 'context-guard-learned'
    && row.model === 'offline-sse-limit' && row.turnLimit === 89 && row.inputItemLimit === 800));
});

test('hard turn-limit rejection on /responses/compact is terminal', async t => {
  const seen = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({session: req.headers['session-id'] || '', body: Buffer.concat(chunks).toString('utf8')});
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.failed', {response: {status: 'failed', error: {
      code: 'session_turn_limit_exceeded', message: 'session reached 105 model turns'}}}));
  }, () => {}, {getContextGuardConfig: () => guard});
  const body = JSON.stringify({model: 'offline-only', stream: true,
    input: [{type: 'message', role: 'user', content: 'compact the conversation'}]});
  const response = await fetch(origin + '/responses/compact', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'compact-hard-limit'}, body});
  const text = await response.text();
  assert.equal(response.status, 502);
  assert.match(text, /session_turn_limit_exceeded/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].session, 'compact-hard-limit');
  const forwarded = JSON.parse(seen[0].body);
  assert.equal(forwarded.model, 'offline-only');
  assert.deepEqual(forwarded.input, JSON.parse(body).input);
  assert.equal(forwarded.store, undefined, 'the explicit compact endpoint keeps its compact request shape');
});

test('derived session identity rotates once for a hard turn-limit rejection and the new id is reused', async t => {
  const seen = [], rows = [];
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}};
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({session: req.headers['session-id'] || req.headers.session_id || '',
      body: Buffer.concat(chunks).toString('utf8')});
    if (seen.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded', message: 'session reached 105 model turns'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});
  const input = [{type: 'message', role: 'user', content: 'continue'}];
  for (let i = 0; i < 89; i++) input.push({type: 'message', role: 'assistant', content: 'prior'});
  const headers = {'content-type': 'application/json'};
  const body = JSON.stringify({model: 'offline-only', stream: true, input});
  const first = await fetch(origin + '/responses', {method: 'POST', headers, body});
  assert.equal(first.status, 200);
  assert.match(await first.text(), /response\.completed/);
  assert.equal(seen.length, 2);
  assert.match(seen[0].session, /^cpa-session-/);
  assert.match(seen[1].session, /^cpa-rotated-/);
  assert.notEqual(seen[1].session, seen[0].session);
  assert.equal(seen[1].body, seen[0].body, 'visible client history must survive the rotation byte-for-byte');
  const followup = await fetch(origin + '/responses', {method: 'POST', headers, body});
  assert.equal(followup.status, 200);
  await followup.text();
  assert.equal(seen.length, 3);
  assert.equal(seen[2].session, seen[1].session);
  assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
    && row.reason === 'session_turn_limit_exceeded'));
  assert.equal((await health()).stats.contextGuardSessionRotations, 1);
});

test('hard turn-limit failure is not retried after output was delivered', async t => {
  let streamedAttempts = 0;
  const streamedSessions = [], rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const streamed = await fixture(t, (req, res) => {
    req.resume();
    streamedAttempts++;
    streamedSessions.push(req.headers['session-id'] || '');
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'already delivered'})
      + sse('response.failed', {response: {status: 'failed', error: {code: 'session_turn_limit_exceeded',
        message: 'session reached 105 model turns'}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
  const delivered = await fetch(streamed.origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'delivered-session'},
    body: JSON.stringify({model: 'offline-only', stream: true,
      input: [{role: 'user', content: 'continue'}]})});
  const deliveredBody = await delivered.text();
  assert.equal(streamedAttempts, 1, 'content sent to Codex must never be replayed');
  assert.match(deliveredBody, /already delivered/);
  assert.match(deliveredBody, /session_turn_limit_exceeded/);
  assert.equal(streamedSessions[0], 'delivered-session');
  assert.equal(rows.some(row => row.event === 'context-guard-session-rotated'), false);
  assert.ok(rows.some(row => row.event === 'stream-error'
    && row.errorCode === 'session_turn_limit_exceeded_after_content' && row.retryable === false));
});

test('turn-limit rotation strips hidden history while keeping visible messages and the client tool chain', async t => {
  const bodies = [], sessions = [], rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    sessions.push(req.headers['session-id'] || '');
    if (bodies.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded',
        message: 'session reached 105 model turns'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: [],
      usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
  const payload = {model: 'offline-turn-strip', stream: true, store: false,
    include: ['reasoning.encrypted_content'],
    input: [
      {type: 'message', id: 'msg_user', role: 'user', content: [
        {type: 'input_text', text: 'keep this'},
        {type: 'encrypted_content', encrypted_content: 'private-part'}]},
      {type: 'reasoning', id: 'rs_old', encrypted_content: 'private-reasoning', summary: []},
      {type: 'message', id: 'msg_assistant', role: 'assistant', content: [
        {type: 'output_text', text: 'visible answer'}]},
      {type: 'function_call', id: 'fc_old', call_id: 'call_keep', name: 'shell', arguments: '{"cmd":"pwd"}'},
      {type: 'function_call_output', id: 'fco_old', call_id: 'call_keep', output: 'visible tool output'}
    ]};
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'rotate-strip-session'},
    body: JSON.stringify(payload)});
  assert.equal(response.status, 200);
  assert.match(await response.text(), /response\.completed/);
  assert.equal(bodies.length, 2);
  assert.equal(sessions[0], 'rotate-strip-session');
  assert.match(sessions[1], /^cpa-rotated-/);
  const retry = bodies[1];
  assert.deepEqual(retry.input.map(item => item.type),
    ['message', 'message', 'function_call', 'function_call_output']);
  assert.equal(retry.input[0].content[0].text, 'keep this');
  assert.equal(retry.input[1].content[0].text, 'visible answer');
  assert.equal(retry.input[2].call_id, 'call_keep');
  assert.equal(retry.input[2].name, 'shell');
  assert.equal(retry.input[2].arguments, '{"cmd":"pwd"}');
  assert.equal(retry.input[3].call_id, 'call_keep');
  assert.equal(retry.input[3].output, 'visible tool output');
  assert.equal(retry.input.some(item => item.type === 'reasoning'
    || JSON.stringify(item).includes('encrypted_content')), false);
  assert.equal(retry.input.some(item => Object.hasOwn(item, 'id')), false);
  assert.equal(retry.store, false);
  assert.deepEqual(retry.include, []);
  const stats = (await health()).stats;
  assert.equal(stats.contextGuardSessionRotations, 1);
  assert.equal(stats.removedReasoningItems, 1);
  assert.equal(stats.removedItemIds, 4);
  assert.equal(stats.removedEncryptedParts, 1);
  assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
    && row.removed === 1 && row.removedItemIds === 4 && row.removedEncrypted === 1));
});

test('a second hard turn-limit rejection after rotation is not folded away', async t => {
  const sent = [], rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 20, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded',
      message: 'session reached 26 model turns'}}));
  }, (event, data) => rows.push({event, ...data}), {
    getContextGuardConfig: () => guard, retryDelay: () => 0});
  const input = [];
  for (let i = 0; i < 25; i++) {
    input.push({type: 'message', role: 'user', content: 'task ' + i});
    input.push({type: 'message', role: 'assistant', content: 'progress ' + i});
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'rotate-exhausted-session'},
    body: JSON.stringify({model: 'offline-rotate-exhausted', stream: false, input})});
  assert.equal(response.status, 400);
  assert.match(await response.text(), /session_turn_limit_exceeded/);
  assert.equal(sent.length, 2, 'only the single upstream-session rotation may retry');
  assert.deepEqual(sent[1].input, sent[0].input,
    'a failed rotation retry must not fold or discard visible history');
  assert.equal(rows.filter(row => row.event === 'context-guard-session-rotated').length, 1);
  assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected'
    && row.sessionRotated === true && row.retryable === false && row.rotationExhausted === true));
  assert.equal(rows.some(row => row.event === 'context-guard-local-fold'), false);
});

test('an SSE lifecycle prelude before a turn-limit failure still rotates without leaking the discarded attempt', async t => {
  const sessions = [], rows = [];
  let calls = 0;
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    calls++;
    sessions.push(req.headers['session-id'] || '');
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (calls === 1) {
      res.write(sse('response.created', {response: {id: 'resp_first', status: 'in_progress', output: []}}));
      res.write(sse('response.in_progress', {response: {id: 'resp_first', status: 'in_progress', output: []}}));
      res.end(sse('response.failed', {response: {id: 'resp_first', status: 'failed',
        error: {code: 'session_turn_limit_exceeded', message: 'session reached 105 model turns'}}}));
      return;
    }
    res.end(sse('response.created', {response: {id: 'resp_second', status: 'in_progress', output: []}})
      + sse('response.completed', {response: {id: 'resp_second', status: 'completed', output: [],
        usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'sse-lifecycle-session'},
    body: JSON.stringify({model: 'offline-sse-turn', stream: true, input: [{role: 'user', content: 'continue'}]})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.equal(calls, 2);
  assert.equal(sessions[0], 'sse-lifecycle-session');
  assert.match(sessions[1], /^cpa-rotated-/);
  assert.doesNotMatch(text, /resp_first|session_turn_limit_exceeded/);
  assert.match(text, /resp_second/);
  assert.equal((text.match(/event: response\.created/g) || []).length, 1,
    'the discarded attempt must not leak its lifecycle prelude');
  assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
    && row.reason === 'session_turn_limit_exceeded'));
});

test('stateful and direct-reference requests never rotate a hard turn-limit rejection', async t => {
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const variants = [
    ['previous_response_id', {previous_response_id: 'resp_previous'}],
    ['conversation', {conversation: 'conv_previous'}],
    ['store', {store: true}],
    ['background', {background: true}],
    ['compaction-item', {input: [
      {type: 'compaction', encrypted_content: 'opaque-compaction'},
      {type: 'message', role: 'user', content: 'continue'}]}],
    ['item-reference', {input: [
      {type: 'item_reference', id: 'msg_reference'},
      {type: 'message', role: 'user', content: 'continue'}]}]
  ];
  for (const [label, extra] of variants) await t.test(label, async t => {
    const sessions = [], rows = [];
    let calls = 0;
    const {origin, health} = await fixture(t, (req, res) => {
      req.resume();
      calls++;
      sessions.push(req.headers['session-id'] || '');
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded',
        message: 'session reached 105 model turns'}}));
    }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
    const body = {model: 'offline-bound-turn', stream: false,
      input: [{role: 'user', content: 'continue'}], ...extra};
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'bound-turn-session'},
      body: JSON.stringify(body)});
    assert.equal(response.status, 400);
    assert.match(await response.text(), /session_turn_limit_exceeded/);
    assert.equal(calls, 1);
    assert.deepEqual(sessions, ['bound-turn-session']);
    assert.equal(rows.some(row => row.event === 'context-guard-session-rotated'), false);
    assert.equal((await health()).stats.contextGuardSessionRotations || 0, 0);
  });
});

test('the rotated upstream session id survives a filter restart for the same client session', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-rotate-reload-'));
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const affinityPath = path.join(runtime, 'session-affinity.json');
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const sessions = [], firstRows = [], secondRows = [];
  const first = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sessions.push(req.headers['session-id'] || '');
    if (sessions.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded',
        message: 'session reached 105 model turns'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => firstRows.push({event, ...data}), {
    getContextGuardConfig: () => guard, retryDelay: () => 0,
    sessionAffinity: new SessionAffinityStore(affinityPath, {maxEntries: 16})});
  const headers = {'content-type': 'application/json', 'session-id': 'persisted-client-session'};
  const payload = {model: 'offline-rotate-persist', stream: false,
    input: [{type: 'message', role: 'user', content: 'continue'}]};
  const response = await fetch(first.origin + '/responses', {method: 'POST', headers,
    body: JSON.stringify(payload)});
  assert.equal(response.status, 200);
  await response.text();
  assert.equal(sessions.length, 2);
  assert.match(sessions[1], /^cpa-rotated-/);
  assert.ok(firstRows.some(row => row.event === 'context-guard-session-rotated'));

  const reloaded = new SessionAffinityStore(affinityPath, {maxEntries: 16});
  assert.equal(reloaded.get('upstream-rotation:v1:header:persisted-client-session'), sessions[1],
    'the synthetic rotation key must persist without storing the raw client session header');
  const second = await fixture(t, (req, res) => {
    req.resume();
    sessions.push(req.headers['session-id'] || '');
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => secondRows.push({event, ...data}), {
    getContextGuardConfig: () => guard, retryDelay: () => 0, sessionAffinity: reloaded});
  const followup = await fetch(second.origin + '/responses', {method: 'POST', headers,
    body: JSON.stringify(payload)});
  assert.equal(followup.status, 200);
  await followup.text();
  assert.equal(sessions.length, 3);
  assert.equal(sessions[2], sessions[1], 'the next turn must not return to the exhausted upstream session');
  assert.equal(secondRows.some(row => row.event === 'context-guard-session-rotated'), false);
  assert.equal((await second.health()).stats.contextGuardSessionRotations || 0, 0);
});


test('a final item rejection learns but never exceeds the shared 20-retry ceiling', async t => {
  let n=0;
  const {origin,health}=await fixture(t,async(req,res)=>{
    req.resume(); n++;
    res.writeHead(n<=20?429:400,{'content-type':'application/json'});
    res.end(n<=20?rateError:JSON.stringify({error:{type:'invalid_request_error',
      message:'Invalid input: Maximum of 1000 items allowed in input.'}}));
  },()=>{},{retryDelay:()=>0});
  const input=Array.from({length:1100},(_,i)=>({type:'message',role:i%2?'assistant':'user',content:'x'+i}));
  const response=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'offline-only',input})});
  await response.text(); assert.equal(n, 1 + budget.rateLimit); assert.equal(response.status,400);
  assert.equal((await health()).stats.contextGuardInputTrims || 0,0);
});

test('automatic emergency trim recovers a 1000-input-item rejection once with explicit notice', async t => {
  const bodies = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    if (bodies.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: null, type: 'invalid_request_error',
        message: 'The parameter input specified in the request are not valid: Invalid input: Maximum of 1000 items allowed in input.'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end('event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed","output":[],"usage":{"total_tokens":1}}}\n\n');
  });
  const input = Array.from({length: 1100}, (_, i) => ({type: 'message', role: i % 2 ? 'assistant' : 'user', content: 'x' + i}));
  const response = await fetch(origin + '/responses', {method: 'POST', headers: {'content-type': 'application/json'},
    body: JSON.stringify({model: 'offline-only', stream: true, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /response.completed/);
  assert.equal(bodies.length, 2);
  assert.ok(bodies[1].input.length < 1000);
  assert.match(JSON.stringify(bodies[1].input[0]), /Automatic recovery/);
  assert.equal((await health()).stats.contextGuardInputTrims, 1);
});

test('adaptive buffer selection logs every Responses choice and exposes stream and buffer totals', async t => {
  const rows = [];
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    bufferModels: ['learned-model'], bufferMinTurns: 60};
  const {origin, health} = await fixture(t, async (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'ok'})
      + sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});

  async function send(model, assistantTurns) {
    const input = [{type: 'message', role: 'user', content: 'continue'}];
    for (let i = 0; i < assistantTurns; i++) input.push({type: 'message', role: 'assistant', content: 'prior'});
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'stable-' + model},
      body: JSON.stringify({model, stream: true, input})});
    assert.equal(response.status, 200);
    assert.match(await response.text(), /response\.completed/);
  }

  await send('learned-model', 1);
  await send('unlearned-model', 60);
  await send('learned-model', 60);

  const decisions = rows.filter(row => row.event === 'context-guard-buffer-mode');
  assert.equal(decisions.length, 3);
  assert.deepEqual(decisions.map(row => [row.model, row.mode, row.reason]), [
    ['learned-model', 'stream', 'below-min-turns'],
    ['unlearned-model', 'stream', 'model-not-learned'],
    ['learned-model', 'buffer', 'threshold-met']
  ]);
  const stats = (await health()).stats;
  assert.equal(stats.contextGuardBufferDecisions, 3);
  assert.equal(stats.contextGuardBufferStreamSelections, 2);
  assert.equal(stats.contextGuardBufferBufferedSelections, 1);
});

test('overflow model is used at its threshold and the next primary-model request routes normally', async t => {
  const bodies = [];
  const rows = [];
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    overflowAt: 95, overflowModel: 'offline-overflow-model'};
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    bodies.push(body);
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: body.model})
      + sse('response.completed', {response: {status: 'completed', model: body.model, output: [], usage: {total_tokens: 1}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});

  const longInput = Array.from({length: 94}, (_, index) => ({
    type: 'message', role: 'assistant', content: 'prior-' + index
  }));
  const first = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'overflow-thread'},
    body: JSON.stringify({model: 'offline-primary-model', stream: true, input: longInput})});
  assert.equal(first.status, 200);
  assert.match(await first.text(), /response\.completed/);
  assert.equal(bodies[0].model, 'offline-overflow-model');

  const second = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'overflow-thread'},
    body: JSON.stringify({model: 'offline-primary-model', stream: true,
      input: [{type: 'message', role: 'user', content: 'after compaction'}]})});
  assert.equal(second.status, 200);
  assert.match(await second.text(), /response\.completed/);
  assert.equal(bodies[1].model, 'offline-primary-model');
  const reroute = rows.find(row => row.event === 'context-guard-overflow-model');
  assert.equal(reroute.from, 'offline-primary-model');
  assert.equal(reroute.to, 'offline-overflow-model');
  assert.equal(reroute.overflowAt, 95);
  assert.equal((await health()).stats.contextGuardOverflowReroutes, 1);
});

test('after-content failure overrides the turn threshold and later short requests buffer before retry', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-buffer-learn-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const calls = new Map();
  const baseGuard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, bufferModels: [], bufferMinTurns: 60};
  const loadGuard = () => {
    let learned = {};
    try { learned = JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch {}
    return {...baseGuard, bufferModels: [...new Set(learned.bufferModels || [])],
      bufferAlwaysModels: [...new Set(learned.bufferAlwaysModels || [])]};
  };
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const key = String(body.input?.find(item => item.role === 'user')?.content || '');
    const attempt = (calls.get(key) || 0) + 1;
    calls.set(key, attempt);
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (key === 'learn buffering') {
      res.end(sse('response.output_text.delta', {delta: 'visible before learning'})
        + sse('response.failed', {response: {status: 'failed',
          error: {code: 'upstream_http2_stream_error', message: 'stream interrupted after content'}}}));
    } else if (attempt === 1) {
      res.end(sse('response.output_text.delta', {delta: 'discard this buffered response'})
        + sse('response.failed', {response: {status: 'failed',
          error: {code: 'upstream_error', message: 'temporary buffered upstream failure'}}}));
    } else {
      res.end(sse('response.output_text.delta', {delta: 'buffered retry recovered'})
        + sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
    }
  }, (event, data) => rows.push({event, ...data}), {
    getContextGuardConfig: loadGuard, contextGuardLearnedPath: learnedPath
  });

  const learned = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'learn-buffer-thread'},
    body: JSON.stringify({model: 'offline-learned-model', stream: true,
      input: [{type: 'message', role: 'user', content: 'learn buffering'}]})});
  const learnedText = await learned.text();
  assert.equal(learned.status, 200);
  assert.match(learnedText, /visible before learning/);
  assert.match(learnedText, /response\.failed/);
  assert.deepEqual(JSON.parse(fs.readFileSync(learnedPath, 'utf8')).bufferAlwaysModels, ['offline-learned-model']);

  const shortInput = [{type: 'message', role: 'user', content: 'exercise learned buffering'}];
  const recovered = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'learn-buffer-thread'},
    body: JSON.stringify({model: 'offline-learned-model', stream: true, input: shortInput})});
  const recoveredText = await recovered.text();
  assert.equal(recovered.status, 200);
  assert.match(recoveredText, /buffered retry recovered/);
  assert.match(recoveredText, /response\.completed/);
  assert.doesNotMatch(recoveredText, /discard this buffered response|response\.failed/);
  assert.equal(calls.get('exercise learned buffering'), 2);
  assert.ok(rows.some(row => row.event === 'context-guard-buffer-mode' && row.mode === 'buffer'
    && row.reason === 'learned-after-content-error' && row.turns === 1));
  assert.ok(rows.some(row => row.event === 'context-guard-buffer-learned' && row.model === 'offline-learned-model'));
  assert.equal((await health()).stats.streamRetryErrors, 1);
});

test('buffered SSE spills to a private temp file and still returns the complete response', async t => {
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    bufferModels: [], bufferAlwaysModels: ['offline-spill-model'], bufferMinTurns: 0};
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'spilled prefix that is larger than the threshold'})
      + sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 2}}}));
  }, () => {}, {
    responseSpoolThreshold: 1,
    getContextGuardConfig: () => guard
  });
  const response = await fetch(origin + '/responses', {method: 'POST', headers: {'session-id': 'spill-thread'},
    body: JSON.stringify({model: 'offline-spill-model', stream: true, input: [{type: 'message', role: 'user', content: 'spill'}]})});
  const output = await response.text();
  assert.equal(response.status, 200);
  assert.match(output, /spilled prefix/);
  assert.match(output, /response\.completed/);
  const stats = (await health()).stats;
  assert.equal(stats.responseBufferSpills, 1);
  assert.ok(stats.responseBufferSpillBytes > 1);
});

test('response spool write failures become a bounded local error and clean up safely', async t => {
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'trigger spool failure'})
      + sse('response.completed', {response: {status: 'completed', output: []}}));
  }, () => {}, {
    responseSpoolThreshold: 1,
    heartbeatMs: 10000,
    getContextGuardConfig: () => ({version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
      contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
      bufferModels: [], bufferAlwaysModels: ['offline-spool-failure-model'], bufferMinTurns: 0})
  });
  const originalWriteSync = fs.writeSync;
  fs.writeSync = () => { const error = new Error('simulated disk full'); error.code = 'ENOSPC'; throw error; };
  try {
    const response = await fetch(origin + '/responses', {method: 'POST', headers: {
      'content-type': 'application/json', 'session-id': 'spool-failure-thread'},
      body: JSON.stringify({model: 'offline-spool-failure-model', stream: true,
        input: [{type: 'message', role: 'user', content: 'spool failure'}]})});
    const output = await response.text();
    assert.equal(response.status, 502);
    assert.match(output, /response_buffer_spool_failed/);
    assert.doesNotMatch(output, /response.completed/);
  } finally {
    fs.writeSync = originalWriteSync;
  }
});

test('only recognized retryable after-content failures teach sticky buffering', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-buffer-evidence-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const content = body.input?.find(item => item.role === 'user')?.content;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'already delivered'})
      + (content === 'retryable transport failure'
        ? sse('response.failed', {response: {status: 'failed', error: {code: 'upstream_http2_stream_error', message: 'stream interrupted'}}})
        : sse('response.failed', {response: {status: 'failed', error: {code: 'invalid_api_key', message: 'credential rejected'}}})));
  }, (event, data) => rows.push({event, ...data}), {contextGuardLearnedPath: learnedPath});

  for (const content of ['non-retryable credential failure', 'retryable transport failure']) {
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'buffer-evidence-thread'},
      body: JSON.stringify({model: 'offline-evidence-model', stream: true,
        input: [{type: 'message', role: 'user', content}]})});
    assert.equal(response.status, 200);
    assert.match(await response.text(), /response\.failed/);
  }
  const learned = JSON.parse(fs.readFileSync(learnedPath, 'utf8'));
  assert.deepEqual(learned.bufferAlwaysModels, ['offline-evidence-model']);
  const evidence = learned.bufferAlwaysEvidence['offline-evidence-model'];
  assert.equal(evidence.source, 'post-content-retryable-error');
  assert.equal(evidence.kind, 'transport');
  assert.equal(evidence.errorCode, 'upstream_http2_stream_error_after_content');
  assert.ok(Number.isFinite(Date.parse(evidence.observedAt)));
  assert.equal(rows.filter(row => row.event === 'context-guard-buffer-learned').length, 1);
  assert.ok(rows.some(row => row.event === 'context-guard-buffer-learned'
    && row.kind === 'transport' && row.source === 'post-content-retryable-error'));
});

test('a rejected native compaction is remembered and pauses proactive synthetic usage for that model', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-compaction-failure-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const baseGuard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}};
  const readLearned = () => {
    try { return JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch { return {}; }
  };
  let upstreamCalls = 0;
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    upstreamCalls++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (body.input.some(item => typeof item.content === 'string'
        && item.content.startsWith('You are performing a CONTEXT CHECKPOINT COMPACTION.'))) {
      res.end(sse('response.failed', {response: {status: 'failed', error: {code: 'invalid_prompt',
        message: 'invalid_prompt', type: 'invalid_request_error'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {
      input_tokens: 20, output_tokens: 3, total_tokens: 23}}}));
  }, (event, data) => rows.push({event, ...data}), {
    contextGuardLearnedPath: learnedPath,
    getContextGuardConfig: () => ({...baseGuard, compactionFailures: readLearned().compactionFailures || {}})
  });
  const headers = {'content-type': 'application/json', 'session-id': 'compaction-pause-thread'};
  const history = Array.from({length: 89}, () => ({type: 'message', role: 'assistant', content: 'prior'}));
  const compactionBody = {model: 'offline-compaction-model', stream: true, input: [
    ...history, {type: 'message', role: 'user',
      content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Summarize the conversation.'}
  ]};
  const compact = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify(compactionBody)});
  await compact.text();
  assert.equal(upstreamCalls, 1);
  const learned = readLearned();
  const failure = Object.values(learned.compactionFailures).find(entry => entry.model === 'offline-compaction-model');
  assert.equal(failure.lastErrorCode, 'invalid_prompt');
  assert.equal(failure.failures, 1);
  assert.match(failure.windowKey, /^[0-9a-f]{64}$/);
  assert.ok(rows.some(row => row.event === 'context-guard-compaction-failed'
    && row.errorCode === 'invalid_prompt' && row.model === 'offline-compaction-model'));

  const followup = await fetch(origin + '/responses', {method: 'POST', headers,
    body: JSON.stringify({model: 'offline-compaction-model', stream: true,
      input: [...history, {type: 'message', role: 'user', content: 'continue'}]})});
  const followupBody = await followup.text();
  assert.equal(followup.status, 200);
  assert.match(followupBody, /"total_tokens":23/, 'the synthetic 900001 usage must not be injected while paused');
  assert.doesNotMatch(followupBody, /900001/);
  assert.ok(rows.some(row => row.event === 'context-guard-skipped'
    && row.reason === 'compaction-failed-recently'));
  assert.equal((await health()).stats.contextGuardSignals, 0);
});

test('a generic HTTP 400 on native compaction is retried and can succeed on another upstream attempt', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-compaction-400-retry-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const baseGuard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}};
  const readLearned = () => {
    try { return JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch { return {}; }
  };
  let compactionCalls = 0;
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const isCompaction = body.input.some(item => typeof item.content === 'string'
      && item.content.startsWith('You are performing a CONTEXT CHECKPOINT COMPACTION.'));
    if (isCompaction) {
      compactionCalls++;
      if (compactionCalls === 1) {
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(JSON.stringify({error: {type: 'upstream_error', message: 'Upstream request failed'}}));
        return;
      }
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {
      input_tokens: 20, output_tokens: 3, total_tokens: 23}}}));
  }, (event, data) => rows.push({event, ...data}), {
    contextGuardLearnedPath: learnedPath,
    getContextGuardConfig: () => ({...baseGuard, compactionFailures: readLearned().compactionFailures || {}})
  });
  const headers = {'content-type': 'application/json', 'session-id': 'compaction-400-retry-thread'};
  const history = Array.from({length: 89}, () => ({type: 'message', role: 'assistant', content: 'prior'}));
  const compact = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify({
    model: 'offline-compaction-400-model', stream: true, input: [
      ...history, {type: 'message', role: 'user',
        content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Summarize the conversation.'}
    ]})});
  const compactBody = await compact.text();
  assert.equal(compact.status, 200);
  assert.match(compactBody, /response\.completed/);
  assert.equal(compactionCalls, 2);
  assert.equal(readLearned().compactionFailures, undefined,
    'a successful account-level replay must not arm the window pause');
  assert.ok(rows.some(row => row.event === 'compaction-http400-retry' && row.attempt === 1));
  assert.equal(rows.filter(row => row.event === 'context-guard-compaction-failed').length, 0);
});

test('a generic HTTP 400 on native compaction exhausts retries and then pauses that window', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-compaction-400-pause-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const baseGuard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}};
  const readLearned = () => {
    try { return JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch { return {}; }
  };
  let compactionCalls = 0;
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const isCompaction = body.input.some(item => typeof item.content === 'string'
      && item.content.startsWith('You are performing a CONTEXT CHECKPOINT COMPACTION.'));
    if (isCompaction) {
      compactionCalls++;
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'upstream_error', message: 'Upstream request failed'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {
      input_tokens: 20, output_tokens: 3, total_tokens: 23}}}));
  }, (event, data) => rows.push({event, ...data}), {
    contextGuardLearnedPath: learnedPath,
    getContextGuardConfig: () => ({...baseGuard, compactionFailures: readLearned().compactionFailures || {}})
  });
  const headers = {'content-type': 'application/json', 'session-id': 'compaction-400-pause-thread'};
  const history = Array.from({length: 89}, () => ({type: 'message', role: 'assistant', content: 'prior'}));
  const compact = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify({
    model: 'offline-compaction-400-pause-model', stream: true, input: [
      ...history, {type: 'message', role: 'user',
        content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Summarize the conversation.'}
    ]})});
  assert.equal(compact.status, 400);
  assert.equal(compactionCalls, 3, 'native compaction should get two account-level replays');
  const learned = readLearned();
  const failure = Object.values(learned.compactionFailures || {}).find(entry =>
    entry.model === 'offline-compaction-400-pause-model');
  assert.ok(failure, 'exhausted generic 400 must be remembered for this window');
  assert.equal(failure.lastErrorCode, 'upstream_error');
  assert.equal(failure.failureSource, 'generic_http_400');
  assert.equal(failure.httpStatus, 400);
  assert.equal(failure.failures, 1);
  assert.match(failure.windowKey, /^[0-9a-f]{64}$/);
  assert.equal(rows.filter(row => row.event === 'compaction-http400-retry').length, 2);
  assert.equal(rows.filter(row => row.event === 'context-guard-compaction-failed').length, 1);
  const followup = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify({
    model: 'offline-compaction-400-pause-model', stream: true,
    input: [...history, {type: 'message', role: 'user', content: 'continue'}]})});
  const followupText = await followup.text();
  assert.equal(followup.status, 200);
  assert.match(followupText, /"total_tokens":23/);
  assert.doesNotMatch(followupText, /900001/, 'the synthetic signal must stay paused for this window');
  assert.ok(rows.some(row => row.event === 'context-guard-skipped'
    && row.reason === 'compaction-failed-recently'));
  assert.equal((await health()).stats.contextGuardSignals, 0);
});

test('a generic HTTP 400 on a non-text request is retried and can succeed on another account', async t => {
  const rows = [], sent = [];
  let calls = 0;
  const image = 'data:image/png;base64,AA==';
  const body = {model: 'multimodal-capability-400', stream: true, input: [
    {role: 'user', content: [{type: 'input_image', image_url: image}]}
  ]};
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    calls++;
    if (calls === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
        message: 'Upstream request failed'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
  }, (event, data) => rows.push({event, ...data}));
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json'}, body: JSON.stringify(body)});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /response\.completed/);
  assert.equal(calls, 2);
  const replayed = {...sent[1]};
  delete replayed.store; // the filter normalizes the explicit non-persistent flag
  assert.deepEqual(replayed, body, 'the account replay must keep the exact multimodal request');
  assert.equal(sent[1].store, false);
  assert.equal(rows.filter(row => row.event === 'capability-http400-retry' && row.attempt === 1).length, 1);
  assert.equal(rows.filter(row => row.event === 'capability-http400-retry').length, 1);
  assert.equal(rows.filter(row => row.event === 'retry-scheduled' && row.kind === 'transport').length, 1);
  assert.equal(rows.filter(row => row.event === 'context-guard-compaction-failed').length, 0);
});

test('non-text generic 400 retries are bounded and never replay text-only or bound requests', async t => {
  const image = 'data:image/png;base64,AA==';
  const run = async (name, body, expectedCalls) => {
    await t.test(name, async t => {
      const rows = [];
      let calls = 0;
      const {origin} = await fixture(t, async (req, res) => {
        for await (const _chunk of req) {}
        calls++;
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
          message: 'Upstream request failed'}}));
      }, (event, data) => rows.push({event, ...data}));
      const response = await fetch(origin + '/responses', {method: 'POST',
        headers: {'content-type': 'application/json'}, body: JSON.stringify(body)});
      assert.equal(response.status, 400);
      assert.equal(calls, expectedCalls);
      if (expectedCalls > 1) {
        assert.deepEqual(rows.filter(row => row.event === 'capability-http400-retry').map(row => row.attempt), [1, 2]);
        assert.equal(rows.filter(row => row.event === 'capability-http400-exhausted').length, 1);
        assert.equal(rows.find(row => row.event === 'capability-http400-exhausted').attempts, 3);
      } else {
        assert.equal(rows.filter(row => row.event === 'capability-http400-retry').length, 0);
      }
    });
  };
  await run('text-only request is not retried', {model: 'text-only-400', stream: true,
    input: [{role: 'user', content: 'plain text'}]}, 1);
  await run('image request shares the two-replay boundary', {model: 'image-400', stream: true,
    input: [{role: 'user', content: [{type: 'input_image', image_url: image}]}]}, 3);
  await run('bound image request is not replayed', {model: 'bound-image-400', stream: true, store: true,
    input: [{role: 'user', content: [{type: 'input_image', image_url: image}]}]}, 1);
});

test('a quota rejection of a compaction request does not arm the compaction pause', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-compaction-quota-'));
  const learnedPath = path.join(runtime, 'context-guard-learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const rows = [];
  const baseGuard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}};
  const readLearned = () => {
    try { return JSON.parse(fs.readFileSync(learnedPath, 'utf8')); } catch { return {}; }
  };
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (String(body.input?.at(-1)?.content || '').startsWith('You are performing a CONTEXT CHECKPOINT COMPACTION.')) {
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        code: 'insufficient_quota', message: 'insufficient quota for this account'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: [], usage: {
      input_tokens: 20, output_tokens: 3, total_tokens: 23}}}));
  }, (event, data) => rows.push({event, ...data}), {
    contextGuardLearnedPath: learnedPath,
    getContextGuardConfig: () => ({...baseGuard, compactionFailures: readLearned().compactionFailures || {}})
  });
  const headers = {'content-type': 'application/json', 'session-id': 'quota-compaction-thread'};
  const compact = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify({
    model: 'offline-quota-model', stream: true, input: [
      {type: 'message', role: 'user',
        content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Summarize.'}
    ]})});
  await compact.text();
  assert.equal(readLearned().compactionFailures, undefined,
    'quota/auth/model errors are not evidence that the compaction prompt is invalid');
  const followup = await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify({
    model: 'offline-quota-model', stream: true, input: [
      ...Array.from({length: 89}, () => ({type: 'message', role: 'assistant', content: 'prior'})),
      {type: 'message', role: 'user', content: 'continue'}
    ]})});
  const followupText = await followup.text();
  assert.equal(followup.status, 200);
  assert.match(followupText, /900001/, 'the guard still signals on the next long completion');
  assert.equal(rows.filter(row => row.event === 'context-guard-compaction-failed').length, 0);
});

test('CCR compression logs expose retrieval mode and gate reason without request content', async t => {
  const storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-ccr-proxy-'));
  const storeFile = path.join(storeDir, 'ccr-store.json');
  const previousStore = process.env.CPA_CCR_STORE_PATH;
  process.env.CPA_CCR_STORE_PATH = storeFile;
  t.after(() => {
    if (previousStore === undefined) delete process.env.CPA_CCR_STORE_PATH;
    else process.env.CPA_CCR_STORE_PATH = previousStore;
    fs.rmSync(storeDir, {recursive: true, force: true});
  });
  const rows = [], received = [], receivedBytes = [];
  let agentrouterRoster = null, useGuard = false, minSavedBytes = 128, models = [];
  const sessions = [];
  const {ContextWindowStore} = require('./context-guard.cjs');
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks);
    receivedBytes.push(raw.length); sessions.push(req.headers.session_id);
    received.push(JSON.parse(raw.toString('utf8')));
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'ok'})
      + sse('response.completed', {response: {status: 'completed', output: [],
        usage: {input_tokens: 1, output_tokens: 1, total_tokens: 2}}}));
  }, (event, data) => rows.push({event, ...data}), {
    getAgentrouterModels: () => agentrouterRoster,
    contextWindowStore: new ContextWindowStore(null),
    getContextGuardConfig: () => normalizeContextGuardOptions({
      enabled: useGuard, models, contextWindowTokens: 50000, autoCompactTokenLimit: 40000,
      agents: ['codex'],
      protocols: ['responses'],
      compression: {enabled: true, minSavedBytes, minSavedRatio: 0.001, lowYieldPauseAfter: 0,
        strategies: {
          ccr: {enabled: true, minChars: 2000, minBlockBytes: 2048, minRepeat: 1,
            requireRetrieveTool: true, preserveCurrentTurn: true},
          'session-dedup': false, lite: false, rtk: false, 'codex-responses': false, headroom: false,
          'leanctx-structured': false, relevance: false, caveman: false, 'read-lifecycle': false,
          aggressive: false, llmlingua: false, ultra: false, ionizer: false, llm: false, omniglyph: false
        }}
    })
  });
  const historicalUser = 'historical user block\n'.repeat(200);
  const historicalAssistant = 'historical assistant block\n'.repeat(200);
  const execDescription = [
    'Run JavaScript code to orchestrate/compose tool calls',
    '- All nested tools are available on the global `tools` object, for example `await tools.exec_command(...)`.',
    '- `ALL_TOOLS`: metadata for the enabled nested tools as `{ name, description }` entries.',
    'Some deferred nested tools may be omitted from this description.'
  ].join('\n');
  // Real Codex sends store:false. In lazy mode filterResponsesRequest then
  // reports changed:false; the compressed body must still win over `raw`.
  const request = namespaces => ({model: 'gpt-6.3-astra', store: false, stream: true,
    tools: [{type: 'custom', name: 'exec', description: execDescription}],
    input: [
      {type: 'message', role: 'developer', content: [{type: 'input_text',
        text: '<tools>\nDeferred tool namespaces:\n' + namespaces.map(name => '- ' + name).join('\n') + '\n</tools>'}]},
      {type: 'message', role: 'user', content: [{type: 'input_text', text: historicalUser}]},
      {type: 'message', role: 'assistant', content: [{type: 'output_text', text: historicalAssistant}]},
      {type: 'message', role: 'user', content: [{type: 'input_text', text: 'continue'}]}
    ]});
  const post = body => fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json'}, body: JSON.stringify(body)});

  const first = await post(request(['mcp__ccr_retrieve']));
  assert.equal(first.status, 200);
  await first.text();
  const applied = rows.find(row => row.event === 'compression-applied');
  assert.ok(applied, 'compression-applied is logged');
  assert.equal(applied.ccrRetrievalMode, 'deferred');
  assert.equal(applied.ccrGateReason, null);
  assert.equal(applied.ccrVia, 'codex-exec-deferred');
  assert.ok(applied.ccrReplacements >= 2);
  assert.equal(applied.ccrApplied, true);
  assert.equal(applied.ccrStoreDurable, true);
  assert.equal(applied.ccrStrategyEnabled, true);
  assert.equal(fs.existsSync(storeFile), true);
  // The upstream request carries the markers and the code-mode instruction.
  assert.match(JSON.stringify(received[0].input), /\[CCR retrieve hash=[0-9a-f]{24} chars=\d+\]/);
  assert.match(received[0].instructions, /\[CCR protocol\]/);
  assert.match(received[0].instructions, /tools\.mcp__ccr_retrieve__omniroute_ccr_retrieve/);
  assert.equal(rows.filter(row => row.event === 'request-started').at(-1).requestBytes,
    receivedBytes[0], 'requestBytes must equal the bytes actually sent upstream');

  // Without a trusted deferred CCR listing the gate blocks CCR. The log then
  // says exactly that instead of the old ambiguous "nothing to remove".
  const second = await post(request(['mcp__filesystem']));
  assert.equal(second.status, 200);
  await second.text();
  const skipped = rows.find(row => row.event === 'compression-skipped' && row.ccrGateReason === 'no_retrieve_tool');
  assert.ok(skipped, 'gate-blocked compression-skipped is logged');
  assert.equal(skipped.ccrRetrievalMode, 'none');
  assert.equal(skipped.ccrReplacements, 0);
  assert.equal(skipped.ccrApplied, false);
  assert.equal(skipped.ccrStoreDurable, false);
  assert.equal((await health()).stats.compressionCcrGateBlocked, 1);

  // Observability must not leak original history, markers or retrieval hashes.
  const serializedLogs = JSON.stringify(rows);
  assert.doesNotMatch(serializedLogs, /historical user block|historical assistant block/);
  assert.doesNotMatch(serializedLogs, /\[CCR retrieve hash=|\[CCR protocol\]/);

  // AgentRouter model-list bypass skips history filtering, not the already
  // applied compression. Real Codex `store:false` + bypass used to silently
  // send `raw` while the logs claimed CCR was applied.
  agentrouterRoster = new Set(['some-other-model']);
  const bypassed = await post(request(['mcp__ccr_retrieve']));
  assert.equal(bypassed.status, 200);
  await bypassed.text();
  const bypassedReceived = received.at(-1);
  assert.ok(rows.some(row => row.event === 'bypassed'
    && row.requestId === rows.filter(row => row.event === 'request-started').at(-1).requestId));
  assert.match(JSON.stringify(bypassedReceived.input), /\[CCR retrieve hash=[0-9a-f]{24} chars=\d+\]/);
  assert.match(bypassedReceived.instructions, /\[CCR protocol\]/);
  assert.match(bypassedReceived.instructions, /tools\.mcp__ccr_retrieve__omniroute_ccr_retrieve/);
  assert.equal(rows.filter(row => row.event === 'request-started').at(-1).requestBytes,
    receivedBytes.at(-1), 'bypass requestBytes must equal the actual upstream body');
  useGuard = true;
  const original = request(['mcp__ccr_retrieve']);
  const other = {...original,client_metadata:{'x-codex-window-id':'different-window'}};
  for (const [body,threshold] of [[original,128],[original,999999],[original,128],[other,128]]) {
    minSavedBytes = threshold;
    await (await post(body)).text();
  }
  assert.deepEqual(received.slice(-4).map(b => Boolean(b.instructions)), [true,false,true,true]);
  assert.equal(new Set(sessions.slice(-4,-1)).size,1,'compression must not rotate a derived session');
  const starts = rows.filter(r=>r.event==='request-started').slice(-4);
  assert.deepEqual(starts.map(r=>r.context.windowRequests),[2,3,4,2], 'one historical assistant message seeds both windows');
  assert.equal(starts[0].context.originalBytes,Buffer.byteLength(JSON.stringify(original)));
  assert.equal(starts[0].context.sentItems,received.at(-4).input.length);
  assert.ok(rows.indexOf(applied) > rows.findIndex(r=>r.event==='request-started' && r.requestId===applied.requestId));
  models = ['other'];
  await (await post(original)).text();
  assert.deepEqual(received.at(-1),original,'out of scope models must not be compressed');
});

test('direct signature rejection drops only unportable history once, including HTTP and SSE', async t => {
  for (const wire of ['http', 'sse', 'json']) {
    const attempts = [], rows = [];
    const {origin, health} = await fixture(t, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      attempts.push(body);
      if (body.input.some(item => item.type === 'reasoning')) {
        const error = {code: 'thinking_signature_invalid', message: 'discard request-bound reasoning'};
        res.writeHead(wire === 'http' ? 400 : 200,
          {'content-type': wire === 'sse' ? 'text/event-stream' : 'application/json'});
        res.end(wire === 'sse' ? sse('response.failed', {response: {status: 'failed', error}})
          : JSON.stringify({status: 'failed', error}));
        return;
      }
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
    }, (event, data) => rows.push({event, ...data}), {getAgentrouterModels: () => new Set()});
    const original = {model: 'direct-fixture', stream: true, store: true, max_output_tokens: 333,
      include: ['reasoning.encrypted_content'], reasoning: {effort: 'high'}, input: [
        {type: 'message', role: 'user', content: 'keep this', id: 'message-old'},
        {type: 'reasoning', encrypted_content: 'private-fixture'},
        {type: 'function_call', name: 'read', arguments: '{}', call_id: 'first', id: 'call-old'},
        {type: 'function_call_output', output: 'keep tool output', call_id: 'first', id: 'output-old'}]};
    const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify(original)});
    const text = await response.text();
    assert.equal(attempts.length, 2, wire);
    assert.deepEqual(attempts[0], original);
    assert.deepEqual(attempts[1], {...original, input: original.input.filter(x => x.type !== 'reasoning')
      .map(({id, ...item}) => item)});
    assert.match(text, /response\.completed/);
    assert.equal((await health()).stats.resourceRetryAccepted, 1);
    assert.equal(rows.filter(r => r.event === 'history-degraded').length, 1);
    assert.doesNotMatch(JSON.stringify(rows), /private-fixture|keep this|keep tool output/);
  }
});

test('buffered signature recovery ignores protocol-only heartbeat metadata and still blocks unknown actions', async t => {
  const failures = {
    heartbeat: 'event: heartbeat\ndata: {"type":"heartbeat","sequence_number":2}\n\n',
    pingAlias: 'event: ping\ndata: {"type":"response.ping","sequence_number":2}\n\n',
    responseHeartbeat: 'event: response.heartbeat\ndata: {"type":"response.heartbeat","sequence_number":2}\n\n',
    audioDone: 'event: response.audio.done\ndata: {"type":"response.audio.done","sequence_number":2,"item_id":"audio-1","output_index":0,"content_index":0}\n\n',
    doneMarker: 'data: [DONE]\n\n',
    unknown: 'event: response.unknown\ndata: {"type":"response.unknown","sequence_number":2}\n\n'
  };
  for (const [name, extra] of Object.entries(failures)) {
    const attempts = [], rows = [];
    const {origin} = await fixture(t, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      attempts.push(JSON.parse(Buffer.concat(chunks)));
      res.writeHead(200, {'content-type': 'text/event-stream'});
      if (attempts.length === 1) {
        res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
        res.write(sse('response.in_progress', {response: {status: 'in_progress', output: []}}));
        res.write(extra);
        res.write(extra);
        res.end(sse('response.failed', {response: {status: 'failed', error: {
          code: 'thinking_signature_invalid', type: 'invalid_request_error',
          message: 'Encrypted function output content could not be decrypted or decoded.'}}}));
        return;
      }
      res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
    }, (event, data) => rows.push({event, ...data}), {
      getAgentrouterModels: () => new Set(), bufferMode: 'buffer'
    });
    const original = {model: 'fixture', stream: true, store: true, input: [
      {type: 'message', role: 'user', content: [
        {type: 'input_text', text: 'keep this'},
        {type: 'encrypted_content', encrypted_content: 'private-fixture'}]},
      {type: 'function_call', name: 'read', arguments: '{}', call_id: 'first', id: 'call-old'},
      {type: 'function_call_output', output: 'keep tool output', call_id: 'first', id: 'output-old'}]};
    const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify(original)});
    const text = await response.text();
    const expectedAttempts = name === 'unknown' ? 1 : 2;
    assert.equal(attempts.length, expectedAttempts, name);
    assert.doesNotMatch(JSON.stringify(rows), /keep this|keep tool output|private-fixture/);
    if (name === 'unknown') {
      assert.doesNotMatch(text, /response\.completed/);
      assert.equal(rows.filter(row => row.event === 'history-degraded').length, 0);
      continue;
    }
    assert.deepEqual(attempts[0], original, name);
    assert.equal(JSON.stringify(attempts[1]).includes('encrypted_content'), false, name);
    assert.match(text, /response\.completed/, name);
    assert.equal(rows.filter(row => row.event === 'history-degraded').length, 1, name);
    const error = rows.find(row => row.event === 'stream-error');
    assert.equal(error.evidence.serverAction, false, name);
    assert.ok(error.frameEvents.length > 0, name);
  }
});

test('audio.done noise never unlocks replay for audio requests or prior audio output', async t => {
  const audioDone = 'event: response.audio.done\ndata: {"type":"response.audio.done","sequence_number":3,"item_id":"audio-1","output_index":0,"content_index":0}\n\n';
  const audioDelta = 'event: response.audio.delta\ndata: {"type":"response.audio.delta","sequence_number":2,"delta":"AAAA"}\n\n';
  const cases = [
    {name: 'audio request', body: {model: 'fixture', stream: true, modalities: ['text', 'audio'], input: 'hello'}, frames: audioDone},
    {name: 'audio output', body: {model: 'fixture', stream: true, input: 'hello'}, frames: audioDelta + audioDone}
  ];
  for (const item of cases) {
    let attempts = 0;
    const rows = [];
    const {origin} = await fixture(t, async (req, res) => {
      attempts++;
      for await (const _ of req) {}
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(item.frames);
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        code: 'thinking_signature_invalid', type: 'invalid_request_error',
        message: 'Encrypted function output content could not be decrypted or decoded.'}}}));
    }, (event, data) => rows.push({event, ...data}), {
      getAgentrouterModels: () => new Set(), bufferMode: 'buffer'
    });
    const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify(item.body)});
    const text = await response.text();
    assert.equal(attempts, 1, item.name);
    assert.doesNotMatch(text, /response\.completed/, item.name);
    assert.equal(rows.filter(row => row.event === 'history-degraded').length, 0, item.name);
    assert.equal(rows.find(row => row.event === 'stream-error').evidence.serverAction, true, item.name);
  }
});

test('queued and empty audio metadata still allow the bounded internal-error retry', async t => {
  let attempts = 0;
  const rows = [];
  const {origin} = await fixture(t, async (req, res) => {
    attempts++;
    for await (const _ of req) {}
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (attempts === 1) {
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(sse('response.queued', {response: {status: 'queued', output: []}}));
      res.write('event: response.audio.done\ndata: {"type":"response.audio.done","sequence_number":2}\n\n');
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        code: 'internal_server_error', type: 'server_error', message: 'temporary internal failure'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
  }, (event, data) => rows.push({event, ...data}), {
    getAgentrouterModels: () => new Set(), bufferMode: 'buffer'
  });
  const response = await fetch(origin + '/responses', {
    method: 'POST', body: JSON.stringify({model: 'fixture', stream: true, input: 'hello'})
  });
  const text = await response.text();
  assert.equal(attempts, 2);
  assert.match(text, /response\.completed/);
  const error = rows.find(row => row.event === 'stream-error');
  assert.equal(error.evidence.serverAction, false);
  assert.equal(error.evidence.unsafeItem, false);
});

test('a recovered direct session proactively strips encrypted history on later turns', async t => {
  const attempts = [], rows = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks));
    attempts.push(body);
    const hasNonPortable = Array.isArray(body.input) && (body.input.some(item => item.type === 'reasoning')
      || JSON.stringify(body.input).includes('encrypted_content'));
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (hasNonPortable) {
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(sse('response.queued', {response: {status: 'queued', output: []}}));
      res.write('event: response.audio.done\ndata: {"type":"response.audio.done","sequence_number":2}\n\n');
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        code: 'thinking_signature_invalid', type: 'invalid_request_error',
        message: 'Encrypted function output content could not be decrypted or decoded.'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
  }, (event, data) => rows.push({event, ...data}), {
    getAgentrouterModels: () => new Set(), bufferMode: 'buffer'
  });
  const original = {model: 'fixture', stream: true, store: true, input: [
    {type: 'message', role: 'user', content: [
      {type: 'input_text', text: 'keep this'},
      {type: 'encrypted_content', encrypted_content: 'private-fixture'}]},
    {type: 'reasoning', encrypted_content: 'private-reasoning'},
    {type: 'function_call', name: 'read', arguments: '{}', call_id: 'first', id: 'call-old'},
    {type: 'function_call_output', output: 'keep tool output', call_id: 'first', id: 'output-old'}]};
  const headers = {'content-type': 'application/json', 'session_id': 'stable-session-one'};
  await (await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify(original)})).text();
  assert.equal(attempts.length, 2);
  assert.equal(attempts[1].store, true, 'history degradation must preserve the client store preference');
  await (await fetch(origin + '/responses', {method: 'POST', headers, body: JSON.stringify(original)})).text();
  assert.equal(attempts.length, 3, 'the second client turn must not make a second rejected attempt');
  assert.doesNotMatch(JSON.stringify(attempts[2]), /private-fixture|private-reasoning|encrypted_content/);
  assert.equal(attempts[2].store, true);
  assert.equal(rows.filter(row => row.event === 'history-proactively-degraded').length, 1);
  assert.equal((await health()).stats.historyProactiveStrips, 1);
  await (await fetch(origin + '/responses', {method: 'POST', headers: {
    ...headers, 'session_id': 'stable-session-two'
  }, body: JSON.stringify(original)})).text();
  assert.equal(attempts.length, 5, 'a different session must still use lazy recovery once');
  assert.equal(rows.filter(row => row.event === 'history-degraded').length, 2);
});

test('direct references, compact state and ambiguous signature errors do not trigger blind retries', async t => {
  const inputs = [{input: 'plain'}, {previous_response_id: 'bound', input: [{type: 'reasoning'}]},
    {input: [{type: 'compaction', encrypted_content: 'preserve'}, {type: 'reasoning'}]},
    {input: [{type: 'item_reference', id: 'ref'}, {type: 'reasoning'}]}];
  for (const extra of inputs) {
    let calls = 0;
    const {origin} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'thinking_signature_invalid'}}));
    }, () => {}, {getAgentrouterModels: () => new Set()});
    const result = await fetch(origin + '/responses', {method: 'POST',
      body: JSON.stringify({model: 'direct-fixture', ...extra})});
    assert.match(await result.text(), /thinking_signature_invalid/);
    assert.equal(calls, 1);
  }
});

test('delayed gzip JSON incomplete after streaming heartbeat stays incomplete and never replays', async t => {
  let calls = 0;
  const rows = [];
  const partial = {status: 'incomplete', model: 'reported-fixture', max_output_tokens: 120,
    incomplete_details: {reason: 'max_output_tokens'}, output: [{type: 'message', content: 'partial-fixture'}],
    usage: {input_tokens: 710, output_tokens: 120, total_tokens: 830, output_tokens_details: {reasoning_tokens: 30}}};
  const {origin} = await fixture(t, async (req, res) => {
    req.resume(); calls++;
    await new Promise(resolve => setTimeout(resolve, 70));
    res.writeHead(200, {'content-type': 'application/json', 'content-encoding': 'gzip'});
    res.end(zlib.gzipSync(JSON.stringify(partial)));
  }, (event, data) => rows.push({event, ...data}), {heartbeatMs: 5, getAgentrouterModels: () => new Set()});
  const result = await fetch(origin + '/responses', {method: 'POST',
    body: JSON.stringify({model: 'alias-fixture', stream: true, input: 'fixture'})});
  const text = await result.text();
  assert.equal(calls, 1);
  assert.match(text, /event: response\.incomplete/);
  assert.doesNotMatch(text, /response\.completed/);
  assert.match(text, /partial-fixture/);
  assert.equal(rows.filter(x => x.event === 'response-incomplete').length, 1);
  assert.doesNotMatch(JSON.stringify(rows), /partial-fixture/);
});

test('planned local grid reaches the wire only for explicit independent text windows', async t=>{
 const sent=[], logs=[];
 const opts={enabled:true,contextWindowTokens:5000,autoCompactTokenLimit:4300,turnWindow:{enabled:true,limit:6,foldTo:2}};
 const {origin}=await fixture(t,async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);sent.push(JSON.parse(Buffer.concat(chunks)));res.end('{"status":"completed","output":[]}');},(event,data)=>logs.push({event,...data}),{getAgentrouterModels:()=>new Set(),getContextGuardConfig:()=>opts});
 const input=Array.from({length:10},(_,i)=>[{role:'user',content:'q'+i},{role:'assistant',content:'answer'+i}]).flat();input.push({role:'user',content:'latest'});
 const body={input,model:'fixture',max_output_tokens:82};
 for(const x of [body,{...body,store:true},{...body,input:[...input,{role:'user',content:[{type:'input_image',image_url:'https://example.invalid/a'}]}]},body]){
   if(sent.length===3)opts.turnWindow.enabled=false;
   await (await fetch(origin+'/responses',{method:'POST',headers:{session_id:'fixture-window'},body:JSON.stringify(x)})).text();
   if(sent.length>1)assert.deepEqual(sent.at(-1),x);
 }
 assert.ok(sent[0].input.length<input.length);assert.equal(sent[0].input.at(-1).content,'latest');assert.equal(sent[0].max_output_tokens,82);
 assert.equal(logs.filter(r=>r.planned).length,1);
 const first=logs.find(r=>r.event==='request-started');
 assert.ok(logs.indexOf(first)<logs.findIndex(r=>r.planned));
 assert.equal(first.context.inputItems,input.length);
 assert.equal(first.context.sentItems,sent[0].input.length);
 assert.equal(first.context.originalBytes,Buffer.byteLength(JSON.stringify(body)));
});
test('business refusals expose bounded SSE evidence without replay or payload logging', async t => {
  for (const mode of ['buffer','stream']) {
    let calls=0; const logs=[];
    const {origin}=await fixture(t,(req,res)=>{
      req.resume(); calls++; res.writeHead(200,{'content-type':'text/event-stream'});
      res.write(sse('response.created',{response:{model:'alias-secret'}}));
      res.write(sse('response.reasoning_summary_text.delta',{delta:'summary-secret'}));
      res.write(sse('response.output_text.delta',{delta:'output-secret'}));
      res.end(sse('response.failed',{response:{error:{code:'invalid_prompt',type:'invalid_request_error',message:'message-secret'}}}));
    },(event,data)=>logs.push({event,...data}),{bufferMode:mode,getAgentrouterModels:()=>new Set()});
    await (await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:true,model:'fixture',tools:[{type:'function',name:'fn-secret'}],input:[{role:'user',content:[{type:'input_image',image_url:'image-secret'}]}]})})).text();
    const row=logs.find(v=>v.event==='stream-error');assert.ok(row);assert.equal(calls,1);
    assert.equal(row.evidence.text,true);assert.equal(row.evidence.reasoning,true);
    assert.equal(row.evidence.tools,true);assert.equal(row.evidence.image,true);
    assert.equal(row.evidence.frames,4);assert.equal(row.evidence.forwarded,mode==='stream');
    assert.doesNotMatch(JSON.stringify(logs),/(alias|message|image|summary|output|fn)-secret/);
  }
});

test('opening SSE budget survives streaming and never crosses attempts', async t => {
  for (const mode of ['buffer','stream','retry']) {
    const logs=[]; let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume(); calls++; res.writeHead(200,{'content-type':'text/event-stream'});
      if(calls===1) res.write(sse('response.created',{response:{model:'private-alias',max_output_tokens:271}}));
      if(mode==='retry' && calls===1) return res.end();
      res.write(sse('response.output_text.delta',{delta:'partial'}));
      res.end(sse('response.incomplete',{response:{status:'incomplete',incomplete_details:{reason:'max_output_tokens'}}}));
    },(event,data)=>logs.push({event,...data}),{bufferMode:mode==='buffer'?'buffer':'stream',getAgentrouterModels:()=>new Set()});
    await (await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:true,model:'fixture',input:'test'})})).text();
    const inc=logs.find(r=>r.event==='response-incomplete');assert.ok(inc);
    assert.equal(inc.reportedBudget,mode==='retry'?undefined:271);
    assert.equal(inc.modelMatches,mode==='retry'?undefined:false);
    assert.equal(calls,mode==='retry'?2:1);assert.doesNotMatch(JSON.stringify(logs),/private-alias/);
  }
});

test('SSE can wait before the first delta until the upstream resumes', async t => {
  let attempts = 0;
  const rows = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.write(sse('response.created', {response: {status: 'in_progress'}}));
    setTimeout(() => {
      res.write(sse('response.output_text.delta', {delta: 'resumed'}));
      res.end(sse('response.completed', {response: {status: 'completed'}}));
    }, 100);
  }, (event, data) => rows.push({event, ...data}), {streamIdleTimeoutMs: 45, idleTimeoutMs: 2000, deadlineMs: 850});
  const result = await fetch(origin + '/responses', {method: 'POST', body: '{"stream":true}'});
  const text = await result.text();
  assert.equal(attempts, 1);
  assert.match(text, /response\.completed/);
  assert.equal(rows.filter(x => x.event === 'transport-error').length, 0);
});


test('a post-content SSE rejection is learned from this response only without replay', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-post-limit-'));
  const learnedPath = path.join(runtime, 'learned.json');
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const {ContextWindowStore, extractAccountFingerprint} = require('./context-guard.cjs');
  const store = new ContextWindowStore(null);
  const account = {'x-cpa-route-id': 'd'.repeat(40)};
  const point = extractAccountFingerprint(account);
  let n=0;
  const rows=[];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); ++n;
    res.writeHead(200, {'content-type': 'text/event-stream', ...(n===1?account:{})});
    res.end((n===1?sse('response.output_text.delta', {delta:'already delivered'}):'') +
      sse('response.failed', {response:{status:'failed',error:{code:'session_turn_limit_exceeded',
        message:'session reached ' + (n===1?47:83) + ' model turns'}}}));
  }, (event,data)=>rows.push({event,...data}), {contextGuardLearnedPath: learnedPath, contextWindowStore: store,
    getContextGuardConfig:()=>normalizeContextGuardOptions({enabled:true,turnLimit:50,inputItemLimit:90,
      contextWindowTokens:1000,autoCompactTokenLimit:900,signalTokens:901})});
  const attempts = [];
  for (const id of ['fixture-a','fixture-a','fixture-b']) {
    const res = await fetch(origin+'/responses',{method:'POST',headers:{'session-id':id,'content-type':'application/json'},
      body:JSON.stringify({model:'m',stream:true,input:[{role:'user',content:'same'}]})});
    assert.match(await res.text(), /session_turn_limit_exceeded/);
    attempts.push(n);
  }
  const learned = JSON.parse(fs.readFileSync(learnedPath,'utf8'));
  // Delivered content is never replayed. Later rejections arrive before any
  // output and rotate only the upstream session once, so each of those client
  // requests makes two upstream attempts.
  assert.deepEqual(attempts,[1,3,5]);
  assert.equal(n,5);
  assert.equal(learned.accounts?.[point]?.m?.hardTurnLimit,47);
  assert.equal(learned.models?.m?.hardTurnLimit,83);
  assert.deepEqual(rows.filter(row=>row.event==='request-started').map(row=>row.context.windowRequests),[1,2,1]);
  assert.doesNotMatch(JSON.stringify(learned),/d{40}|fixture-a|fixture-b/);
});


test('window-only learning survives reload without crossing threads or exposing lookup keys', async t => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), 'cpa-learn-reload-'));
  t.after(() => fs.rmSync(runtime, {recursive: true, force: true}));
  const learnedPath = path.join(runtime,'learned.json');
  const windowsPath = path.join(runtime,'windows.json');
  const {ContextWindowStore, extractAccountFingerprint} = require('./context-guard.cjs');
  const {mergeLearnedContextGuardConfig} = require('./filter.cjs');
  const account = {'x-cpa-route-id': 'b'.repeat(40)};
  const point = extractAccountFingerprint(account);
  const base = normalizeContextGuardOptions({enabled:true,turnLimit:90,inputItemLimit:750,
    contextWindowTokens:1000,autoCompactTokenLimit:900,signalTokens:901});
  const getContextGuardConfig = () => mergeLearnedContextGuardConfig(base,
    fs.existsSync(learnedPath) ? JSON.parse(fs.readFileSync(learnedPath,'utf8')) : {});
  const rows = [];
  let n = 0;
  const launch = () => fixture(t,(req,res) => {
    req.resume(); ++n;
    res.writeHead(n <= 2 ? 400 : 200, {'content-type':'application/json',...(n===1 ? account : {})});
    res.end(JSON.stringify(n <= 2 ? {error:{code:'session_turn_limit_exceeded',
      message:'session reached ' + (n===1 ? 40 : 60) + ' model turns'}} : {status:'completed'}));
  },(event,data)=>rows.push({event,...data}),{contextGuardLearnedPath:learnedPath,
    contextWindowStore:new ContextWindowStore(windowsPath), getContextGuardConfig,
    getState:()=>({contextGuard:getContextGuardConfig()})});
  const post = async (server,id,windowId) => {
    const result = await fetch(server.origin+'/responses',{method:'POST',headers:{'session-id':id,'content-type':'application/json'},
      body:JSON.stringify({model:'m',client_metadata:{thread_id:id,'x-codex-window-id':windowId},input:[{role:'user',content:'same'}]})});
    await result.text();
    assert.equal(result.status,n <= 2 ? 400 : 200);
  };
  const first = await launch();
  await post(first,'private-a','window-1');
  await post(first,'private-a','window-1');
  const next = await launch();
  await post(next,'private-a','window-1');
  await post(next,'private-b','window-1');
  await post(next,'private-a','window-2');
  const learned = JSON.parse(fs.readFileSync(learnedPath,'utf8'));
  const started = rows.filter(r => r.event === 'request-started');
  // The first hard-turn rejection rotates the upstream id once; every other
  // client request succeeds on its first attempt.
  assert.equal(n,6);
  assert.equal(learned.accounts[point].m.turnLimit,34);
  assert.deepEqual(started.map(r=>r.context.windowRequests),[1,2,3,1,1]);
  // The first request's rotation retry has no channel header, so the second
  // observed response replaces the account-specific 34-turn lesson with the
  // model-wide 51-turn lesson before the next client request starts.
  assert.deepEqual(started.map(r=>r.context.turnLimit),[90,51,51,90,90]);
  const health = await next.health();
  assert.equal(health.contextGuard.windowLimitCount,1);
  assert.equal(health.contextGuard.windowLimits[0].turnLimit,51);
  assert.equal(health.contextGuard.windowPolicies,undefined);
  for (const key of Object.keys(learned.windows)) assert.ok(!JSON.stringify(health).includes(key));
  assert.doesNotMatch(JSON.stringify([health,learned,rows]),/private-a|private-b|window-1|window-2|b{40}/);
});

test('a retry without a channel clears earlier response evidence in the same reservation', async t => {
  const {ContextWindowStore, extractAccountFingerprint} = require('./context-guard.cjs');
  const account = {'x-cpa-route-id': 'e'.repeat(40)};
  const point = extractAccountFingerprint(account);
  const store = new ContextWindowStore(null);
  const rows = [];
  let n = 0;
  const {origin} = await fixture(t,(req,res)=>{
    req.resume(); ++n;
    res.writeHead(n===1 ? 503 : 200, {'content-type':'application/json',...(n===1 ? account : {})});
    res.end(JSON.stringify(n===1 ? {error:{code:'server_error',message:'currently overloaded'}} : {status:'completed'}));
  },(event,data)=>rows.push({event,...data}), {contextWindowStore:store,
    getContextGuardConfig:()=>normalizeContextGuardOptions({enabled:true,turnLimit:90,inputItemLimit:750,
      contextWindowTokens:1000,autoCompactTokenLimit:900,signalTokens:901,accountPolicies:{[point]:{m:{turnLimit:25}}}})});
  for (let i=0;i<2;i++) {
    const res = await fetch(origin+'/responses',{method:'POST',headers:{'session-id':'fixture-retry','content-type':'application/json'},
      body:JSON.stringify({model:'m',input:[{role:'user',content:'same'}]})});
    await res.text(); assert.equal(res.status,200);
  }
  assert.equal(n,3);
  assert.deepEqual(rows.filter(r=>r.event==='request-started').map(r=>r.context.turnLimit),[90,90]);
  assert.equal(rows.filter(r=>r.event==='context-guard-account-missing').length,1);
});

test('a plain-text limit inside a 5xx is terminal and learned without retrying the gateway', async t => {
  const rows=[];
  let attempts=0;
  const {origin} = await fixture(t, (req,res)=>{
    req.resume(); ++attempts; res.writeHead(502,{'content-type':'text/plain'});
    res.end('upstream refused the request. The maximum number of model turns per session is 67.');
  }, (event,data)=>rows.push({event,...data}));
  const result = await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'m',input:'hello'})});
  assert.match(await result.text(),/67/);
  assert.equal(attempts,1);
  assert.ok(rows.some(r=>r.event==='context-guard-limit-rejected'&&r.hardTurnLimit===67));
});

test('outage waits cover a prolonged reset burst within the original budget', () => {
  const {outageDelay} = require('./proxy.cjs');
  let remaining = 1800000, baseline = 0;
  const trace = [];
  for (let i = 0; i < 10; i++) {
    const minimum = retryDelayMs('transport', i, {}, 0, () => 0);
    baseline += minimum;
    const wait = outageDelay(minimum, i + 1, remaining);
    assert.ok(wait >= minimum && wait < remaining);
    if (i < 5) assert.equal(wait, minimum);
    trace.push(wait);
    remaining -= wait + 3000;
  }
  assert.ok(remaining > 0 && trace.reduce((a,b) => a+b,0) > baseline * 2);
  assert.equal(outageDelay(80000, 1, 70000), 80000);
  assert.equal(outageDelay(0, 10, 90000), 0);
  // A fresh TLS reset can leave less room than the optional extension,
  // while still allowing the next policy interval and a safe retry.
  const streak = schedules.TRANSPORT.length + 2;
  assert.equal(outageDelay(15513, streak, 1600000, 57037), 57037);
  assert.equal(outageDelay(15513, streak, 1600000, 15513), 15513);
  assert.equal(outageDelay(15513, streak, 1600000, 9999), 15513);
  assert.equal(outageDelay(15513, streak, 1600000, 0), 15513);
  assert.equal(outageDelay(15513, streak, 1600000), 62052);
});

test('wire keys for image replays are compared per object and after JSON unescaping', () => {
  const {uniqueJsonMembers}=require('./image-recovery.cjs');
  assert.equal(uniqueJsonMembers('{"store":true,"st\\u006fre":false}'),false);
  assert.equal(uniqueJsonMembers('{"a":[{"output":[],"output":[]}]}'),false);
  assert.equal(uniqueJsonMembers(JSON.stringify([{text:'\\"},"text":1'}, {text:'"'}])),true);
  assert.equal(uniqueJsonMembers('{"x":{},"y":{"x":"\\\\"}}'),true);
});

test('reset details identify the socket phase without exposing the payload', async t => {
  const rows = [], received = [];
  const {origin} = await fixture(t,async (req,res)=>{
    const chunks=[]; for await (const c of req) chunks.push(c);
    received.push(Buffer.concat(chunks).toString());
    if (received.length <= 6) return res.socket.destroy();
    res.end(JSON.stringify({status:'completed',output:[]}));
  },(event,data)=>rows.push({event,...data}), {deadlineMs:5000});
  const payload = JSON.stringify({model:'test',input:'do-not-log-this-body',max_output_tokens:512});
  const result = await fetch(origin+'/v1/responses',{method:'POST',body:payload});
  assert.equal((await result.json()).status,'completed');
  assert.equal(received.length,7);
  assert.ok(received.every(b=>b===received[0]));
  assert.equal(JSON.parse(received[0]).max_output_tokens,512);
  const failures = rows.filter(r=>r.event==='transport-error');
  assert.equal(failures.length,6);
  assert.ok(failures.every(r=>r.stage==='before-headers' && r.connectionPhase==='awaiting-headers' &&
    Number.isSafeInteger(r.attemptMs) && r.attemptMs>=0 && typeof r.reusedSocket==='boolean'));
  assert.ok(rows.some(r=>r.event==='retry-scheduled' && r.extraWaitMs>0 && r.kind==='transport'));
  assert.doesNotMatch(JSON.stringify(rows),/do-not-log-this-body/);
});

test('successful peer wakes an outage wait without bypassing minimum or replaying output',async t=>{
  let waiting; const ready = new Promise(resolve=>{waiting=resolve;});
  let calls=0; const rows=[];
  const {origin}=await fixture(t,async (req,res)=>{
    const chunks=[]; for await (const c of req) chunks.push(c);
    const main = JSON.parse(Buffer.concat(chunks)).input === 'main';
    if (main && ++calls<=6) return res.socket.destroy();
    res.end(JSON.stringify({status:'completed',output:[]}));
  },(event,data)=>{
    rows.push({event,...data});
    if (event==='retry-scheduled' && data.kindRetry===6) waiting();
  },{retryDelay:(_,i)=>i<5?5:150,deadlineMs:5000});
  const post=async input=>(await fetch(origin+'/v1/responses',{method:'POST',body:JSON.stringify({input})})).json();
  const main=post('main'); await ready;
  assert.equal((await post('peer')).status,'completed');
  assert.equal((await main).status,'completed');
  assert.equal(calls,7);
  const woke=rows.find(r=>r.event==='transport-recovered');
  assert.ok(woke && woke.minimumMs===150 && woke.remainingMs>=0);
});

test('inline image retries only after a concrete upstream single-image refusal, never after output', {timeout:20000}, async t=>{
  const {spawnSync} = require('node:child_process');
  const sample=spawnSync(process.env.CPA_IMAGE_PYTHON || 'python',['-I','-B','-c',
    'from PIL import Image; import io,random,base64; b=io.BytesIO(); Image.frombytes("RGB",(128,128),random.Random(7).randbytes(49152)).save(b,"PNG");print(base64.b64encode(b.getvalue()).decode())'],{windowsHide:true});
  assert.equal(sample.status,0,'Pillow is required for image codec tests');
  const large='data:image/png;base64,'+sample.stdout.toString().trim();
  const small='data:image/png;base64,AA==';
  const pics = [{type:'input_image',image_url:large},{type:'input_image',image_url:small},{type:'input_image',image_url:'https://example.invalid/image.png'}];
  const payload={model:'vision-test',input:[{type:'message',role:'user',content:'do not log me'},
    {type:'custom_tool_call_output',call_id:'keep-id',output:pics}],metadata:{image_url:large},max_output_tokens:123};
  const limit='Image file is larger than 16384 bytes';
  const tests = [[200,'success','',false],[413,'http','total image size limit is 16384 bytes',false],
    [400,'http','image has no limit, got 16384 bytes',false],[422,'http','maximum image size of 96000 bytes',false],
    [400,'http',limit,true],[200,'json',limit,true],[200,'sse',limit,true],[200,'delivered',limit,false],
    [429,'http',limit,false],[413,'rejected-again',limit,true],
    [413,'followup-capacity',limit,true],[413,'followup-auth',limit,true],
    [413,'followup-reset',limit,true],[413,'veto',limit,false],
    [200,'held',limit,false],[200,'tool',limit,false],[413,'handled',limit,false],[200,'handled-sse',limit,false],
    [413,'text',limit,true],[413,'text','  <html><p>'+limit+'</p></html>',false],
    [413,'text','  [broken '+limit,false],[400,'json-content',limit,false],
    [400,'http','Image file is larger than 16384 bytes per API request',false],
    [413,'http','图片大小不能超过 16384 字节，所有图片合并计算',false],
    [413,'http','image size limit is 16384 bytes. Total size of all images combined.',false],
    [413,'http','Maximum image size: 16 KiB. This is a recommendation only.',false],
    [413,'http','图片限制为 16384 字节。但此系所有图片的总大小，不是单张',false],
    [413,'http','单张图片限制为 16 KiB，实际不限',false],
    [413,'http','Image size limit 16 KiB (unenforced)',false],
    [413,'http','Image size limit 16 KiB per API client',false],
    [413,'http','Maximum image size is 16 KiB. Payment required.',false],
    [413,'http','图片最大为16 KiB，所有附件加起来',false],
    [413,'http','图片限制为16 KiB，现已放开',false],
    [413,'http','图片最大为16 KiB，这只是个例子',false],
    [413,'http','Maximum image size is 16 KiB (payment_required)',false],
    [413,'http','Image size limit is 16 KiB per 60 seconds',false],
    [413,'http','Maximum image size is 16 KiB for 4 images',false],
    [413,'http','单张图片限制为 16 KiB，当前渠道无大小限制',false],
    [413,'http','Maximum image size is 16 KiB (ignored)',false],
    [413,'http','Maximum request size 30 MB',false],
    [413,'http','Maximum image size is 16 KiB per image',true],
    [400,'http','Image exceeds max size of 16 KiB',true],[413,'http','图片最大允许大小为 16KiB',true],
    [413,'http','此图片超过 20 KiB，实际限制为 16 KiB',true],
    ...['cancelled','done','auth','quota','usage','limit','advice'].map(key=>[400,'conflict-'+key,limit,false])];
  for(const [status,mode,reason,retry] of tests){
    const sent=[],logs=[];
    const {origin}=await fixture(t,async(req,res)=>{
      const chunks=[];for await(const c of req) chunks.push(c);
      sent.push(JSON.parse(Buffer.concat(chunks)));
      if (sent.length===2 && mode==='followup-reset') return req.socket.destroy();
      if (sent.length===2 && mode==='followup-capacity') {
        res.writeHead(503,{'content-type':'application/json','retry-after':'17'});
        return res.end(JSON.stringify({error:{code:'model_not_found',message:ingressMessage}}));
      }
      if (sent.length===2 && mode==='followup-auth') {
        res.writeHead(401,{'content-type':'application/json'});
        return res.end(JSON.stringify({error:{code:'unauthorized_client',message:'Unauthorized client'}}));
      }
      if ((sent.length>1 && mode!=='rejected-again') || mode==='success'){
        if (mode==='sse') {res.writeHead(200,{'content-type':'text/event-stream'});return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));}
        return res.end('{"status":"completed","output":[]}');
      }
      const error={code:'image_too_large',message:reason};
      if (mode.startsWith('conflict-')) {
        const extra = {cancelled:{status:'cancelled'},done:{type:'response.done'},auth:{code:'invalid_api_key'},
          quota:{error:{...error,code:'insufficient_quota'}},usage:{usage:{output_tokens:3}},
          limit:{response:{error:{code:'session_turn_limit_exceeded'}}},advice:{error:{...error,detail:'Recommendation only.'}}};
        res.writeHead(status,{'content-type':'application/json'});
        return res.end(JSON.stringify({error,...extra[mode.slice(9)]}));
      }
      if (mode==='text') {res.writeHead(status,{'content-type':'text/plain'});return res.end(reason);}
      if (mode==='json-content') {res.writeHead(status,{'content-type':'application/json'});
        return res.end(JSON.stringify({error,choices:[{message:{content:'partial'}}]}));}
      if(mode.startsWith('handled')) res.setHeader('x-cpa-image-retried','1');
      if(mode==='veto') res.setHeader('x-should-retry','false');
      if(['held','tool','handled-sse'].includes(mode)) {
        res.writeHead(200,{'content-type':'text/event-stream'});
        const prefix=mode==='held'?sse('response.output_text.delta',{delta:'buffered'}):mode==='tool'?
          sse('response.output_item.added',{item:{type:'function_call',name:'test'}}):sse('response.created',{});
        return res.end(prefix+sse('response.failed',{response:{error}}));
      }
      if (mode==='sse'||mode==='delivered') {
        res.writeHead(200,{'content-type':'text/event-stream'});
        return res.end((mode==='delivered'?sse('response.output_text.delta',{delta:'sent'}):'')+sse('response.failed',{response:{error}}));
      }
      res.writeHead(status,{'content-type':'application/json'});res.end(JSON.stringify({error}));
    },(event,data)=>logs.push({event,...data}),{getAgentrouterModels:()=>new Set(),heartbeatMs:1000,bufferMode:mode==='held'?'buffer':'stream',
      retryDelay:()=>5,headerProfiles:[{name:'fixture',userAgent:'fixture',originator:'fixture'}]});
    const body = {...payload,stream:['sse','delivered','held','tool','handled-sse'].includes(mode)};
    const response=await fetch(origin+'/v1/responses',{method:'POST',body:JSON.stringify(body)});
    const result=await response.text();
    assert.equal(sent.length,retry?2:1,mode+': '+reason);
    assert.deepEqual(sent[0],body);
    if (retry) {
      const second=sent[1].input[1].output;
      assert.ok(Buffer.from(second[0].image_url.split(',')[1],'base64').length<=16384);
      second[0].image_url=large;
      assert.deepEqual(sent[1],body);
      assert.equal(logs.filter(r=>r.event==='image-limit-retry').length,1);
      if(mode==='followup-capacity') {
        assert.equal(response.status,503);
        assert.equal(JSON.parse(result).error.code,'server_is_overloaded');
        assert.equal(response.headers.get('retry-after'),'17');
      } else if(mode==='followup-auth') {
        assert.equal(response.status,401);
        assert.equal(JSON.parse(result).error.code,'unauthorized_client');
      } else if(mode==='followup-reset') {
        assert.equal(response.status,502);
        assert.equal(JSON.parse(result).error.code,'stream_incomplete');
      } else if(mode!=='rejected-again') assert.match(result,/completed/);
      if (mode.startsWith('followup-')) {
        assert.equal(response.headers.get('x-cpa-image-retried'),'1');
        assert.ok(!logs.some(row=>['header-fallback','retry-scheduled'].includes(row.event)));
      }
    }
    if (mode==='delivered') assert.match(result,/sent/);
    assert.doesNotMatch(JSON.stringify(logs),/do not log me|data:image/);
  }
});

test('transport jitter stays bounded, respects Retry-After and keeps retry limits', () => {
  for (const kind of ['availability','transport']) {
    const low=retryDelayMs(kind,2,{'retry-after':'80'},0,()=>0);
    const high=retryDelayMs(kind,2,{'retry-after':'80'},0,()=>0.99);
    assert.equal(low,80000); assert.ok(high>low && high<=low+1000);
  }
});


test('a configured overflow rewrite reaches a direct route even without history changes', async t => {
  const models = [];
  const {origin} = await fixture(t,async(req,res)=>{
    const chunks=[];for await (const chunk of req) chunks.push(chunk);
    models.push(JSON.parse(Buffer.concat(chunks)));
    res.end(JSON.stringify({status:'completed',output:[]}));
  },()=>{}, {getAgentrouterModels:()=>new Set(),getContextGuardConfig:()=>({enabled:true,
    contextWindowTokens:3000,autoCompactTokenLimit:2800,turnLimit:2,overflowAt:2,overflowModel:'configured-backup'})});
  const body = {model:'primary',input:[{role:'assistant',content:'x'}],reasoning:{effort:'high'},max_output_tokens:1234};
  const result=await fetch(origin+'/v1/responses',{method:'POST',headers:{'session-id':'s'},body:JSON.stringify(body)});
  assert.equal(result.status,200);await result.text();
  assert.deepEqual(models,[{...body,model:'configured-backup'}]);
});

test('response header grace extends the original socket without duplicating a written request',async t=>{
  let calls=0;const rows=[];
  const {origin}=await fixture(t,async(req,res)=>{
    req.resume(); calls++;
    setTimeout(()=>res.end(JSON.stringify({status:'completed',output:[]})),145);
  },(event,data)=>rows.push({event,...data}),{idleTimeoutMs:110,deadlineMs:3200});
  const result=await fetch(origin+'/responses',{method:'POST',body:'{"input":"t"}'});
  assert.equal((await result.json()).status,'completed');assert.equal(calls,1);
  assert.equal(rows.find(x=>x.event==='response-headers-pending').stage,'awaiting-headers');
});

test('idle header timeout, partial HTTP and total deadline have distinct stable errors', async t=>{
  for(const mode of ['idle','partial','total','heartbeat']) {
    const rows=[];
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();if (mode==='partial'){res.writeHead(200); res.write('{');}
    },(event,data)=>rows.push({event,...data}),{idleTimeoutMs:mode==='idle'||mode==='partial'?100:1000,
      deadlineMs:mode==='total'||mode==='heartbeat'?150:2100,heartbeatMs:20,retryDelay:()=>Infinity});
    const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({input:'t',stream:mode==='heartbeat'})});
    const text=await result.text();
    assert.doesNotMatch(text,/ccswitch/i);
    assert.equal(result.status,mode==='heartbeat'?200:504);
    assert.ok(text.includes(mode==='idle'?'upstream_headers_timeout':mode==='partial'?'upstream_idle_timeout':'request_deadline'),text);
    assert.ok(rows.some(x=>['transport-error','upstream-error'].includes(x.event)&&x.stage===(mode==='partial'?'before-output':'before-headers')));
  }
});



test('a shorter total deadline alone owns the final timeout even for delayed headers', async t => {
  const timers = [], rows = [];
  const original = http.request;
  t.mock.method(http, 'request', function (options, ...rest) {
    const request = original.call(this, options, ...rest);
    if (options.path === '/responses') {
      const previous = request.setTimeout;
      request.setTimeout = function (ms, ...args) {
        if (ms > 0) timers.push(ms);
        return previous.call(this, ms, ...args);
      };
    }
    return request;
  });
  const {origin} = await fixture(t, req => req.resume(), (event, data) => rows.push({event, ...data}),
    {idleTimeoutMs: 3000, deadlineMs: 100});
  const result = await fetch(origin + '/responses', {method:'POST', body:'{"input":"deadline"}'});
  assert.equal(result.status, 504);
  assert.equal((await result.json()).error.code, 'request_deadline');
  assert.deepEqual(timers, [], 'do not race the request deadline with an artificial idle timeout');
  assert.equal(rows.filter(row => row.event === 'upstream-error').length, 1);
});

test('hard turn limits stay terminal when an SSE heartbeat has already committed HTTP 200', async t => {
  for (const format of ['http', 'sse']) await t.test(format, async t => {
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    t.after(() => release());
    const seen = [];
    const error = {code: 'session_turn_limit_exceeded', message: 'session reached 105 model turns'};
    const {origin} = await fixture(t, async (req, res) => {
      req.resume(); seen.push(req.headers['session-id']);
      await gate;
      if (format === 'http') {
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(JSON.stringify({error}));
      } else {
        res.writeHead(200, {'content-type': 'text/event-stream'});
        res.end(sse('response.failed', {response: {status: 'failed', error}}));
      }
    }, () => {}, {heartbeatMs: 10, deadlineMs: 5000});
    const result = await fetch(origin + '/responses', {method: 'POST', headers: {'session-id':'unchanged'},
      body: JSON.stringify({stream:true, model:'offline', input:'continue'})});
    release();
    assert.equal(result.status, 200);
    const body = await result.text();
    assert.match(body, /response\.in_progress/);
    assert.match(body, /session_turn_limit_exceeded/);
    assert.doesNotMatch(body, /response\.completed/);
    assert.deepEqual(seen, ['unchanged']);
  });
});

test('HTTP 200 with an empty failed envelope retries, and success text remains literal',async t=>{
  for(const failure of [{type:'response.failed',response:{status:'failed'}},{status:'failed'}]) {
    let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();res.end(JSON.stringify(++calls===1?failure:{status:'completed',output_text:'session reached 105 model turns'}));
    });
    const result=await fetch(origin+'/responses',{method:'POST',body:'{"input":"t"}'});
    assert.equal((await result.json()).status,'completed');assert.equal(calls,2);
  }
});


test('request deadline has its own SSE code after the client heartbeat starts',async t=>{
  const rows=[];
  const {origin}=await fixture(t,req=>req.resume(),(event,data)=>rows.push({event,...data}),{deadlineMs:90,heartbeatMs:10});
  const result=await fetch(origin+'/responses',{method:'POST',body:'{"input":"test","stream":true}'});
  assert.equal(result.status,200);const body=await result.text();
  const error=body.split(/\n/).filter(x=>x.startsWith('data:')).map(x=>JSON.parse(x.slice(5))).find(x=>x.type==='error');
  assert.equal(error?.code,'request_deadline');assert.match(error.message,/deadline/i);assert.doesNotMatch(body,/CC Switch/i);
  assert.ok(rows.some(x=>x.event==='upstream-error'&&x.code==='request_deadline'));
});

test('HTTP 400 upstream_error needs transport evidence before retry', async t => {
  for (const transient of [false, true]) {
    let attempts = 0;
    const {origin} = await fixture(t, (req,res) => {
      req.resume();
      if (++attempts > 1) return res.end('{"status":"completed","output_text":"recovered"}');
      res.writeHead(400, {'content-type':'application/json'});
      res.end(JSON.stringify({error:{code:'upstream_error', message:transient ? disconnectedMessage : 'upstream request failed'}}));
    });
    const reply = await fetch(origin + '/responses', {method:'POST',body:'{"stream":false}'});
    const body = await reply.text();
    assert.equal(attempts, transient ? 2 : 1);
    assert.equal(reply.status, transient ? 200 : 400);
    assert.ok(body.includes(transient ? 'recovered' : 'upstream request failed'));
  }
});

test('item-limit recovery never replays a tool-bearing opening or terminal envelope', async t => {
  const input = Array.from({length:20},(_,i)=>({role:i%2?'assistant':'user',content:'line'+i}));
  for (const mode of ['opening','terminal','json']) {
    let calls=0;
    const {origin}=await fixture(t,async(req,res)=>{
      calls++; req.resume();
      const output=[{type:'function_call',call_id:'local',name:'demo',arguments:'{}'}];
      const error={type:'invalid_request_error',message:'Maximum of 10 items allowed in input'};
      if(mode==='json') { res.writeHead(400,{'content-type':'application/json'});res.end(JSON.stringify({output,error}));return; }
      res.writeHead(200,{'content-type':'text/event-stream'});
      if(mode==='opening')res.write(sse('response.created',{response:{output}}));
      res.end(sse('response.failed',{response:{status:'failed',error,output:mode==='terminal'?output:[]}}));
    });
    const result=await fetch(origin+'/responses',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({model:'fixture',stream:mode!=='json',input})});
    assert.match(await result.text(),/Maximum of 10 items/);
    assert.equal(calls,1,mode);
  }
});

test('code-free HTTP 429 respects a valid wait and preserves quota errors',async t=>{
  for (const [payload,wait,expected] of [['','1',2],['quota exhausted','1',1],['','none',1],
      ['{"item":{"type":"function_call"}}','1',1],['{"error":{"code":"insufficient_quota"}}','1',1]]) {
    let count=0;
    const {origin}=await fixture(t,async(req,res)=>{
      req.resume();
      if(++count===1){res.writeHead(429,{'retry-after':wait});res.end(payload);return;}
      res.end('{"status":"completed","output":[]}');
    });
    const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'fixture',input:'hello'})});
    await result.text();assert.equal(count,expected,payload);assert.equal(result.status,expected===1?429:200);
  }
});

test('internal_server_error retries uncommitted text once and preserves business, tool and state boundaries',async t=>{
  for (const mode of ['recover','repeat','tool','quota','store','bound','search']) {
    let n=0;
    const {origin}=await fixture(t,async(req,res)=>{
      n++;req.resume();res.writeHead(200,{'content-type':'text/event-stream'});
      if(n===2 && mode==='recover')return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
      res.write(mode==='tool'?sse('response.output_item.added',{item:{type:'function_call'}}):
        mode==='search'?sse('response.web_search_call.in_progress',{}):sse('response.output_text.delta',{delta:'private fragment'}));
      res.end(sse('response.failed',{response:{status:'failed',error:{code:'internal_server_error',message:mode==='quota'?'quota exhausted':'temporary'}}}));
    },()=>{},{bufferMode:'buffer',getAgentrouterModels:()=>new Set()});
    const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'fixture',stream:true,input:'hi',store:mode==='store',previous_response_id:mode==='bound'?'previous':undefined})});
    const text=await result.text();assert.equal(n,['recover','repeat'].includes(mode)?2:1,mode);
    assert.doesNotMatch(text,/private fragment/);
    if(mode==='recover')assert.match(text,/response.completed/);
  }
});

test('upstream pool auth_unavailable retries as availability while bad parameters and HTML keep distinct limits',async t=>{
  for(const [status,error] of [[400,{type:'invalid_request_error',param:null,message:'invalid request'}],[200,null]]){
    let n=0;
    const {origin}=await fixture(t,(req,res)=>{req.resume();n++;res.writeHead(status,{'content-type':error?'application/json':'text/html'});res.end(error?JSON.stringify({error}):'<html>private gateway details</html>');});
    const reply=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
    assert.equal(reply.status,error?status:502);const body=await reply.json();
    if(error)assert.deepEqual(body.error,error);else assert.equal(body.error.code,'upstream_html_response');assert.equal(n,error?1:2);
  }
  for(const [status,error] of [[503,{code:'auth_unavailable',message:'no auth available'}],
    [503,{code:'upstream_error',message:'relay: auth_unavailable: no auth available'}]]){
    let n=0;
    const {origin,health}=await fixture(t,(req,res)=>{req.resume();n++;
      if(n<3){res.writeHead(status,{'content-type':'application/json','retry-after':'0'});res.end(JSON.stringify({error}));return;}
      res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({status:'completed',output:[]}));
    },()=>{},{retryDelay:()=>0});
    const reply=await fetch(origin+'/responses',{method:'POST',body:'{"stream":false}'});
    assert.equal(reply.status,200);
    assert.equal((await reply.json()).status,'completed');
    assert.equal(n,3);
    assert.equal((await health()).stats.availabilityRetries,2);
  }
});
test('unknown, malformed and embedded actions block internal replay and hosted tools block EOF replay',async t=>{
  for(const frame of [sse('response.created',{output:[{type:'function_call'}]}),sse('response.in_progress',{response:{item:{type:'custom_tool_call'}}}),
      sse('response.unknown',{}),'data: {bad}\n\n',sse('response.web_search_call.in_progress',{})]){
    let n=0;
    const {origin}=await fixture(t,(req,res)=>{req.resume();n++;res.writeHead(200,{'content-type':'text/event-stream'});
      res.end(frame+(frame.includes('web_search')?'':sse('response.failed',{response:{error:{code:'internal_server_error'}}})));},()=>{},{bufferMode:'buffer'});
    const result=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});await result.text();assert.equal(n,1,frame);
  }
});

test('generated content and bound actions prevent HTTP, SSE and JSON replays',async t=>{
 for(const [mode,field] of [['json',{item:{type:'web_search_call'}}],['json',{choices:[{}]}],['sse',{output_text:'written'}],['sse',{output:[{type:'function_call'}]}],['http',{usage:{output_tokens:8}}],['bound',{}],['background',{}],['conversation',{}]]){
  let calls=0;
  const {origin}=await fixture(t,(req,res)=>{
   calls++;req.resume();const failure={status:'failed',error:{code:'server_error'},...field};
   if(mode==='sse'){res.writeHead(200,{'content-type':'text/event-stream'});res.end(sse('response.failed',{response:failure}));}
   else{res.writeHead(mode==='http'?503:200,{'content-type':'application/json'});res.end(JSON.stringify(failure));}
  },()=>{},{getAgentrouterModels:()=>new Set()});
  const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'fixture',stream:mode==='sse',store:mode==='bound',background:mode==='background',conversation:mode==='conversation'?'session':undefined})});
  await result.text();assert.equal(calls,1,mode);
 }
});
test('pool limit type wins over transient code across HTTP and SSE, reset evidence survives',async t=>{
 for (const code of ['usage_limit_reached','subscription_sharing_usage_limit_exceeded','model_cooldown']) for (const mode of ['http','json','sse']) {
  let calls=0;
  const {origin}=await fixture(t,(req,res)=>{calls++;req.resume();const error={code:'rate_limit_exceeded',type:code,resets_in_seconds:77,resets_at:1910012345};
   res.writeHead(mode==='http'?429:200,{'retry-after':'77','content-type':mode==='sse'?'text/event-stream':'application/json'});
   res.end(mode==='sse'?sse('response.failed',{response:{error}}):JSON.stringify({error}));});
  const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:mode==='sse'})});
  const got=await result.text();assert.equal(calls,1,code+' '+mode);assert.match(got,/1910012345/);if(mode==='http')assert.equal(result.headers.get('retry-after'),'77');
 }
});
test('failed peer with HTTP 200 cannot wake suspended requests',async t=>{
 let waiting;const ready=new Promise(resolve=>{waiting=resolve;});let count=0;const rows=[];
 const {origin}=await fixture(t,async(req,res)=>{const parts=[];for await(const buf of req)parts.push(buf);
   const {input}=JSON.parse(Buffer.concat(parts));
   if(input==='peer')return res.end(JSON.stringify({status:'failed',error:{code:'usage_limit_reached'}}));
   if(++count<=6)return res.socket.destroy();res.end(JSON.stringify({status:'completed',output:[]}));
 },(event,data)=>{rows.push(event);if(event==='retry-scheduled'&&data.kindRetry===6)waiting();},{retryDelay:(_,i)=>i<5?5:120,deadlineMs:5000});
 const post=async input=>(await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({input})})).json();
 const main=post('main');await ready;await post('peer');assert.equal((await main).status,'completed');assert.ok(!rows.includes('transport-recovered'));
});
test('pre-header phase separates DNS, TCP, TLS and upload without recording addresses',()=>{
 const {connectionPhaseOf,permanentTransportError}=require('./proxy.cjs');
 for(const [flags,want] of [[{},'queued'],[{socket:true,lookup:true},'dns'],[{socket:true},'tcp'],[{socket:true,tcp:true,https:true},'tls'],[{socket:true,tcp:true,https:true,tls:true},'sending'],[{socket:true,tcp:true,sent:true},'awaiting-headers'],[{received:true},'receiving']]) assert.equal(connectionPhaseOf(flags),want);
 for(const code of ['CERT_HAS_EXPIRED','ERR_TLS_CERT_ALTNAME_INVALID','UNABLE_TO_VERIFY_LEAF_SIGNATURE','ERR_SSL_WRONG_VERSION_NUMBER'])assert.ok(permanentTransportError(code));
 for(const code of ['ECONNRESET','ETIMEDOUT','EAI_AGAIN','ERR_TLS_HANDSHAKE_TIMEOUT'])assert.equal(permanentTransportError(code),false);
});

test('Sub2API terminal aliases and complete EOF frames do not become extra POSTs',async t=>{
 for (const mode of ['buffer','stream']) for(const event of ['response.done','response.cancelled','response.canceled','response.incomplete','response.failed','response.completed']){
   let calls=0;const rows=[];
   const {origin}=await fixture(t,(req,res)=>{req.resume();calls++;
     res.writeHead(200,{'content-type':'text/event-stream'});
     if(mode==='stream')res.write(sse('response.output_text.delta',{delta:'already received'}));
     const response=event==='response.failed'?{status:'failed',error:{code:'session_turn_limit_exceeded'}}:
       event==='response.incomplete'?{status:'incomplete',incomplete_details:{reason:'max_output_tokens'}}:{status:event.split('.')[1]};
     res.end(sse(event,{response}).trimEnd());
   },(e,d)=>rows.push({event:e,...d}),{bufferMode:mode});
   const result=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});const text=await result.text();
   assert.equal(calls,1,mode+event);assert.ok(text.includes(event==='response.failed'?'session_turn_limit_exceeded':event),text);
   const end=rows.find(r=>r.event==='request-finished');
   const expected=/cancel/.test(event)?'canceled':/failed|incomplete|done/.test(event)?'failed':'success';
   assert.equal(end?.outcome,expected,mode+event);assert.ok(!rows.some(r=>r.event==='transport-error'));
   if(event==='response.incomplete')assert.equal(rows.filter(r=>r.event==='response-incomplete').length,1);
 }
});
test('refusals and textual quota errors are terminal while undelivered client tool arguments retry once',async t=>{
  for(const event of ['response.refusal.delta','plain']){
   let n=0;const {origin}=await fixture(t,(req,res)=>{n++;req.resume();
     if(event==='plain'){res.writeHead(503,{'content-type':'text/plain'});return res.end('quota exhausted');}
     res.writeHead(200,{'content-type':'text/event-stream'});res.end(sse(event,{delta:'part'})+sse('response.failed',{response:{error:{code:'upstream_http2_stream_error'}}}));
   },()=>{},{bufferMode:'buffer'});
   await (await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'})).text();assert.equal(n,1,event);
  }
  for(const event of ['response.function_call_arguments.done','response.custom_tool_call_input.delta']){
    let n=0;const rows=[];const {origin}=await fixture(t,(req,res)=>{n++;req.resume();
      res.writeHead(200,{'content-type':'text/event-stream'});
      if(n===1)return res.end(sse(event,{delta:'part'})+sse('response.failed',{response:{error:{code:'upstream_http2_stream_error'}}}));
      res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
    },(event,data)=>rows.push({event,...data}),{bufferMode:'buffer',retryDelay:()=>0});
    const response=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
    assert.equal(response.status,200,event);assert.match(await response.text(),/response\.completed/);
    assert.equal(n,2,event);
    assert.ok(rows.some(row=>row.event==='retry-scheduled'&&row.kind==='transport'),event);
  }
});


test('only confirmed completed aliases are normalized for the Responses client; terminal conflicts are final', async t=>{
 for(const mode of ['stream','buffer']) for (const [event,status,code,expected] of [
  ['response.done','completed',null,'completed'],['response.done','incomplete',null,'incomplete'],
  ['response.done','cancelled',null,'cancelled'],['response.done','failed','upstream_http2_stream_error','failed'],
  ['response.completed','failed','internal_server_error','failed'],['response.done','in_progress',null,'failed']]) {
  let n=0; const rows=[];
  const {origin}=await fixture(t,(req,res)=>{n++;req.resume();res.writeHead(200,{'content-type':'text/event-stream'});
    if(mode==='stream') res.write(sse('response.output_text.delta',{delta:'sent'}));
    const response={status,id:'fixture-only',...(code?{error:{code}}:{}),...(status==='incomplete'?{incomplete_details:{reason:'max_output_tokens'}}:{})};
    res.end(sse(event,{response},'\r\n').trimEnd());
  },(e,d)=>rows.push({event:e,...d}),{bufferMode:mode});
  const response=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});const body=await response.text();
  const label=mode+event+status;
  assert.equal(n,1,label);
  assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,expected==='completed'?'success':expected==='cancelled'?'canceled':'failed',label);
  assert.equal(rows.filter(r=>r.event==='retry-accepted').length,0,label);
  if(expected!=='failed'||mode==='stream') assert.ok(body.includes('"type":"response.'+expected+'"'),label+' '+body.slice(-230));
  assert.equal(body.includes('response.completed'),expected==='completed',label);
  if(expected==='completed') assert.ok(body.includes('fixture-only'));
 }
});
test('malformed EOF terminal cannot be accepted as a success or replayed as a fresh POST',async t=>{
 let n=0;const rows=[];
 const {origin}=await fixture(t,(req,res)=>{n++;req.resume();res.writeHead(200,{'content-type':'text/event-stream'});
   res.end('event: response.completed\ndata: {"type":"response.completed","response":');
 },(e,d)=>rows.push({event:e,...d}),{bufferMode:'buffer'});
 const body=await (await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'})).text();
 assert.equal(n,1);assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,'failed');assert.doesNotMatch(body,/response\.completed/);
});


test('wrapping a context rejection in 503 never causes an unchanged replay',async t=>{
 for (const code of ['context_length_exceeded','prompt_too_long','invalid_request_error']) {
  const messages=code==='invalid_request_error'?"This model's maximum context length is 8192 tokens. You requested 9430 tokens.":'Request too large';
  const rows=[];let n=0;
  const {origin}=await fixture(t,(req,res)=>{n++;req.resume();
   if(n>1)return res.end('{"status":"completed"}');
   res.writeHead(503,{'content-type':'application/json'});res.end(JSON.stringify({error:{code,message:messages}}));
  },(e,d)=>rows.push({event:e,...d}));
  const result=await fetch(origin+'/responses',{method:'POST',body:'{"model":"test","input":[],"stream":false}'});
  await result.text();assert.equal(n,1,code);assert.equal(result.status,503);
  assert.ok(rows.some(e=>e.event==='http-error'&&e.kind==='contextLimit'));
 }
});

test('only the current response channel can supply the signal threshold, once per request',async t=>{
  const {ContextWindowStore,extractAccountFingerprint}=require('./context-guard.cjs');
  const A={'x-cpa-route-id':'a'.repeat(40)},B={'x-cpa-route-id':'b'.repeat(40)};
  for (const mode of ['json','buffer','stream']) {
    const routes=[A,B,A,{},B,A],logs=[];
    let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();const stream=mode!=='json';
      const response={status:'completed',output:[],usage:{input_tokens:7990,output_tokens:10,total_tokens:8000}};
      res.writeHead(200,{'content-type':stream?'text/event-stream':'application/json',...routes[calls++]});
      res.end(stream?sse('response.completed',{response}):JSON.stringify(response));
    },(event,data)=>logs.push({event,...data}),{bufferMode:mode==='buffer'?'buffer':'stream',
      contextWindowStore:new ContextWindowStore(null),getContextGuardConfig:()=>normalizeContextGuardOptions({
       enabled:true,contextWindowTokens:100000,autoCompactTokenLimit:90000,signalTokens:90001,
       accountPolicies:{[extractAccountFingerprint(A)]:{m:{hardContextTokens:8192}},[extractAccountFingerprint(B)]:{m:{hardContextTokens:16000}}}})});
    const totals=[];
    for(const _ of routes){
      const res=await fetch(origin+'/responses',{method:'POST',headers:{'session-id':'fixture-switch'},
        body:JSON.stringify({model:'m',input:[{role:'user',content:'same'}],stream:mode!=='json'})});
      const txt=await res.text();totals.push(Number(txt.match(/"total_tokens"\s*:\s*(\d+)/)?.[1]));
    }
    assert.deepEqual(totals,[90001,8000,90001,8000,8000,90001],mode);
    assert.deepEqual(logs.filter(x=>x.event==='request-started').map(x=>x.context.windowRequests),[1,2,3,4,5,6]);
    assert.equal(logs.filter(x=>x.event==='context-guard-signal').length,3);
  }
});

test('unconfirmed done is preserved without success or replay',async t=>{
 for(const mode of ['buffer','stream','json']){
  let calls=0;const rows=[];
  const {origin}=await fixture(t,(req,res)=>{calls++;req.resume();
    if(mode==='json'){res.writeHead(200,{'content-type':'application/json'});return res.end(JSON.stringify({type:'response.done',response:{}}));}
    res.writeHead(200,{'content-type':'text/event-stream'});
    if(mode==='stream')res.write(sse('response.output_text.delta',{delta:'ok'}));
    res.end(sse('response.done',{response:{}}));
  },(event,data)=>rows.push({event,...data}),{bufferMode:mode==='stream'?'stream':'buffer'});
  const result=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:mode!=='json'})});
  const body=await result.text();assert.match(body,/response\.done/);assert.doesNotMatch(body,/response\.completed/);
  assert.equal(calls,1);assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,'failed',mode);
 }
});

test('oversized partial SSE passes through and resumes terminal tracking without replay',async t=>{
 for (const bufferMode of ['stream','buffer']) {
  let calls=0;const rows=[];const prefix='data: '+ '测试'.repeat(512);
  const {origin}=await fixture(t,(req,res)=>{calls++;req.resume();res.writeHead(200,{'content-type':'text/event-stream'});
   res.write(prefix);setTimeout(()=>res.end('\r\n\r\n'+sse('response.done',{response:{status:'completed'}})),30);
  },(event,data)=>rows.push({event,...data}),{bufferMode,frameLimit:256});
  const result=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
  const body=await result.text();assert.ok(body.startsWith(prefix+'\r\n\r\n'));assert.match(body,/response\.completed/);
  assert.equal(calls,1);assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,'success');
  assert.equal(rows.filter(r=>r.event==='sse-frame-passthrough').length,1);
 }
});

test('masked 400 recovery never replays conflicting evidence, previously retried images or partial output',async t=>{
 const body={model:'fixture-image',stream:true,input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,AA=='}]}]};
 const generic={type:'upstream_error',message:'Upstream request failed'};
 for (const [name,error,extra,headers] of [
  ['quota',{...generic,message:'quota exceeded'}],['invalid',{...generic,message:'Invalid request. Please check your input parameters.'}],
  ['auth',{...generic,message:'no auth available'}],['cost',{...generic,detail:'insufficient_quota'}],
  ['done',generic,{response:{status:'incomplete'}}],['partial',generic,{output_text:'already generated'}],
  ['item',generic,{item:{type:'tool_call'}}],['attempt',generic,{}, {'x-cpa-image-retried':'1'}],
  ['mixed',{...generic,message:'本站只收文本，请去掉图片、音频、文件等非文本内容。Image size must not exceed 2 MB'}]
 ]) await t.test(name,async t=>{
  let calls=0;const rows=[];
  const {origin}=await fixture(t,async(req,res)=>{req.resume();calls++;res.writeHead(400,{'content-type':'application/json',...headers});res.end(JSON.stringify({error,...extra}));},(event,data)=>rows.push({event,...data}));
  const res=await fetch(origin+'/v1/responses',{method:'POST',body:JSON.stringify(body)});await res.text();assert.equal(res.status,400);assert.equal(calls,1);
  assert.equal(rows.some(x=>x.event==='image-limit-retry'||x.event==='retry-dispatched'),false);
 });
});
test('explicit text-only and model-not-found failures keep the original response with one dispatch',async t=>{
  for(const [code,message] of [['unsupported_input_modality','本站只收文本，请去掉图片、音频、文件等非文本内容'],['model_not_found','model not found']]){
  let calls=0;const rows=[];const {origin}=await fixture(t,(req,res)=>{req.resume();calls++;res.writeHead(503,{'content-type':'application/json'});res.end(JSON.stringify({error:{type:'upstream_error',message}}));},(event,data)=>rows.push({event,...data}));
  const res=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'unmapped',input:[]})});
  assert.equal((await res.json()).error.message,message);assert.equal(calls,1);assert.equal(rows.find(r=>r.event==='http-error').errorCode,code);
 }
});

test('Sub2API request-body buffering capacity is retried in buffered mode', async t => {
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    bufferModels: [], bufferAlwaysModels: ['capacity-buffer-model'], bufferMinTurns: 0};
  for (const shape of [
    {type: 'invalid_request_error', code: 'model_not_found', message: 'Request body buffering capacity is exhausted; retry later'},
    {type: 'service_unavailable_error', code: 'server_is_overloaded', message: 'Request body buffering capacity is exhausted; retry later'}
  ]) {
    let calls = 0;
    const rows = [];
    const {origin} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      res.writeHead(200, {'content-type': 'text/event-stream'});
      if (calls === 1) res.end(sse('response.failed', {response: {status: 'failed', error: shape}}));
      else res.end(sse('response.output_text.delta', {delta: 'capacity retry recovered'})
        + sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
    }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'capacity-buffer-thread'},
      body: JSON.stringify({model: 'capacity-buffer-model', stream: true,
        input: [{type: 'message', role: 'user', content: 'capacity retry'}]})});
    const text = await response.text();
    assert.equal(response.status, 200);
    assert.match(text, /capacity retry recovered/);
    assert.doesNotMatch(text, /response\.failed/);
    assert.equal(calls, 2);
    assert.ok(rows.some(row => row.event === 'stream-error' && row.kind === 'availability'
      && row.diagnosticCode === 'request_body_buffering_capacity'));
    assert.ok(rows.some(row => row.event === 'retry-scheduled' && row.kind === 'availability'));
  }
});

test('capacity retry rotates the upstream session into a fresh pool selection', async t => {
  const guard = normalizeContextGuardOptions({enabled: false});
  const seen = [];
  const rows = [];
  let calls = 0;
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({sessionId: req.headers['session-id'], session: req.headers.session_id,
      body: JSON.parse(Buffer.concat(chunks).toString('utf8'))});
    calls++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (calls === 1) {
      res.end(sse('response.failed', {response: {status: 'failed', error: {
        type: 'invalid_request_error', code: 'model_not_found',
        message: 'Request body buffering capacity is exhausted; retry later'}}}));
    } else {
      res.end(sse('response.output_text.delta', {delta: 'rotated capacity recovery'})
        + sse('response.completed', {response: {status: 'completed', output: [], usage: {total_tokens: 1}}}));
    }
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});
  const input = [
    {type: 'reasoning', id: 'rs_old_account', encrypted_content: 'bound-to-old-account', summary: []},
    {type: 'message', role: 'user', content: 'keep visible history'}
  ];
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'sticky-client-thread'},
    body: JSON.stringify({model: 'capacity-rotate-model', stream: true, store: false, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /rotated capacity recovery/);
  assert.equal(calls, 2);
  assert.match(seen[0].sessionId, /^sticky-client-thread$/);
  assert.match(seen[1].sessionId, /^cpa-rotated-/);
  assert.notEqual(seen[1].sessionId, seen[0].sessionId);
  assert.equal(seen[1].session, seen[1].sessionId, 'both OpenAI session headers must carry the fresh identity');
  assert.equal(seen[1].body.input.some(item => item.encrypted_content), false,
    'old-account encrypted history must not be replayed to the new upstream session');
  assert.deepEqual(seen[1].body.input.filter(item => item.type === 'message'),
    input.filter(item => item.type === 'message'), 'visible history must survive the rotation');
  assert.ok(rows.some(row => row.event === 'availability-session-rotated'
    && row.reason === 'request_body_buffering_capacity'));
  assert.ok(rows.some(row => row.event === 'retry-scheduled' && row.kind === 'availability'));
  const status = await health();
  assert.equal(status.stats.availabilitySessionRotations, 1);
  assert.equal(status.stats.availabilityRetries, 1);
});

test('buffering capacity exhaustion is returned as retryable overload, not model_not_found', async t => {
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    bufferModels: [], bufferAlwaysModels: ['capacity-buffer-model'], bufferMinTurns: 0};
  let calls = 0;
  const rows = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); calls++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.failed', {response: {status: 'failed', error: {type: 'invalid_request_error',
      code: 'model_not_found', message: 'Request body buffering capacity is exhausted; retry later'}}}));
  }, (event, data) => rows.push({event, ...data}), {
    getContextGuardConfig: () => guard, streamWaitBudgetMs: 50, retryDelay: () => 9500
  });
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'capacity-exhausted-thread'},
    body: JSON.stringify({model: 'capacity-buffer-model', stream: true,
      input: [{type: 'message', role: 'user', content: 'capacity exhausted'}]})});
  const body = await response.json();
  assert.equal(response.status, 503);
  const ingress = require('./online-policy.cjs').build.ingressCapacity;
  assert.equal(response.headers.get('retry-after'), ingress ? String(ingress.retryAfterSeconds) : null);
  assert.equal(body.error.type, 'service_unavailable_error');
  assert.equal(body.error.code, 'server_is_overloaded');
  assert.equal(body.error.message, 'Request body buffering capacity is exhausted; retry later');
  assert.equal(calls, 1);
  assert.ok(rows.some(row => row.event === 'stream-error' && row.kind === 'availability'
    && row.diagnosticCode === 'request_body_buffering_capacity'));
  assert.ok(rows.some(row => row.event === 'retry-exhausted'));
});

test('genuine model_not_found remains terminal and is not retried', async t => {
  const guard = {version: 1, enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000,
    bufferModels: [], bufferAlwaysModels: ['capacity-buffer-model'], bufferMinTurns: 0};
  let calls = 0;
  const rows = [];
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); calls++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.failed', {response: {status: 'failed', error: {type: 'invalid_request_error',
      code: 'model_not_found', message: 'The model gpt-x does not exist'}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'genuine-model-missing-thread'},
    body: JSON.stringify({model: 'capacity-buffer-model', stream: true,
      input: [{type: 'message', role: 'user', content: 'genuine missing model'}]})});
  const body = await response.json();
  assert.equal(calls, 1);
  assert.equal(body.error.code, 'model_not_found');
  assert.equal(rows.some(row => row.event === 'retry-scheduled'), false);
});

test('written requests are not duplicated on a header timeout, even with available retry budget',async t=>{
  let calls=0;const rows=[];
  const {origin}=await fixture(t,async(req,res)=>{for await(const c of req){}calls++;},
    (event,data)=>rows.push({event,...data}),{idleTimeoutMs:90,deadlineMs:2000});
  const response=await fetch(origin+'/responses',{method:'POST',body:'{"input":"quiet"}'});
  assert.equal(response.status,504);assert.equal((await response.json()).error.code,'upstream_headers_timeout');
  assert.equal(calls,1);assert.ok(rows.some(row=>row.event==='transport-error' && row.unsafeWrite && !row.retryable));
});
test('explicit retry veto and exhausted wait budget preserve upstream rejection without dispatch',async t=>{
  for(const veto of [true,false]) {
    const rows=[];let count=0;
    const {origin}=await fixture(t,(req,res)=>{
      count++;req.resume();res.writeHead(429,veto?{'x-should-retry':'false'}:{'retry-after':'9'});res.end(rateError);
    },(event,data)=>rows.push({event,...data}),{streamWaitBudgetMs:50,retryDelay:()=>veto?1:9000});
    const result=await fetch(origin+'/responses',{method:'POST',body:'{"input":"t","stream":true}'});
    assert.equal(result.status,429);assert.equal(await result.text(),rateError);assert.equal(count,1);
    if(!veto)assert.ok(rows.some(row=>row.event==='retry-exhausted' && row.waitBudgetExceeded));
  }
});
test('empty, truncated and contradictory JSON cannot become a successful completion',async t=>{
  for(const text of ['', '{"status":','null','[]','{"status":"completed","response":{"status":"queued"}}']) {
    const rows=[];let count=0;
    const {origin}=await fixture(t,(req,res)=>{req.resume();count++;res.end(text);},(event,data)=>rows.push({event,...data}));
    const resp=await fetch(origin+'/responses',{method:'POST',body:'{"input":"t"}'});
    await resp.text();assert.equal(count,1);
    assert.ok(rows.some(row=>['invalid_upstream_response','terminal_status_conflict'].includes(row.errorCode)));
    assert.ok(!rows.some(row=>row.event==='retry-accepted'||row.event==='context-guard-signal'));
  }
});

test('internal failure only retries a fully identified undelivered local proposal once',async t=>{
 for (const mode of ['function','custom','repeat','wrong-id','hosted','orphan','mixed','bound','unlisted','veto','bad-end','quota','stored']) {
  const custom=mode==='custom', type=custom?'custom_tool_call':'function_call';
  const item={id:'local_1',call_id:'call_1',name:'read_local',type};
  const arg=custom?'custom_tool_call_input':'function_call_arguments';
  let n=0;
  const {origin}=await fixture(t,(req,res)=>{req.resume();n++;
   res.writeHead(200,{'content-type':'text/event-stream',...(mode==='veto'?{'x-should-retry':'false'}:{})});
   if(n===2 && mode!=='repeat')return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
   const frame=sse('response.created',{response:{status:'in_progress',output:[]}})+sse('response.in_progress',{})+
    (mode==='hosted'?sse('response.web_search_call.in_progress',{}):'')+
    (mode==='orphan'?'':sse('response.output_item.added',{output_index:0,item}))+
    sse('response.'+arg+'.delta',{output_index:0,item_id:mode==='wrong-id'?'other':item.id,delta:'never expose'})+
    sse('response.'+arg+'.done',{output_index:0,item_id:item.id})+
    (mode==='mixed'?sse('response.output_text.delta',{delta:'mixed'}):'')+
    sse('response.failed',{response:{status:'failed',output:mode==='bad-end'?[{type:'mcp_call'}]:[],error:{code:'internal_server_error',message:mode==='quota'?'quota exhausted':'temporary'}}});
   res.end(frame);
  },()=>{},{bufferMode:'buffer',getAgentrouterModels:()=>new Set()});
  const reply=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:true,model:'fixture',input:'hi',store:mode==='stored',tools:[{type:custom?'custom':'function',name:mode==='unlisted'?'other':item.name}],previous_response_id:mode==='bound'?'p':undefined})});
  const body=await reply.text();assert.doesNotMatch(body,/never expose/);assert.equal(n,['function','custom','repeat'].includes(mode)?2:1,mode);
  if(['function','custom'].includes(mode))assert.match(body,/response.completed/);
 }
});

test('wait budget evidence separates server delay from local backoff without replay', async t => {
  for (const floor of [0, 9000]) {
    let count = 0;
    const rows = [];
    const {origin} = await fixture(t, (req,res) => {
      count++; req.resume();
      res.writeHead(524, floor ? {'retry-after-ms':String(floor)} : {});
      res.end('timeout');
    }, (event,data) => rows.push({event,...data}), {streamWaitBudgetMs:50,retryDelay:()=>9500});
    const result = await fetch(origin+'/responses',{method:'POST',body:'{"input":"t","stream":true}'});
    assert.equal(result.status,524); assert.equal(await result.text(),'timeout'); assert.equal(count,1);
    // The retry policy can log its rejection just after the upstream body has
    // been relayed, so wait for the evidence instead of sampling too early.
    for (let deadline = Date.now() + 2000; !rows.some(row => row.event === 'retry-exhausted') && Date.now() < deadline;) {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    const evidence = rows.find(row=>row.event==='retry-exhausted');
    assert.ok(evidence?.waitBudgetExceeded);
    assert.equal(evidence.retries,0); assert.equal(evidence.serverFloorMs,floor);
    assert.equal(evidence.plannedWaitMs,9500); assert.equal(evidence.remainingWaitMs,50);
    assert.equal(evidence.outageExtraMs,0);
  }
});

test('stream budget trims optional jitter only and never cuts server or policy floors', () => {
  const base = retryDelayMs('transport',0,{},0,()=>0);
  assert.ok(Number.isSafeInteger(base) && base > 0);
  for (const headers of [{'retry-after':'120'},{'x-ms-retry-after-ms':'120000'},{'retry-after-ms':'120000'}]) {
    const floor = Math.max(base,120000);
    for (const room of [floor - 1, floor, floor + 1, floor + 250, Infinity]) {
      const delay = retryDelayMs('transport',0,headers,0,()=>0.9999,room);
      assert.equal(delay,Math.max(floor,Math.min(floor + 999,room)));
    }
  }
  assert.equal(retryDelayMs('transport',0,{},0,()=>0.99,base-1),base);
});

test('524 at exact stream budget retries once while larger server floor returns unchanged',async t=>{
  const base = retryDelayMs('transport',0,{},0,()=>0);
  const budget = base + 50;
  for (const excess of [0,1]) {
    const rows=[]; let attempts=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume(); attempts++;
      if (attempts===1) {res.writeHead(524,{'retry-after-ms':String(budget+excess)});res.end('timeout');return;}
      res.writeHead(200,{'content-type':'text/event-stream'});
      res.end('data: {"type":"response.completed","response":{"status":"completed"}}\n\n');
    },(event,data)=>rows.push({event,...data}),{retryDelay:retryDelayMs,streamWaitBudgetMs:budget});
    const reply=await fetch(origin+'/responses',{method:'POST',body:'{"input":"hi","stream":true}'});
    const body=await reply.text();
    assert.equal(reply.status,excess?524:200);assert.equal(attempts,excess?1:2);
    if (excess) {assert.equal(body,'timeout');assert.equal(rows.find(r=>r.event==='retry-exhausted').serverFloorMs,budget+1);}
    else {assert.match(body,/response.completed/);assert.equal(rows.find(r=>r.event==='retry-scheduled').delayMs,budget);}
  }
});

test('Sub2API comment heartbeat allows pre-output recovery but cannot clear server actions', async t=>{
 for(const mode of ['comment','ping','hosted','unknown','bound','veto']) {
  let n=0;const rows=[];
  const {origin}=await fixture(t,(req,res)=>{
   req.resume();n++;res.writeHead(200,{'content-type':'text/event-stream',...(mode==='veto'?{'x-should-retry':'false'}:{})});
   if(n>1)return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
   res.write(':\n\n');
   if(mode==='hosted')res.write(sse('response.web_search_call.in_progress',{}));
   if(mode==='unknown')res.write(sse('keepalive',{result:'opaque'}));
   if(mode==='ping')res.write(sse('ping',{}));
   res.end(':\n\n');
  },(event,row)=>rows.push({event,...row}),{bufferMode:'buffer',getAgentrouterModels:()=>new Set()});
  const reply=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:true,model:'fixture',input:'hi',store:mode==='bound'})});
  const body=await reply.text();const safe=['comment','ping'].includes(mode);
  const loss=rows.find(x=>x.event==='transport-error');assert.ok(loss,mode);
  assert.equal(loss.retryBlockedBy, safe?undefined:mode==='bound'?'bound':mode==='veto'?'upstream-veto':'action-or-unknown',mode);
  assert.equal(n,safe?2:1,mode);assert.equal(body.includes('response.completed'),safe,mode);
 }
});

test('single image recovery requires a clean error stream, even for HTTP rejections', {timeout:30000}, async t=>{
  const sample = require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python', ['-I','-B','-c',
    'from PIL import Image; import io,random,base64; b=io.BytesIO(); Image.frombytes("RGB",(128,128),random.Random(7).randbytes(49152)).save(b,"PNG"); print(base64.b64encode(b.getvalue()).decode())'],{windowsHide:true});
  assert.equal(sample.status,0);
  const large='data:image/png;base64,'+sample.stdout.toString().trim();
  const payload={model:'vision-test',stream:true,input:[{role:'user',content:[{type:'input_image',image_url:large}]}]};
  const error={code:'image_too_large',message:'Image file is larger than 16384 bytes'};
  const refused=sse('response.failed',{response:{status:'failed',error}});
  const duplicate='{"output":[{"type":"function_call"}],"outpu\\u0074":[],"error":'+JSON.stringify(error)+'}';
  const conflicting={...error,details:[{message:'Maximum image size is 8192 bytes'}]};
  const delta=sse('response.output_text.delta',{delta:'partial'});
  const tool=sse('response.output_item.added',{item:{type:'function_call',name:'local'}});
  const media='text/event-stream';
  const cases=[
    [413,duplicate,false,'application/json'],[200,duplicate,false,'application/json'],
    [200,'data: {"type":"response.failed","response":'+duplicate+'}\n\n',false],
    [413,JSON.stringify({error:conflicting}),false,'application/json'],
    [200,sse('response.failed',{response:{error:conflicting}}),false],
    [200,sse('response.queued',{response:{status:'queued'}})+refused,true],
    [200,sse('response.queued',{response:{output_text:'partial'}})+refused,false],
    [200,sse('response.failed',{response:{error:{...error,details:{message:'Maximum image size is 16 KiB'}}}}),true],
    [413,sse('response.completed',{response:{output_text:error.message}}),false],
    [413,delta+refused,false,'text/plain'],[422,refused+tool,false],
    [400,refused+delta,false],[413,refused+refused,false],[400,refused+'data: {',false],
    [413,'event: ping\n'+refused,false],[413,'data: '+error.message+'\n\n',false],
    [413,JSON.stringify({message:error.message}),false],[413,JSON.stringify({error}),true],
    [413,'\ufeff: alive\r\n\r\nevent: ping\r\n\r\n'+refused+'data: [DONE]\n\n',true],
    [422,sse('response.in_progress',{response:{output:[]}})+refused,true,'text/plain'],
    [400,error.message,false,'application/json'],[413,refused,false,media,{'x-should-retry':'false'}],
    [200,'event: heartbeat\n\n'+refused,true],[200,'event: ping\n\n'+refused,true],
    [200,sse('keepalive',{})+refused,true],[200,'data: {"type":"heartbeat"}\n\n'+refused,true],
    [200,sse('ping',{error})+refused,false],[200,sse('ping',{text:'data'})+refused,false],
    [200,sse('response.created',{response:{content:'partial'}})+refused,false],
    [200,sse('response.in_progress',{response:{usage:{output_tokens:3}}})+refused,false],
    [200,refused+delta,false],[200,refused+tool,false],[200,refused+'data: [DONE]\n\n',true],
    [200,refused+'data: {',false],[200,sse('error',{error,content:'partial'}),false],
    [200,sse('error',{error,part:{type:'text'}}),false],[200,sse('error',{error,result:'partial'}),false],
    [200,sse('error',{error})+': end\n\n',true],[200,'event: ping\nevent: heartbeat\n\n'+refused,false]
  ];
  const mismatch=[];
  for (const [status,wire,allowed,contentType=media,extra={}] of cases) {
    const logged=[],sent=[];
    const {origin}=await fixture(t,async(req,res)=>{
      const chunks=[]; for await(const chunk of req) chunks.push(chunk);
      sent.push(JSON.parse(Buffer.concat(chunks)));
      if (sent.length===1) {res.writeHead(status,{'content-type':contentType,...extra});return res.end(wire);}
      res.writeHead(200,{'content-type':media}); res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
    },(event,data)=>logged.push({event,...data}),{getAgentrouterModels:()=>new Set(),bufferMode:'buffer',heartbeatMs:10000});
    const response=await fetch(origin+'/v1/responses',{method:'POST',body:JSON.stringify(payload)});
    const result=await response.text();
    if (sent.length!==(allowed?2:1)) mismatch.push([status,cases.findIndex(x=>x[1]===wire&&x[0]===status),sent.length]);
    else if (allowed) {
      assert.match(result,/completed/);
      assert.ok(Buffer.from(sent[1].input[0].content[0].image_url.split(',')[1],'base64').length<=16384);
      assert.equal(logged.filter(x=>x.event==='image-limit-retry').length,1);
    } else if (status>=400) {assert.equal(response.status,status);assert.equal(result,wire);}
    assert.doesNotMatch(JSON.stringify(logged),/data:image|partial/);
  }
  assert.deepEqual(mismatch,[]);
});

test('chunked image rejection waits for a definitive clean end before replay', {timeout:30000}, async t => {
  const sample = require('node:child_process').spawnSync(process.env.CPA_IMAGE_PYTHON || 'python', ['-I','-B','-c',
    'from PIL import Image; import io,random,base64; b=io.BytesIO(); Image.frombytes("RGB",(128,128),random.Random(8).randbytes(49152)).save(b,"PNG"); print(base64.b64encode(b.getvalue()).decode())'], {windowsHide:true});
  assert.equal(sample.status,0);
  const payload = {model:'vision-test',stream:true,input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,'+sample.stdout.toString().trim()}]}]};
  const refused = sse('response.failed',{response:{status:'failed',error:{code:'image_too_large',message:'Image file is larger than 16384 bytes'}}});
  const tool = sse('response.output_item.added',{item:{type:'function_call',name:'local'}});
  for (const [label, tail, allowed] of [['tool-after-refusal',tool,false],['done-after-refusal','data: [DONE]\n\n',true]]) {
    await t.test(label, async t => {
      const sent=[]; const logged=[];
      const {origin}=await fixture(t,async(req,res)=>{
        const chunks=[]; for await(const chunk of req) chunks.push(chunk); sent.push(JSON.parse(Buffer.concat(chunks)));
        if (sent.length===1) {
          res.writeHead(200,{'content-type':'text/event-stream'});
          const split=Math.max(1,Math.floor(refused.length/2)); res.write(refused.slice(0,split));
          await new Promise(resolve=>setTimeout(resolve,20)); res.write(refused.slice(split));
          await new Promise(resolve=>setTimeout(resolve,20)); return res.end(tail);
        }
        res.writeHead(200,{'content-type':'text/event-stream'}); res.end(sse('response.completed',{response:{output:[]}}));
      },(event,data)=>logged.push({event,...data}),{getAgentrouterModels:()=>new Set(),bufferMode:'buffer',heartbeatMs:10000});
      const response=await fetch(origin+'/v1/responses',{method:'POST',body:JSON.stringify(payload)}); const result=await response.text();
      assert.equal(sent.length,allowed?2:1); assert.equal(response.status,allowed?200:502); assert.match(result,allowed?/completed/:/response.failed|image_too_large/);
      assert.equal(logged.filter(x=>x.event==='image-limit-retry').length,allowed?1:0);
    });
  }
});

test('nested encrypted content is stripped once on resource rejection and the original conversation remains', async t => {
  const sent = [], rows = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    if (sent.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'thinking_signature_invalid', type: 'invalid_request_error',
        message: 'Encrypted function output content could not be decrypted or decoded.'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.output_text.delta', {delta: 'nested_recovered'})
      + sse('response.completed', {response: {status: 'completed', output: []}}));
  }, (event, data) => rows.push({event, ...data}), {getAgentrouterModels: () => new Set()});
  const body = {model: 'direct-nested', stream: true, store: false, input: [
    {type: 'message', role: 'user', content: 'continue'},
    {type: 'agent_message', author: '/root/task', recipient: '/root', content: [
      {type: 'input_text', text: 'visible message text'},
      {type: 'encrypted_content', encrypted_content: 'private-cipher-fixture'}
    ]},
    {type: 'function_call', name: 'read', arguments: '{}', call_id: 'call_nested'},
    {type: 'function_call_output', call_id: 'call_nested', output: 'tool result'},
    {type: 'message', role: 'assistant', content: 'last assistant'}
  ]};
  const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify(body)});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /nested_recovered/);
  assert.equal(sent.length, 2);
  assert.ok(sent[0].input.some(item => JSON.stringify(item).includes('private-cipher-fixture')));
  assert.equal(sent[1].input.some(item => JSON.stringify(item).includes('encrypted_content')), false);
  assert.ok(sent[1].input.some(item => JSON.stringify(item).includes('visible message text')));
  assert.ok(sent[1].input.some(item => item.call_id === 'call_nested'));
  const helpers = (await health()).stats;
  assert.equal(helpers.removedEncryptedParts, 1);
  assert.ok(rows.some(row => row.event === 'history-degraded' && row.removedEncrypted === 1));
});

test('nested relay scheduling hints prevent repeated delivery and retain the larger allowed wait',async t=>{
  const interrupted={code:'upstream_response_stream_interrupted',message:'Upstream response stream was interrupted.'};
  for (const [mode,detail,expected] of [
    ['stream',{...interrupted,retryable:false},1], ['json',{...interrupted,retryable:false},1],
    ['http',{...interrupted,retryable:false},1],['nested',{...interrupted,cause:{retryable:false}},1],
    ['stream',{code:'rate_limit_exceeded',message:'rate limit exceeded',retryable:false},1],
    ['http',{code:'server_is_overloaded',message:'Servers are currently overloaded',retryable:false},1],
    ['stream',{...interrupted,retry_after_ms:60000},1],['json',{...interrupted,retry_after_ms:60000},1],
    ['stream',{...interrupted,retryable:true,retry_after_ms:27},2],
    ['http',{...interrupted,retry_after_ms:19},2],['http',{...interrupted,retryable:'false'},2],
    ['stream',{...interrupted,metadata:{retryable:false},input:[{retryable:false}]},2]
  ]) await t.test(mode+' '+detail.code+' '+expected,async t=>{
    const rows=[];let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;
      if(calls>1){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({status:'completed',output:[]}));return;}
      const payload={object:'response',status:'failed',output:[],error:detail};
      if(mode==='stream'||mode==='nested'){
        res.writeHead(200,{'content-type':'text/event-stream'});
        res.end(sse('response.failed',{response:payload}));
      }else{
        res.writeHead(mode==='http'?503:200,{'content-type':'application/json',...(detail.retry_after_ms===19?{'retry-after-ms':'31'}:{})});
        res.end(JSON.stringify(payload));
      }
    },(event,data)=>rows.push({event,...data}),{retryDelay:()=>2,streamWaitBudgetMs:100,deadlineMs:3000});
    const response=await fetch(origin+'/responses',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({model:'relay-fixture',stream:mode!=='json',store:false,input:'fixture'})});
    await response.text();
    assert.equal(calls,expected);
    if(expected===2 && detail.retry_after_ms) assert.ok(rows.find(r=>r.event==='retry-scheduled')?.delayMs >= (mode==='http'?31:27));
    if(expected===1 && detail.retryable===false) assert.equal(response.headers.get('x-should-retry'),'false');
  });
});

test('native compact refuses local success for payment, throttling or generated work with real history', async t => {
  const error = {message:'Unsupported compaction'};
  const cases = [
    [402, {}], [402, 'Payment Required'], [400, 'Insufficient quota', 'gzip'],
    [400, 'Too many requests', 'br'], [429, {error:{message:'Too many requests'}}],
    [400, {error, response:{error:{status_code:429}}}],
    [400, {error, output:[{type:'function_call', name:'example'}]}],
    [400, {error, output_text:'already generated'}],
    [400, {error, response:{status:'incomplete',incomplete_details:{reason:'max_output_tokens'}}}],
    [400, {error, usage:{output_tokens:1}}], [400, {error, response:{tool_calls:[{}]}}],
    [400, {error, upstream_error_message:'Payment required'}],
    [400, {error, response:{status:'incomplete'}}], [400, {error, incomplete_details:{reason:'content_filter'}}],
    [400, {error, cause:{status:'completed',output_text:'do not hide'}}],
    [400, {error, details:{error:{tool_call:{id:'fixture'}}}}],
    [400, 'data: {"type":"response.completed","response":{"output_text":"work"}}\n\n', 'gzip'],
    [400, {error, type:'response.function_call_arguments.done',arguments:'{}'}]
  ];
  const guard = normalizeContextGuardOptions({enabled:true,models:[],modelPolicies:{}});
  const input = [0,1,2].flatMap(i=>['user','assistant'].map(role=>({role,content:role+' progress '+i})));
  input.push({role:'user',content:'You are performing a CONTEXT CHECKPOINT COMPACTION. Summarize.'});
  for(const [i,[status,value,encoding]] of cases.entries()) await t.test('denial '+i, async t=>{
    const rows=[];
    const {origin,health}=await fixture(t, (req,res)=>{
      req.resume();
      const payload=typeof value==='string' ? value : JSON.stringify(value);
      res.writeHead(status,{'content-type':typeof value==='string'?'text/plain':'application/json',
        ...(encoding?{'content-encoding':encoding}:{}),'x-should-retry':'false'});
      res.end(encoding==='gzip'?zlib.gzipSync(payload):encoding==='br'?zlib.brotliCompressSync(payload):payload);
    }, event=>rows.push(event), {getContextGuardConfig:()=>guard,heartbeatMs:10000});
    const response=await fetch(origin+(i%2?'/responses':'/responses/compact'),{method:'POST',
      headers:{'content-type':'application/json','session-id':'no-mask-'+i},
      body:JSON.stringify({model:'compact-denial',input,stream:false})});
    const text=await response.text();
    assert.equal(response.status,status);
    assert.equal(text,typeof value==='string'?value:JSON.stringify(value));
    assert.equal((await health()).stats.nativeCompactionLocalFallbacks,0);
    assert.ok(!rows.includes('native-compaction-local-fallback'));
    assert.ok(!rows.includes('context-guard-compaction-failed'));
  });
});

test('native compact preserves quoted checkpoints and tool progress in the last real turn',()=>{
  const {localCompactionSummary}=require('./turn-window.cjs');
  const marker='You are performing a CONTEXT CHECKPOINT COMPACTION.';
  const prefix=[{role:'user',content:'first task'},{role:'assistant',content:'first result'},
    {role:'user',content:'second task'},{role:'assistant',content:'second result'}];
  for(const last of [
    [{role:'user',content:'MY_FINAL_REQUEST'},{role:'assistant',content:'I found '+marker+' in source.'}],
    [{role:'user',content:'MY_FINAL_REQUEST review '+marker}],
    [{role:'user',content:marker+' MY_FINAL_REQUEST'},{type:'function_call_output',call_id:'c',output:'tool progress'}],
    [{role:'user',content:[{type:'input_text',text:'MY_FINAL_REQUEST'},{type:'input_text',text:marker}]}],
    [{role:'user',content:[{type:'input_text',text:marker+' MY_FINAL_REQUEST'},{type:'input_image',image_url:'example'}]}]
  ]) {
    const result=localCompactionSummary({input:[...prefix,...last]});
    assert.equal(result.turns,3);
    assert.match(result.text,/MY_FINAL_REQUEST/);
  }
  for(const content of [marker+' Summarize.',[{type:'input_text',text:' '+marker+' Summarize.'}]]) {
    const result=localCompactionSummary({input:[...prefix,{role:'user',content}]});
    assert.equal(result.turns,2);
    assert.doesNotMatch(result.text,/CONTEXT CHECKPOINT/);
  }
});

test('a rejected prompt-based native compaction falls back to a bounded local summary and keeps the session', async t => {
  const rows = [];
  let upstreamCalls = 0;
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin, health} = await fixture(t, async (req, res) => {
    req.resume(); upstreamCalls++;
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
      message: '本站不支持上下文压缩，请直接新开一个会话继续'}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, heartbeatMs: 10000});
  const input = [];
  for (let i = 0; i < 4; i++) {
    input.push({type: 'message', role: 'user', content: 'user objective ' + i + ' retain this progress detail'});
    input.push({type: 'message', role: 'assistant', content: 'assistant progress ' + i + ' retain this result'});
  }
  input.push({type: 'message', role: 'user',
    content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary.'});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'local-compact-fallback'},
    body: JSON.stringify({model: 'offline-compact', stream: true, store: false, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /event: response\.output_text\.delta/);
  assert.match(text, /event: response\.output_item\.done/);
  assert.match(text, /event: response\.completed/);
  assert.match(text, /local filter fallback compaction/);
  assert.match(text, /user objective 3 retain this progress detail/);
  assert.doesNotMatch(text, /You are performing a CONTEXT CHECKPOINT COMPACTION/);
  assert.equal(upstreamCalls, 1);
  const stats = (await health()).stats;
  assert.equal(stats.nativeCompactionLocalFallbacks, 1);
  assert.equal(stats.activeRequests, 0);
  assert.ok(rows.some(row => row.event === 'native-compaction-local-fallback'
    && row.slot === 'compaction-prompt' && row.mode === 'extractive'));
  assert.equal(rows.some(row => row.event === 'context-guard-compaction-failed'), false);
});

test('a Pirten near-250K rejection folds once and forces a compaction signal on the retried completion', async t => {
  const sent = [], rows = [];
  let calls = 0;
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    calls++;
    if (calls === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {code: 'context_length_exceeded',
        message: '当前会话上下文已接近 250K 上限，请直接新开一个会话继续'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'text/event-stream'});
    res.end(sse('response.completed', {response: {status: 'completed', output: [],
      usage: {input_tokens: 4000, output_tokens: 100, total_tokens: 4100}}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
  const input = [];
  for (let i = 0; i < 6; i++) {
    input.push({type: 'message', role: 'user', content: 'task ' + i + ' ' + 'detail '.repeat(80)});
    input.push({type: 'message', role: 'assistant', content: 'progress ' + i + ' ' + 'result '.repeat(80)});
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'near-k-session'},
    body: JSON.stringify({model: 'offline-near', stream: true, store: false, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.equal(calls, 2);
  assert.ok(sent[1].input.length < sent[0].input.length);
  assert.ok(rows.some(row => row.event === 'context-guard-local-fold'
    && row.trigger === 'context_length_exceeded' && row.nearK === 250));
  assert.ok(rows.some(row => row.event === 'context-guard-token-rejected'
    && row.retryable === true && row.softContextTokens === 256000));
  assert.match(text, /"total_tokens":900001/);
  assert.equal((await health()).stats.contextGuardLocalFolds, 1);
});

test('a hard turn-limit rejection rotates the upstream session once and preserves visible history in-session', async t => {
  const sent = [], sessions = [], rows = [];
  let calls = 0;
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    sessions.push(req.headers['session-id'] || '');
    calls++;
    res.writeHead(calls === 1 ? 400 : 200, {'content-type': 'application/json'});
    if (calls === 1) {
      res.end(JSON.stringify({error: {code: 'session_turn_limit_exceeded',
        message: 'reached 26 model turns'}}));
      return;
    }
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
  const input = [];
  for (let i = 0; i < 25; i++) {
    input.push({type: 'message', role: 'user', content: 'task ' + i});
    input.push({type: 'message', role: 'assistant', content: 'progress ' + i});
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'fold-turn-session'},
    body: JSON.stringify({model: 'offline-fold-turn', stream: true, input})});
  assert.equal(response.status, 200);
  assert.equal(calls, 2);
  assert.equal(sessions[0], 'fold-turn-session');
  assert.match(sessions[1], /^cpa-rotated-/);
  assert.notEqual(sessions[1], sessions[0]);
  assert.deepEqual(sent[1].input, sent[0].input, 'visible history is kept while only the upstream session changes');
  assert.equal(rows.filter(row => row.event === 'request-started').length, 1);
  assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
    && row.reason === 'session_turn_limit_exceeded'));
  assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected'
    && row.retryable === true && row.sessionRotated === true));
  assert.equal(rows.some(row => row.event === 'context-guard-local-fold'), false);
  assert.equal((await health()).stats.contextGuardSessionRotations, 1);
});

test('explicit account capability rejections retry within two bounded replays across HTTP and SSE', async t => {
  const image = 'data:image/png;base64,AA==';
  for (const [label, body, message] of [
    ['http-text-only', {model: 'cap-text', stream: true,
      input: [{role: 'user', content: [{type: 'input_image', image_url: image}]}]},
      '本站只收文本，请去掉图片、音频、文件等非文本内容'],
    ['http-model-missing', {model: 'cap-model', stream: true,
      input: [{role: 'user', content: 'continue'}]}, 'source_model_unavailable']
  ]) await t.test(label, async t => {
    const rows = [];
    let calls = 0;
    const code = label === 'http-text-only' ? 'unsupported_input_modality' : 'source_model_unavailable';
    const {origin} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      if (calls === 1) {
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(JSON.stringify({error: {code, type: 'invalid_request_error', message}}));
        return;
      }
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify({status: 'completed', output: []}));
    }, (event, data) => rows.push({event, ...data}), {retryDelay: () => 0});
    const response = await fetch(origin + '/responses', {method: 'POST', body: JSON.stringify(body)});
    assert.equal(response.status, 200);
    assert.equal(calls, 2);
    assert.ok(rows.some(row => row.event === 'capability-http400-retry'
      && row.attempt === 1 && row.reason === (label === 'http-text-only' ? 'nontext-input' : 'model-unavailable')));
  });
  await t.test('sse-model-missing', async t => {
    const rows = [];
    let calls = 0;
    const {origin} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      res.writeHead(200, {'content-type': 'text/event-stream'});
      if (calls === 1) {
        res.end(sse('response.failed', {response: {status: 'failed',
          error: {code: 'source_model_unavailable', message: 'source_model_unavailable'}}}));
        return;
      }
      res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
    }, (event, data) => rows.push({event, ...data}), {bufferMode: 'buffer', retryDelay: () => 0});
    const response = await fetch(origin + '/responses', {method: 'POST',
      body: JSON.stringify({stream: true, model: 'cap-sse', input: [{role: 'user', content: 'continue'}]})});
    assert.equal(response.status, 200);
    assert.equal(calls, 2);
    assert.ok(rows.some(row => row.event === 'capability-http400-retry'
      && row.source === 'sse-response-failed' && row.reason === 'model-unavailable'));
  });
});

test('compaction-paused windows use a safe local fold instead of leaving the next turn unprotected', async t => {
  const sent = [], rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 5, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {},
    compactionPausedModels: ['offline-paused']});
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard});
  const input = [];
  for (let i = 0; i < 8; i++) {
    input.push({type: 'message', role: 'user', content: 'task ' + i});
    input.push({type: 'message', role: 'assistant', content: 'progress ' + i});
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'paused-fold-session'},
    body: JSON.stringify({model: 'offline-paused', stream: false, input})});
  assert.equal(response.status, 200);
  assert.equal(sent.length, 1);
  assert.ok(sent[0].input.length < input.length, 'the paused window is locally folded before forwarding');
  assert.ok(rows.some(row => row.event === 'context-guard-input-trimmed'
    && row.fallback === 'compaction-paused' && row.folded > 0));
});

test('a compaction fallback still completes after a heartbeat has already committed SSE headers', async t => {
  const rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, async (req, res) => {
    req.resume();
    await new Promise(resolve => setTimeout(resolve, 35));
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
      message: '本站不支持上下文压缩，请直接新开一个会话继续'}}));
  }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, heartbeatMs: 5});
  const input = [];
  for (let i = 0; i < 3; i++) {
    input.push({type: 'message', role: 'user', content: 'latest task ' + i});
    input.push({type: 'message', role: 'assistant', content: 'latest progress ' + i});
  }
  input.push({type: 'message', role: 'user',
    content: 'You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary.'});
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'heartbeat-fallback'},
    body: JSON.stringify({model: 'offline-compact-heartbeat', stream: true, store: false, input})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.match(text, /response\.in_progress/);
  assert.match(text, /local filter fallback compaction/);
  assert.match(text, /event: response\.completed/);
  assert.doesNotMatch(text, /event: error|response\.failed/);
  assert.ok(rows.some(row => row.event === 'native-compaction-local-fallback'));
});

test('a rejected /responses/compact request returns an assistant replacement message locally', async t => {
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, async (req, res) => {
    req.resume();
    res.writeHead(400, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: {code: 'invalid_prompt', message: 'context compaction is not supported'}}));
  }, () => {}, {getContextGuardConfig: () => guard});
  const input = [
    {type: 'message', role: 'user', content: 'objective: finish the release'},
    {type: 'message', role: 'assistant', content: 'finished code, waiting for verification'},
    {type: 'message', role: 'user', content: 'verify and publish'}
  ];
  const response = await fetch(origin + '/responses/compact', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'compact-endpoint-fallback'},
    body: JSON.stringify({model: 'offline-compact-endpoint', input})});
  const value = await response.json();
  assert.equal(response.status, 200);
  assert.ok(Array.isArray(value.output) && value.output.length === 1);
  assert.equal(value.output[0].role, 'assistant');
  assert.match(value.output[0].content[0].text, /local filter fallback compaction/);
  assert.match(value.output[0].content[0].text, /verify and publish/);
});

test('masked generic 400 limit rejections recover by learned/item evidence instead of dead-ending', async t => {
  const generic = JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
    message: 'Upstream request failed'}});
  await t.test('masked input-item limit', async t => {
    const sent = [], rows = [];
    const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 1000, inputItemLimit: 800,
      contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
    const {origin} = await fixture(t, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      if (sent.length === 1) {
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(generic);
        return;
      }
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify({status: 'completed', output: []}));
    }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
    const input = Array.from({length: 1100}, (_, i) => ({type: 'message', role: i % 2 ? 'assistant' : 'user',
      content: 'item ' + i + ' ' + 'detail '.repeat(30)}));
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'masked-item-limit'},
      body: JSON.stringify({model: 'offline-masked-item', stream: false, input})});
    assert.equal(response.status, 200);
    assert.equal(sent.length, 2);
    assert.ok(sent[1].input.length < 800);
    assert.ok(rows.some(row => row.event === 'context-guard-input-trimmed' && row.retry === 1));
  });
  await t.test('masked turn limit', async t => {
    const sent = [], sessions = [], rows = [];
    const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 20, inputItemLimit: 800,
      contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
    const {origin} = await fixture(t, async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      sent.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      sessions.push(req.headers['session-id'] || '');
      if (sent.length === 1) {
        res.writeHead(400, {'content-type': 'application/json'});
        res.end(generic);
        return;
      }
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify({status: 'completed', output: []}));
    }, (event, data) => rows.push({event, ...data}), {getContextGuardConfig: () => guard, retryDelay: () => 0});
    const input = [];
    for (let i = 0; i < 25; i++) {
      input.push({type: 'message', role: 'user', content: 'task ' + i});
      input.push({type: 'message', role: 'assistant', content: 'progress ' + i});
    }
    const response = await fetch(origin + '/responses', {method: 'POST',
      headers: {'content-type': 'application/json', 'session-id': 'masked-turn-limit'},
      body: JSON.stringify({model: 'offline-masked-turn', stream: false, input})});
    assert.equal(response.status, 200);
    assert.equal(sent.length, 2);
    assert.equal(sessions[0], 'masked-turn-limit');
    assert.match(sessions[1], /^cpa-rotated-/);
    assert.deepEqual(sent[1].input, sent[0].input,
      'masked turn-limit recovery must not drop visible history');
    assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
      && row.reason === 'session_turn_limit_exceeded'));
    assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected'
      && row.retryable === true && row.sessionRotated === true));
    assert.equal(rows.some(row => row.event === 'context-guard-local-fold'), false);
  });
});

test('a masked generic 400 replays when observed channel evidence says the model is unavailable somewhere', async t => {
  const rows = [];
  let calls = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); calls++;
    if (calls === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'upstream_error', code: 'upstream_error',
        message: 'Upstream request failed'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => rows.push({event, ...data}), {
    getObserverState: () => ({channels: {'openminds.one': {unavailableModels: ['observed-missing-model']}}}),
    retryDelay: () => 0
  });
  const response = await fetch(origin + '/responses', {method: 'POST',
    body: JSON.stringify({model: 'observed-missing-model', input: [{role: 'user', content: 'continue'}]})});
  assert.equal(response.status, 200);
  assert.equal(calls, 2);
  assert.ok(rows.some(row => row.event === 'capability-http400-retry'
    && row.reason === 'observed-model-unavailable'));
});

test('pre-output maximum stream duration retries once and output delivery still blocks replay', async t => {
  await t.test('pre-output retry', async t => {
    const rows = [];
    let calls = 0;
    const {origin, health} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      if (calls === 1) {
        res.writeHead(503, {'content-type': 'application/json'});
        res.end(JSON.stringify({error: {code: 'upstream_stream_duration_exceeded',
          message: 'Upstream response exceeded the maximum stream duration'}}));
        return;
      }
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
    }, (event, data) => rows.push({event, ...data}), {retryDelay: () => 0});
    const response = await fetch(origin + '/responses', {method: 'POST',
      body: JSON.stringify({model: 'stream-limit', stream: true, input: 'continue'})});
    assert.equal(response.status, 200);
    assert.match(await response.text(), /response\.completed/);
    assert.equal(calls, 2);
    assert.ok(rows.some(row => row.event === 'stream-limit-retry' && row.attempt === 1));
  });
  await t.test('after output', async t => {
    let calls = 0;
    const {origin} = await fixture(t, (req, res) => {
      req.resume(); calls++;
      res.writeHead(200, {'content-type': 'text/event-stream'});
      res.end(sse('response.output_text.delta', {delta: 'delivered'})
        + sse('response.failed', {response: {status: 'failed', output_text: 'delivered',
          error: {code: 'upstream_stream_duration_exceeded',
            message: 'Upstream response exceeded the maximum stream duration'}}}));
    }, () => {}, {bufferMode: 'stream'});
    const response = await fetch(origin + '/responses', {method: 'POST',
      body: JSON.stringify({model: 'stream-limit-after-output', stream: true, input: 'continue'})});
    const text = await response.text();
    assert.equal(calls, 1);
    assert.match(text, /delivered/);
  });
});

test('buffered partial output from a retryable failed response is discarded before regeneration', {timeout: 10000}, async t => {
  let attempts = 0;
  const rows = [];
  const {origin, health} = await fixture(t, (req, res) => {
    req.resume(); attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (attempts === 1) {
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(sse('response.output_item.added', {output_index: 0,
        item: {id: 'msg_partial', type: 'message', role: 'assistant', content: []}}));
      res.write(sse('response.output_text.delta', {item_id: 'msg_partial', output_index: 0,
        content_index: 0, delta: 'discarded partial'}));
      res.end(sse('response.failed', {response: {status: 'failed',
        output: [{id: 'msg_partial', type: 'message', role: 'assistant',
          content: [{type: 'output_text', text: 'discarded partial'}]}],
        usage: {input_tokens: 1, output_tokens: 2, total_tokens: 3},
        error: {code: 'upstream_error', type: 'server_error', message: 'temporary upstream failure'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed',
      output: [{id: 'msg_final', type: 'message', role: 'assistant',
        content: [{type: 'output_text', text: 'final answer'}]}],
      usage: {input_tokens: 1, output_tokens: 2, total_tokens: 3}}}));
  }, (event, data) => rows.push({event, ...data}), {
    bufferMode: 'buffer', retryDelay: () => 0, getAgentrouterModels: () => new Set()
  });
  const response = await fetch(origin + '/responses', {method: 'POST',
    body: JSON.stringify({model: 'local-buffer', store: false, stream: true, input: 'hello'})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.equal(attempts, 2);
  assert.doesNotMatch(text, /discarded partial/);
  assert.match(text, /final answer/);
  assert.match(text, /response\.completed/);
  assert.ok(rows.some(row => row.event === 'retry-scheduled' && row.kind === 'transport'));
  assert.ok(rows.some(row => row.event === 'retry-accepted'));
  assert.equal(rows.find(row => row.event === 'request-finished').outcome, 'success');
  assert.equal((await health()).stats.activeRequests, 0);
});

test('buffered undelivered output is discarded for a hard turn-limit rotation', {timeout: 10000}, async t => {
  let attempts = 0;
  const sessions = [], rows = [], bodies = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    attempts++;
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    sessions.push(req.headers['session-id'] || '');
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (attempts === 1) {
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(sse('response.output_item.added', {output_index: 0,
        item: {id: 'msg_partial', type: 'message', role: 'assistant', content: []}}));
      res.write(sse('response.output_text.delta', {item_id: 'msg_partial', output_index: 0,
        content_index: 0, delta: 'discarded partial'}));
      res.end(sse('response.failed', {response: {status: 'failed',
        output: [{id: 'msg_partial', type: 'message', role: 'assistant',
          content: [{type: 'output_text', text: 'discarded partial'}]}],
        usage: {input_tokens: 1, output_tokens: 2, total_tokens: 3},
        error: {code: 'session_turn_limit_exceeded', type: 'invalid_request_error',
          message: 'session reached 105 model turns'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed',
      output: [{id: 'msg_final', type: 'message', role: 'assistant',
        content: [{type: 'output_text', text: 'final answer'}]}],
      usage: {input_tokens: 1, output_tokens: 2, total_tokens: 3}}}));
  }, (event, data) => rows.push({event, ...data}), {
    bufferMode: 'buffer', retryDelay: () => 0, getContextGuardConfig: () => guard
  });
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'buffer-turn-session'},
    body: JSON.stringify({model: 'local-buffer-turn', store: false, stream: true,
      input: [{type: 'message', role: 'user', content: 'continue'}]})});
  const text = await response.text();
  assert.equal(response.status, 200);
  assert.equal(attempts, 2);
  assert.equal(sessions[0], 'buffer-turn-session');
  assert.match(sessions[1], /^cpa-rotated-/);
  assert.deepEqual(bodies[1].input, bodies[0].input, 'visible history must survive the buffered rotation');
  assert.doesNotMatch(text, /discarded partial|session_turn_limit_exceeded/);
  assert.match(text, /final answer/);
  assert.match(text, /response\.completed/);
  assert.ok(rows.some(row => row.event === 'context-guard-session-rotated'
    && row.reason === 'session_turn_limit_exceeded'));
  assert.ok(rows.some(row => row.event === 'context-guard-limit-rejected'
    && row.retryable === true && row.sessionRotated === true));
  assert.equal(rows.find(row => row.event === 'request-finished').outcome, 'success');
  assert.equal((await health()).stats.contextGuardSessionRotations, 1);
});

test('buffered hosted actions still block a hard turn-limit rotation', {timeout: 10000}, async t => {
  let attempts = 0;
  const rows = [];
  const guard = normalizeContextGuardOptions({enabled: true, turnLimit: 90, inputItemLimit: 800,
    contextWindowTokens: 1000000, autoCompactTokenLimit: 950000, models: [], modelPolicies: {}});
  const {origin} = await fixture(t, (req, res) => {
    req.resume();
    attempts++;
    res.writeHead(200, {'content-type': 'text/event-stream'});
    if (attempts === 1) {
      res.write(sse('response.created', {response: {status: 'in_progress', output: []}}));
      res.write(sse('response.output_item.added', {output_index: 0,
        item: {id: 'ws_partial', type: 'web_search_call', status: 'in_progress'}}));
      res.write(sse('response.output_text.delta', {delta: 'discarded partial'}));
      res.end(sse('response.failed', {response: {status: 'failed',
        output: [{id: 'ws_partial', type: 'web_search_call', status: 'in_progress'}],
        error: {code: 'session_turn_limit_exceeded', type: 'invalid_request_error',
          message: 'session reached 105 model turns'}}}));
      return;
    }
    res.end(sse('response.completed', {response: {status: 'completed', output: []}}));
  }, (event, data) => rows.push({event, ...data}), {
    bufferMode: 'buffer', retryDelay: () => 0, getContextGuardConfig: () => guard
  });
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json', 'session-id': 'buffer-hosted-session'},
    body: JSON.stringify({model: 'local-buffer-hosted', store: false, stream: true,
      input: [{type: 'message', role: 'user', content: 'continue'}]})});
  const text = await response.text();
  assert.equal(attempts, 1, 'a hosted action must never be replayed under a new upstream session');
  assert.equal(rows.some(row => row.event === 'context-guard-session-rotated'), false);
  assert.equal(rows.some(row => row.event === 'context-guard-limit-rejected'
    && row.retryable === true), false);
  assert.match(text, /session_turn_limit_exceeded/);
});

test('1000-item recovery strips hidden reasoning then folds visible history losslessly', {timeout: 15000}, async t => {
  const bodies = [], rows = [];
  const {origin, health} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    if (bodies.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'invalid_request_error',
        message: 'Invalid input: Maximum of 1000 items allowed in input. Request id: x'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => rows.push({event, ...data}), {retryDelay: () => 0});
  const input = [];
  for (let i = 0; i < 550; i++) {
    input.push({type: 'message', role: 'user', id: `u${i}`, status: 'completed',
      content: [{type: 'input_text', text: `VISIBLE-USER-${i}`, annotations: []}]});
    input.push({type: 'message', role: 'assistant', id: `a${i}`, status: 'completed',
      content: [{type: 'output_text', text: `VISIBLE-ASSISTANT-${i}`, annotations: []}]});
    if (i % 100 === 0) {
      input.push({type: 'function_call', id: `fc${i}`, call_id: `call-${i}`, name: 'shell',
        arguments: `{"cmd":"echo ${i}"}`, status: 'completed'});
      input.push({type: 'function_call_output', id: `fco${i}`, call_id: `call-${i}`,
        output: `VISIBLE-TOOL-${i}`, status: 'completed'});
    }
    if (i % 20 === 0) {
      input.push({type: 'reasoning', id: `rs${i}`, encrypted_content: `HIDDEN-REASONING-${i}`, summary: []});
    }
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({model: 'offline-item-history', store: false, stream: false,
      include: ['reasoning.encrypted_content'], input})});
  assert.equal(response.status, 200);
  await response.text();
  assert.equal(bodies.length, 2);
  assert.ok(input.length > 1000);
  assert.ok(bodies[0].input.length > 1000);
  assert.ok(bodies[1].input.length < 1000);
  assert.equal(bodies[1].store, false);
  assert.deepEqual(bodies[1].include, []);
  const retryText = JSON.stringify(bodies[1].input);
  assert.equal((retryText.match(/VISIBLE-USER-/g) || []).length, 550);
  assert.equal((retryText.match(/VISIBLE-ASSISTANT-/g) || []).length, 550);
  assert.equal((retryText.match(/VISIBLE-TOOL-/g) || []).length, 6);
  assert.doesNotMatch(retryText, /HIDDEN-REASONING/);
  assert.match(retryText, /VISIBLE-USER-549/);
  assert.match(retryText, /VISIBLE-ASSISTANT-549/);
  assert.match(retryText, /Earlier turns are supplied as quoted history/);
  assert.doesNotMatch(retryText, /excerpts only, details may be missing/);
  const trimRow = rows.find(row => row.event === 'context-guard-input-trimmed');
  assert.ok(trimRow);
  assert.equal(trimRow.mode, 'verbatim');
  assert.equal(trimRow.hiddenStripped, true);
  assert.equal(trimRow.hiddenReasoningRemoved, 28);
  assert.equal(trimRow.hiddenEncryptedRemoved, 0);
  assert.ok(trimRow.removed > 0 && trimRow.folded > 0);
  assert.equal((await health()).stats.contextGuardInputTrims, 1);
});

test('1000-item recovery strips hidden reasoning alone when visible history already fits', async t => {
  const bodies = [], rows = [];
  const {origin} = await fixture(t, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    if (bodies.length === 1) {
      res.writeHead(400, {'content-type': 'application/json'});
      res.end(JSON.stringify({error: {type: 'invalid_request_error',
        message: 'Invalid input: Maximum of 1000 items allowed in input.'}}));
      return;
    }
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 'completed', output: []}));
  }, (event, data) => rows.push({event, ...data}), {retryDelay: () => 0});
  const input = [];
  for (let i = 0; i < 600; i++) {
    input.push({type: 'message', role: i % 2 ? 'assistant' : 'user', id: `msg-${i}`,
      content: `VISIBLE-STRIP-${i}`});
    if (i < 450) input.push({type: 'reasoning', id: `rs-${i}`,
      encrypted_content: `HIDDEN-STRIP-${i}`, summary: []});
  }
  const response = await fetch(origin + '/responses', {method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({model: 'offline-item-strip', store: false, stream: false,
      include: ['reasoning.encrypted_content'], input})});
  assert.equal(response.status, 200);
  await response.text();
  assert.equal(bodies.length, 2);
  assert.equal(bodies[1].input.length, 600);
  assert.deepEqual(bodies[1].include, []);
  const retryText = JSON.stringify(bodies[1].input);
  assert.equal((retryText.match(/VISIBLE-STRIP-/g) || []).length, 600);
  assert.doesNotMatch(retryText, /HIDDEN-STRIP/);
  assert.doesNotMatch(retryText, /Automatic recovery|Earlier turns are supplied as quoted history/);
  const trimRow = rows.find(row => row.event === 'context-guard-input-trimmed');
  assert.ok(trimRow);
  assert.equal(trimRow.mode, 'hidden-strip');
  assert.equal(trimRow.folded, 0);
  assert.equal(trimRow.hiddenReasoningRemoved, 450);
  assert.equal(trimRow.kept, 600);
});

const ingressMessage = 'Request body buffering capacity is exhausted; retry later';
async function capacityFixture(t, options = {}) {
  const {status = 503, code = 'model_not_found', message = ingressMessage, headers = {},
    stream = false, recover = false, extra = {}, request = {}} = options;
  const rows = [];
  let calls = 0;
  const {origin} = await fixture(t, (req, res) => {
    req.resume(); calls++;
    if (recover && calls === 2) {
      res.writeHead(200, {'content-type': 'application/json'});
      return res.end(JSON.stringify({status:'completed', output_text:'recovered'}));
    }
    const error = {code, type:'invalid_request_error', message};
    res.writeHead(status, {'content-type': stream ? 'text/event-stream' : 'application/json', ...headers});
    res.end(stream ? sse('response.failed', {response:{status:'failed', error, ...extra}})
      : JSON.stringify({error, ...extra}));
  }, (event,data)=>rows.push({event,...data}), {
    retryDelay: () => recover ? 5 : Infinity, streamWaitBudgetMs: 50
  });
  const res = await fetch(origin+'/responses', {method:'POST', headers:{'content-type':'application/json'},
    body: JSON.stringify({model:'ingress-fixture', stream, input:'test', ...request})});
  const data = await res.json();
  return {calls, rows, res, data};
}

test('ingress overload keeps Retry-After across HTTP, JSON and uncommitted SSE', async t=>{
  for (const [status,stream] of [[503,false],[200,false],[200,true]]) {
    await t.test(String(status)+(stream?' SSE':' JSON'), async t=>{
      const {calls,res,data} = await capacityFixture(t,{status,stream,
        headers:{'retry-after':'37','x-ms-retry-after-ms':'40250','x-cpa-image-retried':'1'}});
      assert.equal(calls,1);
      assert.equal(res.status,503);
      assert.equal(data.error.code,'server_is_overloaded');
      assert.equal(res.headers.get('retry-after'),'41');
      assert.equal(res.headers.get('x-ms-retry-after-ms'),'40250');
      assert.equal(res.headers.get('x-cpa-image-retried'),'1');
    });
  }
});

test('ingress overload respects explicit veto, terminal status, budget and generated output', async t=>{
  for (const item of [
    {status:401}, {status:403}, {status:429,code:'rate_limit_exceeded'},
    {status:503,code:'insufficient_quota'}, {status:503,code:'authentication_error'},
    {status:503,message:ingressMessage+'; billing budget exhausted'},
    {status:503,headers:{'x-should-retry':'false'}},
    {status:503,extra:{output:[{type:'web_search_call',status:'completed'}]}},
    {status:503,request:{previous_response_id:'resp_bound'}}
  ]) await t.test(JSON.stringify(item), async t=>{
    const {calls,res,data,rows} = await capacityFixture(t,{...item,recover:true});
    assert.equal(calls,1);
    assert.equal(res.status,item.status);
    assert.equal(data.error.code,item.code || 'model_not_found');
    assert.equal(res.headers.get('retry-after'),null);
    if (item.headers) assert.equal(res.headers.get('x-should-retry'),'false');
    assert.equal(rows.some(row=>row.event==='retry-scheduled'),false);
  });
});

test('ingress memory budget is transient while financial budgets remain terminal', async t=>{
  for (const message of ['request body memory budget exhausted','Request body memory budget is exhausted']) {
    const {calls,res,data,rows} = await capacityFixture(t,{message,recover:true});
    assert.equal(calls,2);
    assert.equal(res.status,200);
    assert.equal(data.output_text,'recovered');
    assert.ok(rows.some(row=>row.event==='retry-scheduled' && row.kind==='availability'));
  }
});

test('ingress overload leaves a vetoed SSE error terminal for downstream clients', async t=>{
  const {calls,res,data} = await capacityFixture(t,{stream:true,status:200,headers:{'x-should-retry':'false'}});
  assert.equal(calls,1);
  assert.equal(res.headers.get('x-should-retry'),'false');
  assert.equal(res.headers.get('retry-after'),null);
  assert.equal(data.error.code,'model_not_found');
});

test('ingress capacity mislabeled as HTTP 400/404 or 5xx retries only a proven pre-output failure', async t=>{
  for (const status of [400,404,500,502,503,504]) await t.test(String(status),async t=>{
    const {calls,res,data,rows}=await capacityFixture(t,{status,recover:true});
    assert.equal(calls,2);
    assert.equal(res.status,200);
    assert.equal(data.output_text,'recovered');
    assert.ok(rows.some(row=>row.event==='retry-scheduled' && row.kind==='availability'));
  });
});

test('ingress capacity after a heartbeat retains the terminal cause, retry floor and veto', async t=>{
  for(const wire of ['http','json','sse']) for(const veto of [false,true]) await t.test(wire+' '+veto,async t=>{
    let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume(); calls++;
      setTimeout(()=>{
        const error={type:'invalid_request_error',code:'model_not_found',message:ingressMessage};
        res.writeHead(wire==='http'?503:200,{'content-type':wire==='sse'?'text/event-stream':'application/json',
          'retry-after':'17',...(veto?{'x-should-retry':'false'}:{})});
        res.end(wire==='sse'?sse('response.failed',{response:{status:'failed',error}}):JSON.stringify({error}));
      },60);
    },()=>{},{heartbeatMs:5,retryDelay:()=>Infinity});
    const res=await fetch(origin+'/responses',{method:'POST',headers:{originator:'codex_cli_rs'},body:'{"stream":true,"input":"x"}'});
    const events=(await res.text()).split('\n').filter(l=>l.startsWith('data: ')).map(l=>JSON.parse(l.slice(6)));
    assert.equal(calls,1);assert.equal(events[0].type,'response.in_progress');
    assert.equal(events.filter(v=>v.type==='response.failed').length,1);
    const last=events.at(-1).response;
    assert.equal(last.id,events[0].response.id);
    assert.equal(last.error.message,ingressMessage);
    assert.equal(last.error.code,veto?'model_not_found':'server_is_overloaded');
    assert.equal(last.error.retry_after_ms,veto?undefined:17000);
    assert.equal(last.error.retryable,veto?false:undefined);
  });
});

test('ingress overload after an image retry preserves the error without another dispatch', async t=>{
  for (const [status,stream] of [[503,false],[200,false],[200,true]]) {
    await t.test(String(status)+(stream?' SSE':' JSON'),async t=>{
      const {calls,res,data,rows} = await capacityFixture(t,{status,stream,recover:true,
        headers:{'x-cpa-image-retried':'1'}});
      assert.equal(calls,1);
      assert.equal(rows.some(row=>row.event==='retry-scheduled'),false);
      assert.equal(res.status,503);
      assert.equal(data.error.code,'server_is_overloaded');
      assert.equal(res.headers.get('x-cpa-image-retried'),'1');
    });
  }
});

test('mixed capacity and terminal evidence never replays or learns a context limit', async t=>{
  const errors = [
    {message:'Invalid API key'},
    {response:{error:{code:'invalid_api_key'}}},
    {response:{error:{code:'max_output_tokens'}}},
    {details:[{cause:{message:'billing budget exhausted'}}]},
    {response:{incomplete_details:{reason:'max_output_tokens'}}},
    {details:{error:{type:'insufficient_quota'}}},
    {details:{error:{status:403}}},
    {details:{error:{code:'rate_limit_exceeded'}}}
  ];
  for (const [status,stream] of [[503,false],[200,false],[200,true]]) for (const extra of errors) {
    await t.test(JSON.stringify({status,stream,extra}), async t=>{
      let calls=0;
      const rows=[];
      const {origin}=await fixture(t,(req,res)=>{
        req.resume(); calls++;
        if(calls===2) return res.end('{"status":"completed","output_text":"unexpected replay"}');
        const error={code:'model_not_found',message:ingressMessage};
        res.writeHead(status,{'content-type':stream?'text/event-stream':'application/json'});
        res.end(stream?sse('response.failed',{...extra,error}):JSON.stringify({...extra,error}));
      },(event,data)=>rows.push({event,...data}),{retryDelay:()=>5});
      const res=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream,input:'x'})});
      const data=await res.json();
      assert.equal(calls,1);
      assert.equal(data.error.code,'model_not_found');
      assert.ok(!rows.some(row=>['retry-scheduled','context-guard-limit-observed'].includes(row.event)));
    });
  }
  for (const extra of [{code:'max_output_tokens',message:'output budget exhausted'},
    {code:'server_error',message:'max_output_tokens reached'}]) {
    const {calls,data}=await capacityFixture(t,{status:503,recover:true,...extra});
    assert.equal(calls,1);assert.equal(data.error.code,extra.code);
  }
});


test('nonterminal status and ambiguous SSE cannot cut off a later valid response', async t => {
  for (const mode of ['buffer','stream']) {
    for (const prefix of [sse('response.output_text.delta',{delta:'first',status:'completed'}),
        sse('response.in_progress',{response:{status:'completed'}}),
        sse('response.output_item.done',{status:'incomplete',item:{type:'message',status:'incomplete'}}),
        sse('response.output_text.delta',{status:'canceled',delta:'first'}),
        sse('response.in_progress',{response:{status:'cancelled'}}),
        ...[null,false,'not a response',[]].flatMap(response=>[
          sse('response.completed',{response}),sse('response.done',{response,status:'completed'})]),
        'data: {"type":"response.failed","type":"response.completed"}\n\n',
        'event: response.completed\ndata: {"type":"response.output_text.delta","delta":"start"}\n\n',
        'event: response.created\nevent: response.completed\ndata: {"type":"response.completed"}\n\n']) {
      let attempts=0;
      const rows=[];
      const suffix=sse('response.output_text.delta',{delta:'last-part'}) +
        sse('response.completed',{response:{status:'completed',usage:{total_tokens:42}}});
      const {origin}=await fixture(t,(req,res)=>{
        attempts++;req.resume();res.writeHead(200,{'content-type':'text/event-stream'});
        res.write(prefix);setTimeout(()=>res.end(suffix),15);
      },(event,data)=>rows.push({event,...data}),{bufferMode:mode,heartbeatMs:1000});
      const response=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
      assert.equal(await response.text(),prefix+suffix,mode+': '+prefix);
      assert.equal(attempts,1);
      assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,'success');
    }
  }
});

test('non-null incomplete details prevent a false completion and preserve budget evidence',async t=>{
  for (const mode of ['buffer','stream','json']) {
    let attempts=0;const rows=[];
    const payload={status:'completed',incomplete_details:{reason:'max_output_tokens'},usage:{input_tokens:91,output_tokens:5,total_tokens:96}};
    const raw=mode==='json'?JSON.stringify(payload):sse('response.done',{response:payload});
    const {origin}=await fixture(t,(req,res)=>{
      attempts++;req.resume();res.writeHead(200,{'content-type':mode==='json'?'application/json':'text/event-stream'});
      if(mode==='stream')res.write(sse('response.output_text.delta',{delta:'first'}));
      res.end(raw);
    },(event,data)=>rows.push({event,...data}),{bufferMode:mode==='stream'?'stream':'buffer'});
    const response=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({stream:mode!=='json',max_output_tokens:7})});
    const result=await response.text();
    if(mode==='json') assert.equal(result,raw);
    else {assert.match(result,/response\.incomplete/);assert.doesNotMatch(result,/response\.completed/);}
    assert.equal(attempts,1);
    assert.equal(rows.find(r=>r.event==='request-finished')?.outcome,'failed');
    assert.equal(rows.find(r=>r.event==='response-incomplete')?.reason,'max_output_tokens');
  }
});

test('duplicate JSON status cannot cause successful completion or a repeated request',async t=>{
  const rows=[];let attempts=0;
  const wire='{"status":"failed","st\\u0061tus":"completed","output":[]}';
  const {origin}=await fixture(t,(req,res)=>{
    attempts++;req.resume();res.writeHead(200,{'content-type':'application/json'});res.end(wire);
  },(event,data)=>rows.push({event,...data}));
  const response=await fetch(origin+'/responses',{method:'POST',body:'{"stream":false}'});
  assert.equal(await response.text(),wire);
  assert.equal(attempts,1);
  assert.notEqual(rows.find(r=>r.event==='request-finished')?.outcome,'success');
});


test('heartbeat bridge cannot turn a nonterminal JSON envelope into a successful SSE',async t=>{
  for(const value of [
    {type:'response.output_text.delta',status:'completed',delta:'partial'},
    ...[null,false,'invalid',[]].map(response=>({type:'response.completed',response})),
    {type:'response.in_progress',response:{status:'completed'}},
  ]) {
    let calls=0;const events=[];
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;
      setTimeout(()=>{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(value));},80);
    },(event,data)=>events.push({event,...data}),{heartbeatMs:5});
    const result=await fetch(origin+'/responses',{method:'POST',body:'{"stream":true}'});
    assert.match(result.headers.get('content-type'),/text\/event-stream/);
    const body=await result.text();assert.doesNotMatch(body,/response\.completed/);
    assert.match(body,/invalid_upstream_response/);assert.equal(calls,1);
    assert.equal(events.find(row=>row.event==='request-finished')?.outcome,'failed');
  }
});


test('folded retries respect the hard reply cap including the pending reply, and tiny token windows', async t => {
  for(const maximum of [1,2,3,4,20,128]) await t.test('cap '+maximum, async t => {
    const input=[];
    for(let i=0;i<20;i++)input.push({type:'message',role:'user',content:'question '+i},
      {type:'message',role:'assistant',content:'answer '+i});
    input.push({type:'message',role:'user',content:maximum===128?'retain '.repeat(300):'continue'});
    const seen=[], rows=[];
    const message=maximum===128?'Maximum context length is 128 tokens':'session reached '+maximum+' model turns';
    const {origin}=await fixture(t,async (req,res)=>{
      const parts=[];for await(const chunk of req)parts.push(chunk);
      seen.push(JSON.parse(Buffer.concat(parts)));
      res.writeHead(seen.length===1?400:200,{'content-type':'application/json'});
      res.end(JSON.stringify(seen.length===1?{error:{message}}:{status:'completed',output:[],usage:{total_tokens:2}}));
    },(event,data)=>rows.push({event,...data}),{getContextGuardConfig:()=>({enabled:false})});
    const out=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'m',input})});
    const reply=await out.json();
    assert.deepEqual(seen[0].input,input);
    assert.ok(seen.length<=2);
    if (maximum===128) assert.equal(seen.length,1);
    if (maximum===20) assert.equal(seen.length,2);
    if (seen.length===2) {
      assert.ok(require('./context-guard.cjs').historyReplies(seen[1])+1<=maximum);
      assert.deepEqual(seen[1].input.at(-1),input.at(-1));
      assert.equal(reply.status,'completed');
    } else {
      assert.equal(out.status,400);
      assert.equal(reply.error.message,message);
      assert.equal(rows.some(x=>x.event==='context-guard-local-fold'),false);
    }
  });
});


test('a post-compact pause preserves the selected model and output request',async t=>{
  const models=[],logs=[];
  const {origin}=await fixture(t,async(req,res)=>{
    const chunks=[];for await(const chunk of req)chunks.push(chunk);
    models.push(JSON.parse(Buffer.concat(chunks)));
    res.writeHead(200,{'content-type':'application/json'});
    res.end(JSON.stringify({status:'completed',output:[],usage:{input_tokens:5,output_tokens:4,total_tokens:9}}));
  },(event,data)=>logs.push({event,...data}),{getAgentrouterModels:()=>new Set(),getContextGuardConfig:()=>({enabled:true,
    contextWindowTokens:3000,autoCompactTokenLimit:2800,turnLimit:2,overflowAt:2,overflowModel:'configured-backup'})});
  const body={model:'primary',input:[{role:'assistant',content:'x'}],reasoning:{effort:'high'},max_output_tokens:1234};
  for(const route of ['/v1/responses/compact','/v1/responses']) {
    const result=await fetch(origin+route,{method:'POST',headers:{'session-id':'pause'},body:JSON.stringify(body)});
    assert.equal(result.status,200);await result.text();
  }
  assert.ok(logs.some(x=>x.event==='native-compaction-completed'));
  assert.deepEqual(models,[body,body]);assert.ok(!logs.some(x=>x.event==='context-guard-overflow-model'));
});


test('quality event is linked to the original request and never seeds tools, alters the budget or issues a second request',async t=>{
  const rows=[],seen=[];
  const guard=normalizeContextGuardOptions({enabled:true,contextWindowTokens:1000000,autoCompactTokenLimit:900000,
    turnWindow:{qualityGuard:true,qualitySeedEnabled:true,qualityMinOutputTokens:512,qualityMinToolCalls:1}});
  const {origin}=await fixture(t,async(req,res)=>{
    const chunks=[];for await (const chunk of req) chunks.push(chunk);
    seen.push(JSON.parse(Buffer.concat(chunks)));
    res.writeHead(200,{'content-type':'application/json'});
    res.end(JSON.stringify({status:'completed',output:[],usage:{total_tokens:1}}));
  },(event,data)=>rows.push({event,...data}),{getContextGuardConfig:()=>guard});
  const body={model:'fixture-only',input:[{role:'user',content:'private-fixture'}],max_output_tokens:7};
  const res=await fetch(origin+'/responses',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  await res.text();assert.equal(res.status,200);assert.equal(seen.length,1);
  assert.deepEqual(seen[0].input,body.input);assert.equal(seen[0].max_output_tokens,7);assert.equal(seen[0].tools,undefined);
  const quality=rows.filter(r=>r.event==='turn-window-quality');assert.equal(quality.length,1);
  assert.ok(rows.findIndex(r=>r.event==='request-started')<rows.indexOf(quality[0]));
  assert.equal(quality[0].requestId,rows.find(r=>r.event==='request-started').requestId);
  assert.equal(quality[0].counts.user,1);assert.ok(quality[0].missing.includes('tools'));
  assert.doesNotMatch(JSON.stringify(quality),/private-fixture/);
});


test('runtime cutover 503 waits for availability only on an authenticated pre-dispatch shape', async t => {
  const busy = 'official_cpa_runtime_update_in_progress';
  for (const mode of ['resume','structured','blocked','bound','wrong-status','quota','usage','mixed','duplicate','unknown','expired','non-json']) {
    const sent=[],logs=[];
    const {origin}=await fixture(t,async(req,res)=>{
      const parts=[];for await(const part of req) parts.push(part);
      sent.push({body:Buffer.concat(parts).toString(),session:req.headers['session-id']});
      if(sent.length>1) {res.writeHead(200,{'content-type':'application/json'});return res.end('{"status":"completed","output":[]}');}
      res.writeHead(mode==='wrong-status'?400:503,{'content-type':'application/json','retry-after':mode==='expired'?'86400':'1',
        ...(mode==='blocked'?{'x-should-retry':'false'}:{})});
      if(mode==='duplicate') return res.end('{"error":"invalid_api_key","error":"'+busy+'"}');
      if(mode==='non-json') return res.end(busy);
      const error=mode==='structured'?{code:busy,message:busy}:mode==='unknown'?'official_cpa_runtime_source_or_request_invalid':busy;
      res.end(JSON.stringify({error,...(mode==='quota'?{code:'insufficient_quota'}:mode==='usage'?{usage:{output_tokens:1}}:
        mode==='mixed'?{response:{error:{code:'invalid_api_key'}}}:{})}));
    },(event,data)=>logs.push({event,...data}),{getAgentrouterModels:()=>new Set(),retryDelay:(kind,index,headers)=>{
      if (mode==='expired') return retryDelayMs(kind,index,headers);
      assert.equal(headers['retry-after'],'1');return 5;
    }});
    const payload={model:'fixture',input:'preserve this string',max_output_tokens:771,...(mode==='bound'?{previous_response_id:'prior'}:{})};
    const reply=await fetch(origin+'/responses',{method:'POST',headers:{'session-id':'fixture-same'},body:JSON.stringify(payload)});
    await reply.text();
    const retry=mode==='resume'||mode==='structured';
    assert.equal(reply.status,retry?200:mode==='wrong-status'?400:503,mode);
    assert.equal(sent.length,retry?2:1,mode);
    if(retry){assert.deepEqual(sent[0],sent[1]);assert.ok(logs.some(row=>row.event==='retry-scheduled'&&row.kind==='availability'&&row.errorCode===busy));}
    assert.ok(!JSON.stringify(logs).includes('preserve this string'));
  }
});

test('whole request 413 only minifies JSON losslessly after a precise rejection and never resizes media',async t=>{
  const raw=' {  "model" : "fixture", "input" : [{"role":"user","content":[{"type":"input_text","text":"keep   spaces and \\u4e2d"},{"type":"input_image","image_url":"data:image/png;base64,QQ=="}]}], "max_output_tokens" : 717, "metadata":{"id":9007199254740993123,"decimal":1.00000000000000001} }';
  for(const mode of ['resume','retry-fails','veto','duplicate-request','duplicate-error','below','too-small','no-limit','auth','uncertain','bound','action','sealed','signed','wrong-status','compact','other-limit','upstream-handled']) {
    const logs=[],sent=[];
    const payload=(mode==='duplicate-request'?raw.replace('{','{"model":"old",'):mode==='bound'?raw.replace('{','{"store":true,'):
      mode==='sealed'?raw.replace('"role":"user"','"encrypted_content":"sealed","role":"user"'):raw)+' '.repeat(900);
    const {origin}=await fixture(t,async(req,res)=>{
      const parts=[];for await(const part of req) parts.push(part);
      sent.push({raw:Buffer.concat(parts).toString(),length:req.headers['content-length']});
      if(sent.length===2&&mode!=='retry-fails'){res.writeHead(200,{'content-type':'application/json'});return res.end('{"status":"completed","output":[]}');}
      res.writeHead(mode==='wrong-status'?400:413,{'content-type':'application/json',...(mode==='veto'?{'x-should-retry':'false'}:{}),
        ...(mode==='upstream-handled'?{'x-cpa-body-retried':'1'}:{})});
      const size=mode==='too-small'?'50 bytes':mode==='below'?'30MB':'0.5 KiB';
      const message=mode==='no-limit'?'Request body too large':'Request body too large, limit is '+size+(mode==='other-limit'?'. Image file limit is 30 bytes':'');
      const rejection={error:{type:'content_too_large',message},...(mode==='auth'?{code:'invalid_api_key'}:mode==='action'?{tool_calls:[{}]}:mode==='uncertain'?{status:'completed'}:{})};
      const wire=JSON.stringify(rejection);
      res.end(mode==='duplicate-error'?wire.replace('{','{"error":"auth",'):wire);
    },(event,data)=>logs.push({event,...data}),{getAgentrouterModels:()=>new Set()});
    const url=origin+'/responses'+(mode==='compact'?'/compact':'');
    const reply=await fetch(url,{method:'POST',headers:mode==='signed'?{'content-digest':'fixture'}:{},body:payload});
    await reply.text();
    const retry=mode==='resume'||mode==='retry-fails';
    assert.equal(sent.length,retry?2:1,mode);assert.equal(reply.status,mode==='resume'?200:mode==='wrong-status'?400:413,mode);
    if(retry){
      assert.equal(sent[0].raw,payload);assert.deepEqual(JSON.parse(sent[1].raw),JSON.parse(sent[0].raw));
      assert.match(sent[1].raw,/9007199254740993123/);assert.match(sent[1].raw,/1\.00000000000000001/);
      assert.equal(Number(sent[1].length),Buffer.byteLength(sent[1].raw));assert.ok(Number(sent[1].length)<=512);
      assert.equal(logs.filter(row=>row.event==='request-body-limit-retry'&&row.limitBytes===512).length,1);
    }
    assert.ok(!logs.some(row=>row.event==='image-limit-retry'));
    assert.doesNotMatch(JSON.stringify(logs),/keep   spaces|image\/png|9007199254740993123/);
  }
});


test('Xingchi private counters are removed only from eligible requests and never move a local decision',async t=>{
 const {MARKER}=require('./online-policy.cjs').build.policy;
 assert.ok(MARKER);
 for (const mode of ['lazy','strip','direct','disabled','other','compact','state','bound','signed']) {
  const sent=[],logs=[];
  const policy=normalizeContextGuardOptions({enabled:mode!=='disabled',models:[mode==='other'?'different':'fixture'],
    contextWindowTokens:3000,autoCompactTokenLimit:2800,turnLimit:3,overflowAt:3,overflowModel:'unexpected'});
  const {origin}=await fixture(t,async(req,res)=>{
   const chunks=[];for await(const part of req)chunks.push(part);sent.push(JSON.parse(Buffer.concat(chunks)));
   res.writeHead(200,{'content-type':'application/json'});res.end('{"status":"completed","output":[]}');
  },(event,data)=>logs.push({event,...data}),{getContextGuardConfig:()=>policy,historyMode:mode==='strip'?'strip':'lazy',
   ...(mode==='direct'?{getAgentrouterModels:()=>new Set()}:{})});
  const payload={model:'fixture',input:[{role:'user',content:'keep me'}],max_output_tokens:37,
   client_metadata:{[MARKER]:JSON.stringify({requests:98766}),visible:'keep'},
   ...(mode==='bound'?{previous_response_id:'bound'}:mode==='state'?{store:true}:{})};
  const reply=await fetch(origin+(mode==='compact'?'/responses/compact':'/responses'),{method:'POST',
   headers:{'session-id':'marker-fixture',...(mode==='signed'?{'content-digest':'synthetic'}:{})},body:JSON.stringify(payload)});
  await reply.text();assert.equal(reply.status,200,mode);assert.equal(sent.length,1);
  assert.deepEqual(sent[0].client_metadata,['lazy','strip','direct'].includes(mode)?{visible:'keep'}:payload.client_metadata,mode);
  assert.equal(sent[0].model,'fixture');assert.equal(sent[0].max_output_tokens,37);assert.doesNotMatch(JSON.stringify(logs),/98766/);
 }
});

test('relay keeps payment refusals and nested executed work terminal across wire formats',async t=>{
  for(const [name,status,extra,expected] of [
    ['payment',402,{},1],['required',503,{required_action:{type:'submit_tool_outputs'}},1],
    ['tool',503,{details:{output:[{type:'web_search_call',status:'completed'}]}},1],
    ['inner',503,{cause:{errors:[{inner_error:{usage:{output_tokens:1}}}]}},1],
    ['nested payment',503,{cause:{status_code:402}},1],['incomplete',503,{details:{incomplete_details:{reason:'max_output_tokens'}}},1],
    ['required',200,{details:{required_action:{type:'submit_tool_outputs'}}},1],
    ['tool',200,{details:{output:[{type:'mcp_call',status:'completed'}]}},1],
    ['control',503,{metadata:{required_action:{type:'submit_tool_outputs'}},input:[{status:'completed'}]},2],
    ['empty',503,{details:{output:[],usage:{output_tokens:0},required_action:null}},2]
  ])await t.test(name+' '+status,async t=>{
    let calls=0;const rows=[];
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;
      if(calls>1){res.writeHead(200,{'content-type':'application/json'});res.end('{"status":"completed","output":[]}');return;}
      const error={code:'server_error',message:'server error',...extra};
      res.writeHead(status,{'content-type':status===200?'text/event-stream':'application/json'});
      res.end(status===200?sse('response.failed',{response:{status:'failed',error}}):JSON.stringify({error}));
    },(event,data)=>rows.push({event,...data}),{retryDelay:()=>2,bufferMode:'buffer',deadlineMs:3000});
    const reply=await fetch(origin+'/responses',{method:'POST',body:JSON.stringify({model:'relay-test',stream:status===200,store:false,input:'fixture'})});
    await reply.text();assert.equal(calls,expected);
    assert.equal(rows.some(row=>row.event==='retry-scheduled'),expected===2);
    if(expected===1)assert.equal(reply.headers.get('x-should-retry'),'false');
  });
});

test('relay forwards the strongest provider delay after rebuilding headers or committing a heartbeat',async t=>{
  for(const heartbeat of [false,true]) for(const source of ['seconds','ms','body','combined','veto'])await t.test(source+' '+heartbeat,async t=>{
    let calls=0;
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;
      const error={code:'upstream_response_stream_interrupted',message:'stream interrupted',
        ...(['body','combined','veto'].includes(source)?{retry_after_ms:500000}:{}),...(source==='veto'?{retryable:false}:{})};
      setTimeout(()=>{
        res.writeHead(200,{'content-type':'text/event-stream',...(['seconds','combined'].includes(source)?{'retry-after':'550'}:{}),
          ...(source==='ms'?{'x-ms-retry-after-ms':'510000'}:{})});
        res.end(sse('response.failed',{response:{status:'failed',error}}));
      },heartbeat?60:0);
    },()=>{},{heartbeatMs:heartbeat?5:10000,retryDelay:retryDelayMs,streamWaitBudgetMs:1});
    const reply=await fetch(origin+'/responses',{method:'POST',headers:{originator:'codex_cli_rs'},body:'{"stream":true,"input":"fixture"}'});
    const raw=await reply.text();assert.equal(calls,1);
    const expected=source==='veto'?undefined:source==='ms'?510000:source==='body'?500000:550000;
    if(heartbeat){
      const events=raw.split('\n').filter(l=>l.startsWith('data: ')).map(l=>JSON.parse(l.slice(6)));
      assert.equal(events[0].type,'response.in_progress');assert.equal(events.at(-1).type,'response.failed');
      const detail=events.at(-1).response.error;
      assert.equal(detail.retryable,source==='veto'?false:undefined);assert.equal(detail.retry_after_ms,expected);
    }else{
      assert.equal(reply.headers.get('retry-after-ms'),expected?String(expected):null);
      if(source==='veto')assert.equal(reply.headers.get('x-should-retry'),'false');
    }
  });
});

test('mixed image rejection fields or revoked limits never reach the codec',()=>{
  const recovery=require('./image-recovery.cjs');
  const input={input:[{role:'user',content:[{type:'input_image',image_url:'data:image/png;base64,AA=='}]}]};
  const message='Image size limit is 16 KiB';
  const alternates=[
 {
  "upstream_message": "No size limit on images"
 },
 {
  "upstream_error_detail": {
   "error": {
    "message": "No size limit on images"
   }
  }
 },
 {
  "upstream_error_detail": "{\"error\":{\"message\":\"Image size limit is 8 KiB\"}}"
 },
 {
  "cause": {
   "message": "Maximum context length is 5000 tokens"
  }
 },
 {
  "cause": {
   "message": "Reached 7 model turns"
  }
 },
 {
  "reason": "Maximum of 75 items allowed in input"
 },
 {
  "details": {
   "retryable": false
  }
 },
 {
  "cause": {
   "retry_after_ms": 400
  }
 },
 {
  "required_action": {
   "type": "submit_tool_outputs"
  }
 },
 {
  "status": "requires_action"
 },
 {
  "cause": {
   "type": "web_search_call"
  }
 },
 {
  "cause": {
   "status": "completed"
  }
 },
 {
  "upstream_error_detail": "{\"error\":{\"required_action\":{}}}"
 },
 {
  "upstream_error_detail": {
   "error": {
    "output": [
     {
      "type": "mcp_call"
     }
    ]
   }
  }
 },
 {
  "cause": {
   "reason": "Image size limit is 8 KiB"
  }
 },
 {
  "cause": {
   "turn_limit": 2
  }
 }
];
  const notes=[
 "未设置图片大小上限",
 "图片大小无硬性限制",
 "不再限定单张图片大小",
 "本模型不受此限制",
 "该限制不适用于当前模型",
 "单张图片可以超过 16 KiB",
 "未设单图上限",
 "不存在单图大小限制",
 "图片容量不封顶",
 "图片字节数没有硬性上限",
 "仅用于说明",
 "More than 16 KiB is acceptable",
 "The byte cap was rescinded",
 "No image limits apply",
 "Image limits are disabled",
 "No upper bound on images"
];
  for (const extra of [...alternates,...notes.map(message=>({cause:{message}})),...notes.map(s=>({message:message+'。'+s}))]) {
    assert.equal(recovery.candidates(input,{error:{message,...extra}}),null,JSON.stringify(extra));
  }
  for (const positive of [message,'Maximum image size is 0.5 MiB','图片大小必须小于 16 KiB',
      '此图片超过 20 KiB，实际限制为 16 KiB','Image size must not exceed 2.5 MB','Maximum image size is 16 KiB per image']) {
    assert.ok(recovery.candidates(input,{error:{message:positive,details:{code:'invalid_request_error'}},metadata:{message:'No limits'}}),positive);
  }
});

test('turn learning refuses conflicting reasons, account counters and revoked caps',()=>{
  const {observedLimitPolicy}=require('./context-guard.cjs');
  const message='Reached 7 model turns';
  for(const reason of [
 "当前会话不限轮次",
 "会话轮次不限",
 "未设置轮次上限",
 "轮次限制已取消",
 "无会话轮数限制",
 "已解除限制",
 "No turn limits apply",
 "Turn limits are disabled",
 "Session turns are no longer limited",
 "No upper bound on model turns",
 "The previous limit was removed",
 "Reached 7 model turns per account",
 "Reached 11 model turns",
 "Maximum of 71 items allowed in input"
]){
    for(const cause of [{reason},{message:reason}])assert.equal(observedLimitPolicy('fixture',{error:{message,cause}}),null,reason);
  }
  assert.equal(observedLimitPolicy('fixture',{error:{message,cause:{reason:message+' per session'}}}).hardTurnLimit,7);
});

test('chained filters spend one retry allowance and preserve executed work at the outer layer', async t=>{
  const {listenTestServer}=require('./test-loopback.cjs');
  for(const mode of ['exhaust','short recovery','nested auth','payment','hosted','action','used','prior tool','nested payment','explicit veto','paid code'])await t.test(mode,async t=>{
    let calls=0;const innerLogs=[],outerLogs=[];
    const {origin}=await fixture(t,(req,res)=>{
      req.resume();calls++;
      res.writeHead(200,{'content-type':'text/event-stream'});
      if(calls>1 && mode!=='exhaust')return res.end(sse('response.completed',{response:{status:'completed',output:[]}}));
      const error={code:'upstream_response_stream_interrupted',message:'stream was interrupted',...(mode==='explicit veto'?{retryable:false}:{})};
      const extra=mode==='nested auth'?{cause:{status_code:401}}:mode==='payment'?{cause:{message:'Payment required'}}:
        mode==='paid code'?{cause:{code:'invalid_api_key'}}:mode==='hosted'?{output:[{type:'web_search_call',status:'completed'}]}:
        mode==='nested payment'?{upstream_error_detail:{error:{message:'Payment required'}}}:{};
      if(mode==='action'||mode==='used')res.write(sse('response.in_progress',{response:mode==='action'?{required_action:{type:'submit_tool_outputs'}}:{usage:{output_tokens:7}}}));
      if(mode==='prior tool')res.write(sse('response.output_item.done',{item:{type:'web_search_call',status:'completed'}}));
      res.end(sse('response.failed',{response:{status:'failed',error,...extra}}));
    },(event,data)=>innerLogs.push({event,...data}),{retryDelay:()=>1,bufferMode:'buffer'});
    const outer=makeProxy({getUpstream:()=>origin,log:(event,data)=>outerLogs.push({event,...data}),retryDelay:()=>1,bufferMode:'buffer'});
    const base=await listenTestServer(outer);
    t.after(async()=>{outer.closeAllConnections();await new Promise(resolve=>outer.close(resolve));});
    const reply=await fetch(base+'/responses',{method:'POST',headers:{originator:'codex_cli_rs'},body:'{"stream":true,"store":false,"input":"fixture"}'});
    const body=await reply.text();
    if(mode==='exhaust'){
      const end=innerLogs.find(row=>row.event==='retry-exhausted');assert.ok(end);
      assert.equal(calls,1+Math.min(end.maxRetries,end.maxKindRetries));
    }else assert.equal(calls,mode==='short recovery'?2:1);
    if(mode==='short recovery')assert.match(body,/response.completed/);
    assert.ok(!outerLogs.some(row=>row.event==='retry-scheduled'));
  });
});
