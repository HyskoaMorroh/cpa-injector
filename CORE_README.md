# cpa-injector request-processing core

This repository contains the **request-processing core** and the **CLI
generator core** of the local `cpa-injector` project. Accounts, API keys, local
configuration, account inventories, browser profiles, logs, runtime state,
packaged executables and Windows helper scripts are **not** published here.

The full local toolkit remains on the operator machine. This repository is the
source that `cpa2sub2api` checks out when building its remote filter image.

## What is in scope

The root Python modules and `tests/test_*.py` contain the generator used for
404 evidence, client compatibility, V8 conversion, config integrity, model
matrix projection and CLI orchestration. The generator tests run from source;
operator data and browser login material remain local. A push that touches
these source paths runs `.github/workflows/generator-core-tests.yml`; the filter
workflow remains the only one that dispatches a remote filter image build.

`tools/agentrouter-codex-filter/` contains the filter used by the local
operator and by the remote `cpa2sub2api-filter` service:

- `proxy.cjs` — HTTP/SSE forwarding, bounded retry/replay decisions, keepalive,
  image recovery, native-compaction usage signalling and context-guard wiring.
- `context-guard.cjs` — turn/item/token guard decisions, durable window
  counters, compaction-failure circuit breaker and observed-limit learning.
- `compression.cjs`, `ccr-codex-gate.cjs`, `turn-window.cjs` — safe history
  compression, optional CCR glue, the bounded turn-window fallback and the local
  extractive compaction fallback.
- `online-policy.cjs`, `upstream-sync.cjs`, `source-contract.cjs`,
  `retry-contract.cjs` — build-time verification of upstream sources and retry
  policy. No network work happens on a request path.
- `remote-filter.cjs` — the server adapter used by the remote filter container.
  It reuses `makeProxy()` and the modules above; it is not a reimplementation.
- `remote-context-guard.json` — the conservative remote policy defaults.

## Dynamic build contract

Every `cpa2sub2api` build resolves the latest `main` commit of this repository,
runs `npm ci`, `npm run build` and `npm test`, and ships the verified build
artifacts and original sources in the `cpa2sub2api-filter` image. The image
label `io.cpa2sub2api.source.injector` records the exact commit. The build does
not pin an old commit in the workflow.

`npm run build` resolves the current upstream branches used by the local core
and writes a verified snapshot under `.runtime/`. The remote image includes
the generated `.runtime/upstream-modules` and `upstream-sync.json`; it never
contains the operator's local `.runtime` state.

The user-supplied `magpie-turn-window 0.7.0` package is the one deliberate
exception to dynamic source resolution: it has no verified public GitHub
repository. It is tracked with `turn-window/source.json` and
`integration-manifest.json` file hashes and is validated by the build. All
other configured Magpie and gateway references are resolved dynamically.

Pushing a change to this repository's `main` runs the core tests and sends a
`repository_dispatch` event (`injector-updated`) to `cpa2sub2api`, which starts
a fresh image build. Direct pushes to `cpa2sub2api` and its scheduled builds
also resolve this repository's latest `main` commit.

## Remote mode

The remote adapter is an ingress filter placed in front of Sub2API for
`/v1/responses` and `/v1/responses/compact`:

```text
client -> Nginx -> cpa2sub2api-filter -> Sub2API -> /r -> official runtime -> CPA
```

The filter does **not** authenticate users, select accounts or bill requests.
Sub2API keeps those responsibilities. Because the filter is upstream of
Sub2API for requests but downstream of Sub2API for responses, its synthetic
`usage.total_tokens` compaction signal is applied after Sub2API has observed
the real usage, matching the local topology.

Key remote properties:

- HTTP only for Responses paths; Nginx sends WebSocket upgrades directly to
  Sub2API. Chat Completions, Messages, administration and other paths stay on
  their existing Sub2API/runtime routes.
- State is persisted under `REMOTE_FILTER_STATE_DIR`. Session/window keys are
  salted with a SHA-256 digest of the caller's API key, so two tenants sending
  the same conversation do not share guard history. Raw keys, request bodies
  and prompts are not written to state or logs.
- The request list's **费用（Sub2API）** column is optional, read-only billing
  enrichment, enabled with `REMOTE_FILTER_SUB2API_COSTS=1` when the existing
  `REMOTE_FILTER_SUB2API_ADMIN_KEY` is configured. Sub2API generates one
  `X-Client-Request-ID` per upstream attempt and bills it under
  `usage_logs.request_id = "client:" + that id`; the proxy captures those ids
  from every upstream response and reports them when the filter request
  finishes. The adapter then looks up each exact `request_id` plus the
  directory-verified Sub2API `user_id` and `api_key_id` through
  `/api/v1/admin/usage`, and shows `actual_cost` and the account-billed
  amount (the same calculation as Sub2API's usage page). Multiple billed
  attempts for one filter request are summed. Lookup is bounded, never
  blocks forwarding, and reuses the existing admin key; no password or new
  secret is stored. If no billing row can be associated, the column says
  `计费暂不可用` rather than inventing a number.
- This column is **cost, not output budget**. The requested
  `max_output_tokens` remains available in the row detail tooltip; when a
  Responses request does not carry it, the tooltip says `跟随上游默认` (the
  upstream model's default), never `未指定`. Cost cannot be substituted for a
  token budget or vice versa.
- Browser-origin API requests are permitted by the adapter. The upstream must
  be explicitly configured with `REMOTE_FILTER_UPSTREAM`; the adapter is not a
  generic open proxy.
- Remote policy disables CCR because remote clients do not automatically have
  the local retrieve MCP and a cross-tenant content store is unsafe. The safe
  built-in compression strategies, native-compaction signalling, turn/window
  guard, bounded retries and observed-limit learning remain active.
- `gpt-6.2-sol`, `gpt-6.3-astra` and `gpt-6-luna` are seeded in
  `bufferAlwaysModels` from the local operator's post-content failure
  evidence. For those three models the adapter buffers the complete response
  before delivering semantic output, so an after-content failure can still be
  retried; it continues to send pre-first-byte `response.in_progress`
  heartbeats every 15 seconds. `bufferMinTurns` applies to the separate
  `bufferModels` list learned from other evidence. This mirrors the local
  operator's current protection level (`remote-context-guard.json` also lists
  `gpt-6.3-astra` in `bufferModels`); it is a latency/reliability tradeoff, not
  a claim that every remote model needs full buffering.
- Remote clients do not receive `x-cpa-route-id`, `x-cpa-image-retried` or
  `x-should-retry`. The nginx entry point hides these internal evidence
  headers; the filter reads them from its direct Sub2API connection.

### Remote observatory

The read-only remote observatory at `/__remote_filter__/ui` is always served so
users can sign in; it no longer requires `REMOTE_FILTER_DASHBOARD_TOKEN` to
exist. The Nginx entry point should expose only `/__remote_filter__/ui`,
`/__remote_filter__/ui/login`, `/__remote_filter__/ui/login/2fa`,
`/__remote_filter__/ui/logout`, `/__remote_filter__/ui/session`,
`/__remote_filter__/ui/stream` and `/__remote_filter__/ui/snapshot`; health,
metrics and all other `/__remote_filter__/*` paths stay loopback/private.
`aci.chiangma.com` uses the same login flow and must not inject an operator
token.

- Authentication: the native login form asks for a Sub2API **email or username
  plus password**. Usernames are resolved case-insensitively to the canonical
  e-mail through the server-side admin directory; Sub2API's
  `POST /api/v1/auth/login` verifies the password. Accounts with TOTP enabled
  continue to a server-side six-digit challenge (`/ui/login/2fa`). The browser
  receives only an opaque `HttpOnly`, `SameSite=Strict`, path-scoped session
  cookie (`Max-Age` 12 hours by default; `Secure` with HTTPS). Sessions live in
  a server-side registry, expire, and are revoked by `POST /ui/logout`, which
  also closes that session's SSE streams. Passwords, Sub2API access/refresh
  tokens, TOTP temp tokens and raw API keys are never returned to the browser,
  logged or written to disk. Login uses a native form (with
  `autocomplete="username"` / `current-password`) so browsers can save the
  password; JSON clients are also accepted. Browser login/logout with foreign
  `Origin`/`Sec-Fetch-Site` metadata are rejected. Login attempts are limited
  per real client IP (forwarded from trusted Nginx `X-Real-IP`) and globally;
  when `NODE_ENV=production`, non-HTTPS login is rejected with
  `https_required`. Login bodies are limited to 8 KiB. This adapter does not
  solve a Sub2API login CAPTCHA; both current sites have CAPTCHA disabled, and
  it must stay disabled for this password flow.
- Environment and mapping: `REMOTE_FILTER_SUB2API_ADMIN_KEY` is the server-side
  Sub2API admin key used to list users and their API keys. Each raw key is
  immediately hashed into the same opaque tenant ID used by the proxy and is
  never stored; the admin key itself is never sent to browsers or logged. The
  mapping refreshes periodically (`REMOTE_FILTER_DIRECTORY_REFRESH_MS`, 60s)
  and retains the previous complete mapping if a refresh fails. Duplicate keys
  across different users are treated as ambiguous and excluded from every own
  view. Without the admin key, email/password login still works through
  Sub2API, but username resolution and personal views are unavailable.
  `REMOTE_FILTER_DASHBOARD_TOKEN` remains only as an optional operator/automation
  `Authorization: Bearer` credential; it is not accepted as a browser password
  or cookie, and query-string tokens are rejected.
- Data isolation and scopes: every proxied request is attributed to its opaque
  tenant ID and recorded both globally and in that tenant's own recorder.
  `/ui/snapshot` and `/ui/stream` require a session (or operator bearer) and
  accept `?scope=own|all`. Ordinary users are restricted to `own`; requesting
  `all` is rejected with `scope_forbidden`, and `userId`/user query parameters
  are ignored. An own payload is a strict merge of only that user's tenant
  recorders and contains no global `stats`, guard configuration, observer
  evidence, upstream address or other users' rows. Administrators default to
  `all` and may switch to `own`; `all` returns the global recorder, observer and
  guard data, with each recent/active row labeled by Sub2API username/e-mail and
  key name. Anonymous calls and unknown keys are visible only in `all`.
  Historical requests recorded before this feature carry no tenant attribution;
  they remain in `all` labeled as unassigned and are never included in an own
  view. Per-tenant recorders are persisted in `tenant-metrics.json` using only
  opaque tenant hashes, owner user IDs, request IDs and the Recorder's safe
  fields (never e-mails, raw keys or bodies).
- Revocation and ownership hardening: browser sessions are revalidated against
  the current directory on every request and on each SSE tick. A demoted,
  disabled or deleted account loses `all`, is logged out when it disappears,
  and loses its streams; admin-all requires a fresh successful mapping and a
  currently active admin account. If the directory is unconfigured or stale,
  browser sessions fall back to `own` only (the operator bearer token still has
  all). Only keys currently mapped by the directory allocate tenant recorders,
  so unknown/fake API keys cannot evict real users' recorders. When a mapped
  key changes owner, its old tenant recorder and request labels are purged (and
  persisted owner metadata prevents inheriting old history after a restart);
  key-ownership changes take effect on the next successful directory refresh
  (normally within 60 seconds). Request IDs continue after the highest hydrated
  recent ID, so a restart never reuses an ID that an older caller label points
  to. Per-challenge TOTP attempts are atomically capped at five.
- Data access: the HTML page itself contains no runtime data and sends
  `Content-Security-Policy` (`connect-src 'self'`, `form-action 'self'`,
  `frame-ancestors 'none'`), `X-Frame-Options: DENY` and
  `Cache-Control: no-store`. The login page no longer reads URL fragments,
  `localStorage` or query-string tokens.
- The page is read-only: no stop, restart, state-edit or local control-plane
  actions exist. Runtime totals/guard configuration come from the in-memory
  recorder and live guard; learned evidence comes from the persistent
  `context-guard-learned.json` file. The page states that local Codex,
  CC Switch and Sub2API admin logs are not collected; it removes the local
  turn-window panel, polling and localhost links.
- Learned evidence is represented truthfully: only learned account fingerprints
  are channels (full fingerprint map keys, up to 50 rendered rows), while
  global model rules, window rules, account rules and compaction evidence appear
  as recent evidence. Window-scoped model rollups mirrored into `learned.models`
  are skipped so one window observation is not counted twice; context-token
  capabilities are rendered, and the local error-count column reports
  “not collected” rather than zero. The observer payload is cached by
  learned-file mtime/size and caps recent evidence at 24 rows. Missing/invalid
  learned state reports `degraded`, not `ready`.
- SSE sends one snapshot per second plus a 15-second comment ping. It skips
  snapshot generation while the response is backpressured, resumes on `drain`,
  destroys clients whose buffered response exceeds 1 MiB, starts a 20-second
  drain deadline on backpressure, limits concurrent streams (currently 8, 429
  over the limit), and closes active streams during graceful shutdown. Nginx
  must disable proxy buffering for the UI/stream routes and forward
  `X-Forwarded-Proto` so the login cookie gets `Secure`.
- `bufferModels` in `remote-context-guard.json` now includes `gpt-6.3-astra` to
  mirror the local guard policy; it is already covered by `bufferAlwaysModels`,
  so this is documentation/policy parity rather than a new behavior.

## In-session hard turn-limit recovery (filter v57, package 12.17.0)

- A stateless Responses request in guard scope that reaches an upstream
  `session_turn_limit_exceeded` rejection may rotate **only the upstream
  session identifier** and retry once inside the same client conversation. The
  client thread, visible messages, client tool calls and outputs, tool
  definitions and output budget remain intact. This is not a new client
  session: the filter never tells Codex to start a new session and never alters
  the client's thread identity. Output already delivered to the client is never
  replayed.
- Rotation requires an enabled, in-scope guard on a non-preserve-only,
  non-bound request, before any semantic or committed output, with remaining
  retry budget and no compaction handling. Requests carrying
  `previous_response_id`, `conversation`, `store:true`, `background:true`,
  compaction or item references, or top-level non-reasoning encrypted state
  are never rotated. A compaction endpoint or compaction prompt is excluded.
- Before the retry, the request passes through the existing history filter in
  `strip` mode. Only hidden, non-portable history is removed: reasoning items,
  nested encrypted content and optional server item IDs. Visible messages and
  client tool pairs stay. The envelope is not replaced wholesale: model,
  stream, stateless store choice, effort, tools and output budget remain; on
  filtered routes the `reasoning.encrypted_content` include entry is removed
  together with the hidden history. The retry body is reserialized and its
  content length updated. If stripping cannot be done safely, rotation is
  abandoned and the existing bounded folding/error path applies.
- The replacement identifier is `cpa-rotated-` plus 20 random bytes in hex and
  replaces every supported existing session header plus canonical
  `session-id`/`session_id`. A salted, bounded (1024 entries) in-memory map is
  keyed by tenant plus thread, incoming session header or derived session
  identity; it is also persisted through the existing
  `session-affinity.json` store under a synthetic `upstream-rotation:v1:` key
  (never the raw client session header). Threaded requests also update the
  thread affinity. A restart or later client turn reuses the rotated ID for
  the same original client session instead of returning to the exhausted
  upstream session.
- SSE responses that emitted only a content-free `response.created` /
  `response.in_progress` prelude before `response.failed` are still retryable;
  the discarded attempt's prelude is not leaked to the client. A text,
  reasoning or tool delta already forwarded to the client blocks rotation and
  every other replay. Guard-disabled, out-of-scope, stateful/bound and
  already-delivered requests keep the previous behavior.
- If the replacement upstream session is rejected with the same hard turn
  limit, the request surfaces that rejection after the single rotation retry.
  It does not continue into history folding that would discard older visible
  turns; the failure is logged with `retryable:false`, `sessionRotated:true`
  and `rotationExhausted:true`.
- `stats.contextGuardSessionRotations` counts successful rotations.
  `context-guard-session-rotated` records the reason and removed hidden
  counts; `context-guard-limit-rejected` includes `retryable:true` and
  `sessionRotated:true` when the retry is dispatched. The local log formatter
  and observatory render these events without logging request content or raw
  session identifiers.
- Verified by targeted regressions plus the full core test suite: visible
  history and tool chains survive; hidden reasoning, nested encryption,
  optional item IDs and `include` entries are stripped; the rotated ID is
  reused across turns and across a restart; stateful/direct-reference requests
  never rotate; a delivered streaming rejection is not replayed; and a
  content-free SSE lifecycle prelude does not prevent rotation.

## Buffered hard turn-limit rotation (filter v58, package 12.18.0)

- Buffer mode may already hold undelivered text, reasoning or a complete local
  client tool proposal when the upstream returns
  `session_turn_limit_exceeded`. v58 reuses the v56
  `bufferedContentReplayable` proof so that this uncommitted attempt can be
  discarded and retried under the same single fresh upstream session: the
  client thread and visible history stay intact and the client sees only the
  final response.
- Rotation still requires an enabled in-scope guard, a stateless/non-bound
  request, no compaction handling, no delivered output, remaining retry budget
  and no unsafe frame. Hosted/server actions, refusals, unknown or malformed
  frames and delivered output still block replay. If the replacement session
  is rejected with the same hard limit, the error surfaces without folding
  away visible history, as in v57.
- New regressions cover buffered partial text plus `response.failed` with the
  hard-turn code rotating to a clean `response.completed` with only the final
  answer visible, and a buffered hosted `web_search_call` still blocking the
  rotation. The full core suite passes 442/442; package version 12.18.0.

## Lossless 1000-item recovery (filter v59, package 12.19.0)

- An upstream `Maximum of N items allowed in input` rejection is a request
  representation limit, not a client-session limit. v59 first applies the
  existing history `strip` pass to a stateless, non-compaction request before
  retrying: hidden reasoning items, nested encrypted content and optional server
  item IDs are removed, while every visible message and client tool chain stays
  in place. The response `include` entry for encrypted reasoning is removed on
  filtered routes. If the remaining visible items already fit below the stated
  limit, the retry keeps them all as separate input items (mode
  `hidden-strip`).
- If the visible items still exceed the hard limit, oldest complete turns are
  folded into a **verbatim transcript** rather than a lossy summary. The
  transcript preserves every visible user/assistant text and every client tool
  call/output record (including `call_id`, name, arguments, input and output);
  it omits only hidden reasoning and non-visible metadata such as optional IDs,
  status or annotations. Original `system`/`developer` items remain in their
  authoritative positions, the latest complete user turn remains verbatim, and
  tool transactions are never split across the transcript boundary.
- The transcript budget is derived from the serialized input size (plus
  headroom), capped at 16 MiB, instead of the former 12k-character digest
  budget. Verbatim mode reports `omitted:0` and `partial:0`. If an input cannot
  be safely represented (for example non-text message parts, opaque state,
  incomplete tool transactions, attachments or preserved state references), the
  filter does not guess: it either uses the bounded excerpt fallback already
  allowed by policy or returns the upstream error unchanged. It never mutates
  the caller's source array.
- The emergency path is limited to the same pre-output, non-bound, non-compaction
  conditions as before and retries once for this item-limit reason. The client
  thread/id and client-visible history are unchanged: only the upstream request
  representation is compacted. Event `context-guard-input-trimmed` now records
  `mode` (`hidden-strip`/`verbatim`/`excerpts`), `folded`, `omitted`, `partial`,
  `hiddenStripped`, `hiddenReasoningRemoved` and `hiddenEncryptedRemoved`;
  existing hidden-count stats are incremented when the strip pass is used.
- New regressions cover: encrypted reasoning removal with no visible history
  loss when items already fit; hidden-strip followed by a verbatim 550-turn
  transcript that keeps all 550 user and 550 assistant messages plus tool
  records while keeping the final body below 1000 items; a source-immutability
  check; and transcript preservation with IDs/status/annotations present. The
  full core suite passes 445/445; package version 12.19.0.

## Extended streaming wait budget (filter v60, package 12.20.0)

- The upstream retry policy keeps a bounded streaming wait budget
  (`streamWaitBudgetMs`, currently 120000 ms) to protect clients from unbounded
  holds. With `auth_unavailable`/availability errors on streaming requests that
  budget can stop the verified retry schedule early (four availability attempts
  instead of the policy's ten), leaving the Codex turn failed even though the
  account pool may recover shortly.
- v60 exposes the existing safe wait window as an explicit operator override:
  the remote adapter continues to use
  `REMOTE_FILTER_STREAM_WAIT_BUDGET_MS`, and the local filter now accepts
  `CPA_FILTER_STREAM_WAIT_BUDGET_MS` as a bounded non-negative integer
  (0..2147483647 ms). If unset or invalid, the dynamically built upstream
  policy value remains authoritative; no retry limit, delay floor, server
  `Retry-After`, deadline, heartbeat or request-replay rule is changed.
- Production ARM1/ARM2 Compose and the matching local deployment copies set
  `REMOTE_FILTER_STREAM_WAIT_BUDGET_MS=480000` (8 minutes), below the Nginx
  600-second response read timeout and the filter's 30-minute total deadline.
  This allows the full availability retry schedule (including
  `auth_unavailable`) and more rate-limit waits to run before exhaustion. The
  local CPA toolbox sets the equivalent
  `CPA_FILTER_STREAM_WAIT_BUDGET_MS=480000` default only when the operator has
  not already supplied an override.
- Quota/billing and invalid upstream credential errors remain non-retryable
  business classifications; v60 does not mask or hammer genuinely terminal
  errors. Only policy-classified retryable availability/rate-limit/transport
  paths use the extended window.
- Regression coverage validates the local override parser (empty, zero,
  maximum, overflow, negative and invalid strings) and the remote adapter's
  existing override mapping for 480000 ms. The full core suite passes 446/446.

## Dynamic Pirten upstream compatibility (filter v61, package 12.21.0)

- `magpie-pirten-turn-guard` 1.14+ stopped exposing `callLimitError` as a
  literal regex. It now builds that expression from `sessionLimit.source` and
  recognizes 80 assistant turns, 95 cumulative calls, legacy 100-turn/100-call
  messages, optional "跨日不清零" counting notes and the 250K context warning.
  The old literal-only extractor therefore failed the online build with
  `missing Pirten signal callLimitError`, blocking normal GitHub-driven updates.
- The adapter now reads the `const sessionLimit = /.../` literal without
  executing the downloaded expression: it verifies the expected Chinese
  grammar, extracts only the bounded numeric alternations (currently
  80/95/100), rejects missing, ambiguous or out-of-range boundaries, and still
  verifies the separate 250K `contextLimitError` literal. Legacy 1.9 literal
  signals and the 1.10–1.13 fallback remain supported.
- `recognizeSignal` accepts both the old and new wording, including
  `当前会话已达 N 轮上限`, `本会话累计调用已达 N 次上限`, `单会话助手轮数已达`
  and the optional cross-day counting clause. A number is accepted only when
  it is one of the limits extracted from the fetched upstream source.
  Recognized messages become `session_turn_limit_exceeded` with the observed
  hard limit so the existing v57 same-session rotation path can act; the
  adapter never executes upstream regexes.
- `validatePirten` now checks every extracted limit and context message,
  compiles the text privacy middleware in an isolated context and exercises
  its redaction conformance fixture. The versioned package is `12.21.0`,
  `FILTER_VERSION=61`; local and isolated full suites pass 447/447 tests.
- The online build was re-run against the current GitHub HEADs (2027-01-01
  07:11 UTC): `magpie-pirten-turn-guard` `ac6b028…`, `magpie-compress-core`
  `8e89f988…`, `magpie-save-xingchi-100` `efebc410…`, plus validated
  references `cli-proxy-api 96d7d7bb…`, `cpamp bf2cc8ac…`, `sub2api 73c6954c…`,
  `headroom 2d0fb057…`, `cc-haha 373ec6c3…` and `agentrouter bb256cc5…`.
  Two asynchronous-log assertions were observed failing once each under
  CI/isolated load (`wait budget evidence…`, 50 ms budget, and the remote
  context-guard synthetic usage test). Both read child-process or proxy logs
  before the log event arrived; the tests now wait for the event before making
  the same assertions. No production behavior was changed for them.
- After the test-synchronization commit `e3c50f2`, core CI run `53106082781`
  passed. The dispatched filter build (`cpa2sub2api` run `53106279669`) resolved
  the actual deployed upstream pins at `2027-01-01T07:23:10.017Z`:
  `magpie-pirten-turn-guard ac6b028…`, `magpie-compress-core 8e89f988…`,
  `magpie-save-xingchi-100 efebc410…`, and references
  `cli-proxy-api 96d7d7bb…`, `cpamp bf2cc8ac…`, `sub2api 73c6954c…`,
  `headroom 2d0fb057…`, `cc-haha 6ee5047d…` and `agentrouter bb256cc5…`.
  Fast-moving reference repositories such as `cc-haha` are re-resolved on every
  build; these values are build receipts, not fixed pins.
- The published filter image (`sha256:a5cec204…`, 07:26:17 UTC) was promoted
  automatically by each host's 5-minute filter timer. ARM1 completed at
  07:32:26 UTC and ARM2 at 07:30:35 UTC; both now report `filterVersion=61`,
  injector `e3c50f2…`, the same managed image
  `sha256:c021094ea9f9…`, healthy status, the original Nginx config hashes
  and no leftover candidate container. The local operator filter remained
  stopped throughout.

## Sub2API capacity overload retry and sticky-session rotation (filter v62/v63, package 12.22.0/12.23.0)

- A 2027-01-01 Codex Desktop report of `This model isn't available` on
  `6.3 Astra Persistent` was not a missing catalogue entry: the configured
  `gpt-6.3-astra` model and its `persistent` effort were present. The rollout
  carried `Request body buffering capacity is exhausted; retry later` together
  with `codex_error_info=model_not_found`. ARM1 Sub2API logs showed the error
  arriving in an already-written HTTP 200 SSE from account `4303`
  (`CODEX-apifuli.com-2e18ae67`); `upstream_error_response_already_written=true`
  meant Sub2API could not re-select an account inside that request. The filter
  v61 classified `model_not_found` as terminal `modelUnavailable`, so it never
  retried despite `forwarded=false` on the rejected attempt.
- v62 (`7326e57`) adds a narrow request-body-capacity recognizer in
  `context-guard.cjs` and runs it before the ordinary `model_not_found` branch.
  The legacy message shape and the corrected `server_is_overloaded` shape both
  become `availability`; a genuine missing model remains `modelUnavailable`.
  When the bounded availability retries are exhausted, `proxy.cjs` now returns
  HTTP 503 with `Retry-After: 1`, `type=service_unavailable_error` and
  `code=server_is_overloaded`, matching the semantics proposed by upstream
  Wei-Shaw/sub2api#9265 (still open). Local and isolated suites passed
  450/450 at that commit, with regression coverage for both error shapes, the
  normalized exhaustion response and the real-model terminal case.
- v63 (`1b0f04a`) closes the sticky-session gap for multi-account pools. Sub2API
  hashes explicit session headers first and can bind a session to one account.
  Its per-account runtime error rate is an EWMA with alpha 0.2: after one
  failure it is 0.2, below the default 0.5 escape threshold, and the 15-second
  TTFT escape is unavailable until a TTFT has been recorded. Retrying with the
  same session identity can therefore replay the failing account for several
  slow attempts. Before each capacity/overload retry, v63 generates a fresh
  `cpa-rotated-*` identity for the known session headers, persists it for later
  turns, and otherwise reuses the established cross-account history stripping
  so old-account encrypted hidden items are not sent to a new account.
  Visible messages, tools and the client's thread identity are preserved.
  Rotation is refused for bound/stateful requests, after any delivered output,
  and whenever the retry safety checks fail. `availabilitySessionRotations` and
  the local `availability-session-rotated` event expose the behavior.
- v63 passes `npm run check`, the targeted capacity/rotation tests and the full
  local suite **451/451**. The online isolated build wrote manifest
  `updatedAt=2027-01-01T08:54:36.303Z`; the earlier v62 build wrote
  `2027-01-01T08:41:00.531Z`. Core CI run `53115857149` succeeded for v63
  (`53114531387` for v62).
- cpa2sub2api `injector-updated` dispatch `53116033843` first failed only the
  Python 3.9 `test_updater_recovery` time-window assertion while 3.12/3.13
  passed. An official rerun of the failed job succeeded and the filter job then
  published the multi-architecture image. The overall run completed
  successfully on attempt 2. No cpa2sub2api test or script was changed.
- The v63 filter image is
  `swhesong/cpa2sub2api-filter@sha256:31344e2b51d31c4ac281cd1fe35f166bde92ef407f6f042b48cb991eb821bd46`
  (Docker Hub updated `2027-01-01T09:04:08Z`). ARM2 completed its automatic
  upgrade at `09:05:35Z`; ARM1 switched new traffic to the v63 candidate at
  `09:05:14Z`, waited for the remaining long-running v62 stream to finish, and
  completed at `09:12:21Z`. Both now run the same managed image ID
  `sha256:079244bc563c941c5227999e267bbd6736061aa62251032c460cb4ec7eed2520`,
  report `filterVersion=63` and injector `1b0f04a…`, are healthy, keep their
  original Nginx hashes (`68f152ea…` ARM1, `828fb6fd…` ARM2), have no candidate
  container left, and keep the filter timer active/enabled. The local operator
  filter remains stopped; the local toolbox and remote filter share this core,
  so the same behavior applies when the local filter is started.
- Boundaries: the filter is not an account selector; Sub2API still owns account
  choice, concurrency slots and internal failover. The rotation prevents the
  filter layer from pinning itself to a failed account, not a global outage.
  Quota, authentication and genuinely missing-model errors remain terminal;
  delivered output is never replayed. No new billed model request was issued
  after deployment, so the evidence is the 451-test suite plus the live
  version/health/deployment receipts. No Nginx, Sub2API account, runtime,
  config-sync or CPAMP configuration was changed.

## Codex safety-buffering notice is not a filter error (2027-01-01, documentation only)

- Codex Desktop's `Giving this request a little extra thought` banner is
  produced by the official transient safety-buffering flow, not by this
  filter, Sub2API, or a model downgrade. The Codex app-server emits
  `model/safetyBuffering/updated`; the webview renders its `safetyBuffering.*`
  menu. The event payload can carry `useCases`, `reasons`, `showBufferingUi`
  and `fasterModel`; local logs persist the event name but not those values.
- In the locally observed `erchian` thread on 2027-01-01, three
  `model/safetyBuffering/updated` events were captured at 10:32:32–33Z.
  The thread logs still used `model=gpt-6.3-astra` and
  `reasoning_effort=persistent`; there was no `model/rerouted`, and the thread
  had zero WARN/ERROR rows from 10:28:20–10:35:00Z. During 10:30:00–10:34:30Z
  the ARM1 v63 filter completed 43 requests with zero failures, zero
  http/stream errors, zero `retry-scheduled` and zero capacity session
  rotations. The wait was therefore not a filter retry or upstream error.
- The banner is not an automatic intelligence downgrade. Only pressing
  `Retry` and confirming “Stop this attempt and retry?” can replace the current
  attempt with the offered faster model, which the client warns may be less
  capable on complex tasks. `Dismiss`/waiting keeps the current model and
  reasoning effort. The thread was also enormous (rollout about 432.5 MB,
  about 1.13 billion cumulative tokens; at 10:33:58Z the compaction scope was
  971,989 against a 900,000 limit), so the later MidTurn auto-compaction
  lengthens the wait independently; it does not switch the model.
- Official context: the Codex source file
  `codex-rs/tui/src/chatwidget/safety_buffering.rs` and the merged PR #30490
  implement/clear the safety-buffering prompt; OpenAI Help article 20001326
  explains that additional automated safety checks may slow some requests and
  that seeing an additional-check notice does not by itself mean a policy
  violation. The local runtime cannot determine the specific safety category.
- No code, configuration, image, runtime, Nginx or Sub2API change was made for
  this diagnosis, and no new billed model request was issued. The filter does
  not strip `x-codex-safety-buffering-*` headers or SSE `safety_buffering`
  fields: hidden notices would not remove the upstream check or make it
  faster. If the notice persists after the turn has completed, treat that
  separately as the Codex client UI issue tracked by openai/codex#50924; the
  observed screenshot was taken while the turn was still active.

## Pirten 1.17 dynamic context limits (filter v64, package 12.24.0)

- The scheduled cpa2sub2api run `53127356806` failed its injector job on
  2027-01-01 with `incompatible source contract for
  magpie-pirten-turn-guard: missing Pirten signal contextLimitError`.
  Upstream `magpie-pirten-turn-guard` 1.17.0 (`b5c3c67…`) no longer declares
  `contextLimitError` as a literal regex. It now builds it from
  `contextLimit.source` plus `handoffAdvice.source`, and its context-limit
  messages use 250K or 1M thresholds and new handoff advice such as
  “建议整理交接摘要后在新会话中继续”. This was an upstream contract change,
  not a v63 regression.
- v64 (`41ac9f36…`) extends `pirten-adapter.cjs` with static extraction of the
  bounded numeric alternatives. It reads the threshold literals and validates
  the downloaded structure; it never executes downloaded regular expressions.
  `250K` and `1M` (including the `1 M` spelling) are normalized to
  `nearK=250` / `nearK=1024` with `nearThresholds`; the old single-threshold
  1.15 signal shape is preserved. The adapter recognizes the `输入上下文`
  prefix and current handoff-advice variants and rejects unsupported
  thresholds such as 2M.
- Verification: `npm run check` exited 0, Pirten-focused tests passed 5/5,
  the real 1.17.0 checkout passed `validatePirten` with calls=100,
  limits=[80,95,100], nearK=250 and nearKs=[250,1024], and the complete suite
  passed **452/452**. The isolated online build wrote manifest
  `updatedAt=2027-01-01T13:47:05.816Z` and recorded Pirten `b5c3c67…` as
  `ok=true`. Core CI `53147321727` succeeded; cpa2sub2api dispatch
  `53147550107` succeeded and published filter digest
  `sha256:461d9859…` (`filterVersion=64`, injector `41ac9f36…`). ARM1 and ARM2
  switched new traffic during the 14:00 UTC run; ARM2 completed cleanup at
  `14:00:36Z`, while ARM1 kept the v63 container until its remaining long
  stream ends and served new requests from v64 meanwhile.
- Boundaries: unsupported Pirten contract shapes still fail closed at build
  time; the filter still does not choose Sub2API accounts or own failover.
  The runtime/config-sync updater was temporarily paused at `14:13:31Z` to
  stop a 503 storm caused by its 300-second drain windows while long streams
  were active. That stop was a temporary downgrade and has since been
  corrected: cpa2sub2api `c1a76b4` restored the updater with an admission
  protocol that observes runtime idleness without taking the release lock and
  uses a non-blocking atomic lease only for the actual switch. No billed probe
  was issued. See `docs/自动更新恢复与空闲窗口晋级-20270101.md` for the
  current receipts and `docs/自动更新故障复盘与Pirten1.17-v64-20270101.md`
  for the earlier incident timeline.

## V8 credential path normalization fixed locally (2027-01-02)

- The `--add-new-upstreams` generator rejected a mixed V8 config after
  converting it to legacy because the converter had not read the official
  `CredentialConfigPaths()` table. `cli_proxy_v8._contract()` now parses that
  table first, and `_normalize_legacy_provider_aliases()` maps residual
  `oauth.providers.*` / `upstream.*` / top-level `providers.*` leaves back to
  canonical top-level legacy sections (`claude`, `claude-code`, `codex`,
  `xai`, etc.). Known mapping conflicts fail closed; however the follow-up
  audit found that unknown provider aliases can still pass the guard, so do
  not claim all unknown paths are fail-closed yet. Existing converter
  functions, the layout guard and all prior safety checks remain.
- Verification on 2027-01-02: `tests.test_cli_proxy_v8_export` 11 passed,
  `tests.test_add_new_upstreams` 21 passed, and the actual CLI command
  exited 0 after 192.8 seconds for 129 accounts (no missing upstream, so no
  output file was written by design).
- **Scope update (later 2027-01-02):** the generator core source was
  subsequently published, and the GUI V8 fixes are in pushed commits
  `8237a94…` / `a50281d…`. The desktop EXEs were rebuilt and replaced locally
  (see "V8 GUI generation and group-priority fixes" below). The old statement
  that the GUI EXE was not rebuilt no longer applies.
- Full receipts and boundaries are in
  `docs/V8凭据路径契约归一化修复-20270102.md` and tutorial section 74.

### Follow-up audit findings (items 1–3 fixed later on 2027-01-02)

- V8 add-only (`--add-new-upstreams`) currently falls into normal migration
  for V8 input and can rewrite existing entries (for example strip `prefix`),
  despite the GUI/docs saying existing entries are unchanged.
- V8 group inheritance is flattened with `entry.update(key)`: the official
  ExpandV8Groups skips null key overrides and merges `connection-pool`; local
  conversion can silently lose group defaults.
- A legal explicit V8 config without `api-keys` is rejected; even this tool's
  own empty-upstream roundtrip fails.
- Unknown provider aliases (for example `upstream.unknownprovider`) and several
  current group-field branches are not covered by the guard/parser. Canonical
  vs historical alias conflicts fail closed while the official parser prefers
  canonical. The simplified test fixtures do not cover these cases.
- Follow-up work in tutorial section 75 fixed items 1–3: V8 add-only now
  keeps the source `prefix` (the official-contract normalization still
  reserializes, so byte-identical old text is not promised), group null and
  `connection-pool` inheritance follow `ExpandV8Groups`, and a providerless
  explicit V8 round-trips. Tests are now 14 V8-conversion and 26 add-only.
- Unknown provider aliases and partial group-field/layout guard coverage
  remain. The initial layout-error fix and its original 11+21 test receipt
  did not close those cases; see tutorial section 74 and 75.

## Model-matrix completion, add-only placeholders, and filter v65 (2027-01-02)

- Local generator (`cpa_account_injector.py`, `cli_proxy_v8.py`,
  `site_inventory.py`, `browser_inventory.py`; excluded from the pushable
  repository): `--add-new-upstreams` now retains every accounts.txt declared
  type. A declared type with no usable directory gets
  `cpa-disabled-placeholder` + `weight: 0` + `excluded-models: ["*"]` for flat
  sections, or provider `disabled: true` + per-key `weight: 0` for
  OpenAI-compatibility (which has no `excluded-models` field). Undeclared
  cross-types are added only from this key's complete B directory when the
  final type/family/low-tier/catalogue-floor policy leaves a usable model;
  failed keys never borrow a sibling key's models. Explicit `replace: []` is
  also retained as a placeholder in add-only; ordinary full generation keeps
  its prior skip semantics. Flash is capped to the highest version per
  site/type in dedupe, final pruning, and source-history fallback; Gemini no
  longer drops custom non-pro ids by the old modality heuristic;
  `allow_operator_listing: true` is accepted (the explicit
  `linuxdo_screenshot_only` exception is documented rather than hidden).
- Follow-up V8 work: group `null` overrides are skipped and
  `connection-pool` is merged onto group defaults; `auth-index` fields are
  removed and illegal OpenAI `disable-image-generation` fails closed;
  providerless explicit V8 round-trips; add-only V8 keeps the old `prefix`
  field (official-contract normalization still reserializes, so old text is
  not promised byte-identical). The live contract now parses provider-specific
  group fields and canonical/alias presence order; unknown API-key providers,
  group fields and key-level `base-url` fail closed. The legacy layout guard
  rejects every `api-keys` mapping (including unknown future families) and
  `oauth.providers` paths that collide with the API-key families, while
  preserving unrelated legacy `oauth`/`upstream`/`providers` mappings.
- 404 reader is scoped to host+section+Key-SHA256+model. The generator's only
  per-model observation path is the bounded direct client-verification task in
  `client_compatibility.verify_and_apply`. It calls `record_model_404` only
  when category `direct_model_rejection`, HTTP 404, code `model_not_found` and
  an actually started generation all match. TTL defaults to 86400 seconds and
  the write is atomic through a temporary file plus `os.replace`; a receipt
  write failure does not change the verification result. Ordinary generation
  still does not issue inference requests and cannot manufacture 404 evidence.
  Runtime model-level cooling handles live 404s without deleting accounts,
  keys or upstreams.
- Test receipts for the local source: `tests.test_add_new_upstreams` 26 passed,
  `tests.test_client_compatibility_binding` 25 passed,
  `tests.test_cli_proxy_v8_export` 19 passed and `tests.test_models` 77 passed.
  Full suite: 2249 passed, 45 environment-skipped, 0 failed (900.146 s, Python 3.14.7 + Windows); tutorial section 76 contains the wider receipts.
- Generator publication receipt: commit
  `bc6ad25d10785d086b518fdf1de0da318dba64e6` tracked 29 root Python modules,
  170 Python files under `tests/` (test modules plus two fixture helpers) and
  `requirements.txt`; follow-up
  `f58f953eb34e69bcff9426953dcfe404eafe0087` narrowed the layout guard so
  unrelated legacy `oauth`/`upstream`/`providers` mappings remain preserved.
  `.github/workflows/generator-core-tests.yml` run `53198986889` completed with
  `generator-tests` success. The filter workflow was not dispatched by these
  source-only pushes because the filter path did not change; no Docker image
  was rebuilt for the generator commits.
- Pushed filter core commit: `2f2a99a` (`fix(filter): harden replay safety and
  upstream contracts (v65)`, `FILTER_VERSION=65`, package 12.25.0). It includes
  the audited 21 positive functional files plus version/test updates:
  Sub2API ingress-capacity contract, terminal evidence/isolation, one-shot
  image replay boundary, high assistant-turn windows, delayed compact
  fallback, Pirten 1.17 static limits, read-only SQLite retry observation,
  loopback dashboard port checks, and remote HTML isolation.
- Filter receipts: `npm test` 529/529, `npm run check` and online
  `npm run build` exit 0; core CI `53189235606` core/dispatch success; the
  dispatch run `53189424636` and final cpa2sub2api push run `53189771691`
  succeeded. Final Docker Hub `cpa2sub2api-filter:latest` digest
  `sha256:f11921c3dfab9d02f0daf8e53e0d7ecbc0da7abc0d06ec9dd1e7abd6686cde6c`
  records injector `2f2a99a` and cpa2sub2api `dac9e9b`; cpa-injector's own
  workflow does not push Docker Hub images. Generator core source and tests
  are now tracked instead of being hidden by `.git/info/exclude`; the old
  packaged EXE still predates them. At 2027-01-01T20:05Z
  both ARM1 and ARM2 filter containers were running revision `dac9e9b` /
  injector `2f2a99a` and healthy; runtime/config-sync remained `168f9c5`.
- Details: `docs/只新增占位与模型矩阵补全-20270102.md`,
  `docs/过滤器v65-正向增量与发布-20270102.md`, and tutorial sections 74/75.

## Uncommitted integration, filter v66 and dynamic Codex catalogue (2027-01-02)

- Filter `FILTER_VERSION=66`, package `12.26.0`: the previously uncommitted
  worktree changes are integrated with the selected-policy proofs. The active
  manifest must declare complete verified modules; an incomplete active build
  falls back only to the verified previous snapshot and binds every consumer to
  the same `snapshotSelection`. The Python image worker no longer reads a
  second manifest: it consumes the parent-selected rejection policy, validates
  it, and fails closed when it is missing or malformed.
- Image retry remains bounded to a proven strict single-image byte limit
  (`under/below/less than`, exact Decimal conversion, one-byte reduction at a
  strict integral equality). Provider denials and aggregate/time-window/
  released/exempt ambiguities veto replay. Successful/failed terminal states
  and completion evidence cannot be forged by later events; duplicate JSON
  keys/NaN are not learned, and `error:{}`/`incomplete_details:{}` are
  distinguished from absent values. Heartbeats, compaction reply caps, tiny
  windows, paused rapid refill and urgent window protection are covered.
- The Sub2API body-limit formatter is parsed from source (quotient branch and
  exact-byte branch), and an explicit whole-request 413 can receive one
  no-image-reencode reduction retry at the proven lower bound, guarded by the
  body-retry marker and the same replay/side-effect boundaries. Compression
  catalog/async pipeline/CCR selection follows the verified build; internal
  compression requests cannot recursively compress themselves. The
  turn-window panel preserves inherited/hidden settings, explicit background
  summary consent, multiline prompts and ordered custom presets, and clears
  saved authentication only on explicit request without revealing its value.
- Observer pagination/time-window expiry, bounded detail backlog, lock
  ownership, UTF-8 across read boundaries, long lines, session/page cursors,
  instance isolation, log instance metrics retry, read-only quality diagnostics
  and Pirten privacy are included. The default Sub2API Ops `errors` view is
  deliberately retained: business-limited/429/529 rows are excluded and the
  observer does not request `view=all`.
- Pirten 1.17.1 separates call limits (`次`/`次调用`: 95/100/140) from turn
  limits (`轮`: 80/100/130/140) in `sessionLimit`. The adapter records
  `callLimits` and `turnLimits` independently, accepts a limit only for its
  declared unit, keeps the legacy shared-limit shape, and supports the new
  "当前会话已达到 N 次调用"/"累计调用次数已达 N 次" messages. Parsing first
  proves complete top-level declarations with the local syntax stripper;
  comment/template decoys, unknown wrappers or edited expressions fail closed
  without executing downloaded code.
- Generator: `sdk/cliproxy/modelcatalog/codex.go` is now a dynamic source.
  `staticModelsJSON` is parsed for explicit fields or a unique generic
  `CodexPlans` embedding; the Go field names map to that struct's actual JSON
  tags into `codex_plan_groups`, which `apply_contracts` binds to
  `CODEX_GROUPS` without a `codex-*` prefix assumption. Runtime builtins remain
  outside the embedded catalogue. Unknown/missing/malformed sources, invalid/
  duplicate/missing tags and field conflicts fail closed.
- Verification: filter `npm test` 621/621 (35 targeted contract tests), `npm run check` and online
  `npm run build` exit 0; `tests.test_contracts` 27 pass; full generator
  regression on Windows ran 2259 tests (45 skipped) and ended with 1 failure + 4 errors, all in pre-existing Windows Chrome/Playwright UI automation modules rather than generator/contract/offline-build code; the Ubuntu Generator CI run 53248765009 passed, and the theme record documents the isolated UI rechecks. Publication receipts:
  generator `92b0685…` passed Generator run `53248765009`; filter integration `e4c2983…` was superseded after its core run failed on the new Pirten 1.17.1 unit fixture, and fix `584bbf8…` passed core run `53249865050` (core + dispatch, updated 2027-01-02T04:47:40Z). Downstream cpa2 run `53250168135` succeeded and published filter index `sha256:b3a0b6155b9a1d3593af904af0031f45d5f58004f5997b2902f027fcf3cde460` (revision `60fd576…`, source.injector `584bbf8…`). Read-only VPS checks at 2027-01-02T06:03:23Z/06:03:30Z found ARM1 and ARM2 filter v66 with injector `584bbf8…`, both healthy. ARM1 runtime/config-sync were automatically promoted by the updater to revision `60fd576…` at 05:33:51Z (containers restarted 05:32:01Z); runtime returned `ready` with binary/expected/consumer `96d7d7bb…` and activeRequests=4. The updater at `60fd576…` acquired idle admission at 05:31:36Z after 77590 non-blocking probes, was not stopped or pinned, and no manual drain was performed. README/使用说明/AGENTS/docs are excluded by this checkout's `.git/info/exclude`; they were synchronized locally but not force-added, so this tracked CORE_README is the repository-visible documentation receipt.
- Workspace boundary: the publication receipt covers committed revision `584bbf8…` only. Other sessions continued writing uncommitted filter changes and new files in this checkout after that commit; they were intentionally left untouched, are not included here, and require separate audit, tests and a commit.
- Details: `docs/未提交增量整合与过滤器v66-20270102.md` and tutorial section 77, including the newly added figure 77-2 `docs/images/runtime-promotion-final-20270102.svg` (publication and automatic-promotion timeline).

## V8 GUI generation and group-priority fixes (2027-01-02)

- The operator's `config.yaml` is already V8: `config-version: 8`, provider
  groups under `api-keys.<family>`, plus `oauth.providers` and `upstream`.
  Official CLIProxyAPI v8.2.1 (commit `42fa467…`) saves V8 through the
  management `SaveConfigPreserveComments(..., migrateV8)` path when
  `ConfigV8ContextKey` is set, and CPAMP's V8 writer emits the same layout.
  This is not a load-time rename; a V8 input must be auto-detected.
- Pushed commits `8237a94…` and `a50281d…` make the GUI detect V8 input,
  default-check the V8 export box, and use `config.official.v8.yaml` /
  `config.official.add-only.v8.yaml` for output naming. The previous
  packaged EXE (2026-12-19) embedded an older converter that left
  `oauth.providers` residual and was rejected by the layout guard; the new
  build was verified against the real config in read-only dry-run mode.
- The `PriorityTab` previously read only legacy top-level sections, so a V8
  config showed zero upstreams for all four types. Core now provides
  `is_v8_document()`, `v8_priority_hosts()`, and
  `normalize_v8_priorities_in_lines()`, with
  `normalize_priorities_in_lines()` dispatching to the V8 path. Groups are
  aggregated by host; group-level priority is the default, explicit non-null
  key-level priority values are rewritten too, and null key values inherit.
  `openai-compatibility` uses the provider-group priority (its official key
  struct has no priority field). Missing group priorities are inserted after
  `base-url`; edits use PyYAML `compose()` marks so comments and all
  non-priority lines remain byte-for-byte unchanged. Anchors/aliases,
  multiline scalars, non-integers and missing `keys` lists fail closed.
- Verification on the real 13,183-line config: 13,186 lines after in-memory
  normalization (3 missing codex group priorities inserted); 165 priority
  lines rewritten; 454 comments unchanged; zero non-priority line changes;
  top-level/provider/group/key shapes unchanged. The four GUI types resolve
  to Claude 3 hosts/12 keys, Codex 27/127, Gemini 4/27, OpenAI-compatible
  21/89 — 55 hosts and 255 keys total. `tests.test_v8_priority` has 9 new
  passing tests; related Python regressions 33 passed. The full 2284-test
  Windows run had 7 errors: 5 pre-existing Chrome/Playwright timeouts and 2
  full-suite temporary-state errors in a parallel-added
  `test_entry_rebuild_lossless` case that passed 26/26 in isolation; no V8/GUI
  test failed.
- Packaged EXEs rebuilt from an isolated copy of the worktree: GUI
  `2CF4E2745728DADCCDD26A13438D6C2D9658379D2A97E27EA377D180FBE1F0E9`,
  console `63F7710ED93A91C82F73D9B4C08FAE76725C2E1BA0F68C1CA47729F52873FC4E`,
  inventory `FD1CAE9E5A368AB2EDB5E90A4A2BDA12782CA8BFD515D3BD6E304F422EB525A6`.
  Root and `dist` copies were replaced after backing up the old files under
  `_work-backups/exe-backup-20270102-priority/`. The new GUI entry code
  contains `PriorityTab._host_summary` and the PYZ contains the V8 helpers;
  the new console EXE dry-run exited 0 with "V8 input normalized" and
  "self-check passed". Real Tk instantiation confirmed the V8 checkbox was
  true and the priority tab reported 3/27/4/21 hosts. CUA visual launch was
  blocked by an approval timeout, so no desktop screenshot was obtained; the
  source-level Tk and embedded-bytecode checks are the interface receipt.
  The isolated build copy was taken from the then-current working tree and
  therefore also contained other uncommitted parallel changes (the local
  filter v68 work and browser/check-in modules); the packaged EXEs are not
  reproducible from a single pushed commit.
- CI/publication: `c91d561..a50281d` pushed to `main`; remote head
  `a50281de0d06912baa843c42dbd08d3e0ba23eee`; GitHub Generator core tests run
  `53304016827` succeeded at 2027-01-02T13:29:50Z. This path does not change
  the filter, so filter v66's published image was not touched. Our local
  Pirten 1.18.1 capturing-group compatibility fix and its test remain
  uncommitted with the parallel v68 filter worktree and were not pushed; the
  desktop build snapshot includes that local worktree, not a released v66
  filter commit.
- Details: `docs/GUI配置生成器V8生成与优先级修复-20270102.md`, tutorial
  section 78, and figure `docs/images/gui-v8-priority-fix-20270102.svg`.

## Automatic dynamic delivery restored (2027-01-01)

- The automatic delivery path is live again and remains dynamic: each
  cpa2sub2api CI build resolves the current upstream CLIProxyAPI release,
  CPAMP main and Sub2API main at build time, then binds and validates those
  resolved commits. The image updater follows the immutable digest published
  under `latest`; no upstream commit or version is pinned in production code.
- The final updater revision `168f9c5` was deployed at `17:40:40Z`. Normal
  promotion polls non-blocking exclusive release admission: a failed probe
  returns a distinct busy status without taking a lock, logging a drain or
  blocking new traffic. The default observation window is 1800 seconds with a
  10ms probe interval, and diagnostics report probe counts at success/timeout.
  Once the kernel grants the idle exclusive lease, the updater rechecks runtime
  idleness under that lease, then runs the preserved post-lock checks,
  transaction and rollback path. The older `wait_for_runtime_idle`/`nowait`
  definitions and the rollback-only bounded drain remain; runtime/config-sync
  lock files, functions and comments were not changed.
- The promotion gate failure was traced to official-tag drift: the local
  `swhesong/cpa2sub2api:latest` tag pointed at a candidate image while the
  running container remained on `97f89e5`. Old updater runs obtained the idle
  exclusive lease at 17:11:12Z and 17:19:59Z but were correctly denied by the
  unchanged-pair gate. Revision `168f9c5` adds `restore_running_tag_drift()`:
  only after proving container IDs, running image IDs and config SHA remain the
  pre-admission snapshot does it restore the two official tags to the running
  image IDs, then reruns all original checks. It never recreates containers on
  its own and fails closed on any runtime/config change. This is tag repair,
  not a bypass or a skipped gate.
- Verification: targeted updater tests 46, full suite 287 passed with 9
  environment skips; CI `53173940487` (head `168f9c5`) succeeded at 17:40:11Z.
  Online resolve receipts at 17:33:34Z: CLIProxyAPI `96d7d7bb…` v8.2.0, CPAMP
  `0af1e8f4…`, Sub2API `3fee6b9a…`, injector `8c0c886…`.
- The first 1800-second observation window (17:41:02–18:11:02Z) ended with
  94,723 non-blocking probes, all busy and zero released-after-readback, then
  deferred. A second window started at 18:13:25Z; by 18:15:44Z it had not yet
  acquired the lease. runtime/config-sync still served the healthy `97f89e5`
  release. This is an availability-safe pending
  rollout, not a disabled updater and not a completed runtime promotion.
  Earlier filter delivery moved ARM1 to revision `ff5cbd7`, image
  `sha256:e80e3c06…`, healthy; the newest filter image continued through the
  same automatic host blue-green path. Exact receipts and the continuous-load
  boundary are recorded in `docs/自动更新恢复与空闲窗口晋级-20270101.md`.

## Continuity and heartbeat recovery (v52 baseline, retained through v64)

- When a prompt-based native compaction request (or `/responses/compact`) is
  rejected, the filter can return a bounded local extractive summary as an
  assistant message instead of ending the Codex thread. The summary is built
  from the conversation the client already sent, never claims to be an
  upstream/model summary, and is only used before anything was delivered to
  the client. Authentication/quota rejections are not disguised as success.
- A compacted request is fully buffered (with heartbeats); if a heartbeat has
  already committed SSE headers, the summary is appended as normal assistant
  events rather than opening a second response.
- Hard context rejections before output can be folded once with the safe
  turn-window planner and retried. A hard turn-limit rejection uses the v57
  upstream-session rotation above when eligible; bounded folding remains only
  as the fallback for safe histories that cannot rotate. Near-250K evidence is
  treated as a soft
  pressure signal: the retry folds once and asks Codex to compact. When native
  compaction has failed for a window, later turns use a safe local fold while
  that pause is active. Requests retaining `previous_response_id`, `conversation`
  or `background`, opaque state references, unsafe histories, tool actions and
  delivered output are never replayed. A store-only request may recover from a
  proven signature rejection by removing only unportable hidden history while
  retaining its original store/include envelope and all visible turns.
- Sub2API's masked generic 400 wrapper is handled conservatively: if local
  guard evidence or the observer's channel capabilities show an item/turn
  threshold or an unavailable-model account, the filter makes a bounded fresh
  replay; explicit text-only / missing-source-model / pool `auth_unavailable`
  rejections also get bounded replays. Source-model decisions use observer
  evidence only when it exists.
- Nested encrypted content parts inside message content are dropped on the
  lazy history-degradation pass while adjacent text and tool records are kept.
  Top-level non-reasoning encrypted items, compaction/item references and
  server-state requests are preserved byte-for-byte instead of being rejected
  with new-session guidance. They skip history filtering, compression, privacy
  rewriting, overflow model changes, turn-window folding and guard signalling.
- Buffered client tool argument frames (`function_call_arguments`,
  `custom_tool_call_input`) are not treated as server actions because they
  have not been delivered to Codex. Hosted/server tool actions, refusals,
  unknown frames and delivered output continue to block replay.
- When buffering is active and no semantic output has been forwarded, a
  retryable failure can discard undelivered generated text, reasoning and
  fully identified client tool proposals and regenerate the response. The
  discard requires no hosted/server action, no refusal or unknown frame, no
  bound/stateful request and no compaction handling; malformed lifecycle
  events that carry items/output also block replay.
- Protocol-only heartbeat aliases (`heartbeat`, `response.heartbeat`,
  `response.ping`, etc.) with scalar metadata and a standalone `[DONE]` marker
  are not treated as server actions. This lets buffered requests with stale
  encrypted history or encrypted function output recover through the existing
  lazy-to-strip retry when an upstream rejects `thinking_signature_invalid`
  after sending heartbeat frames. Unknown events, tool/action payloads,
  delivered output, requests with opaque state references and compaction state
  still block replay; store-only signature recovery remains bounded.
  Rejected streams log sanitized `frameEvents` names for diagnosis, never
  payload values.
- Empty `response.audio.done` frames with only scalar metadata are ignored as
  relay protocol noise only for non-audio requests that have emitted no audio
  output. Audio requests, audio deltas, audio-bearing done frames and all
  unknown action frames continue to block replay.
- `response.queued` is a content-free standard state and no longer sets the
  `unsafeItem` evidence flag, so the existing once-only buffered
  `internal_server_error` retry works after a queued opening. Unknown events,
  hosted tools, already-delivered generated content and audio output still
  block it.
- After a direct-routed session has successfully recovered through
  lazy-to-strip, later turns in that session strip the same non-portable
  reasoning/encrypted fields before the first upstream attempt for 30 minutes
  (bounded salted in-memory session map, no prompt content retained). The
  effective request is the same stripped body the prior retry already used;
  this only removes the repeated wasted rejection. Bound/compaction requests
  and other sessions keep lazy recovery.
- A maximum-stream-duration error may retry once only before output; after
  output it remains terminal.
- Local window/affinity capacities can be raised with
  `CPA_FILTER_MAX_WINDOW_ENTRIES` (default 4096) and
  `CPA_FILTER_MAX_SESSION_ENTRIES` (default 8192). The context-guard learned
  window map uses `CPA_FILTER_MAX_LEARNED_WINDOWS` (default 4096).
- The observatory shows local folds, local compaction fallbacks, nested
  encrypted removals, limit rejections/trims, window capacity and encrypted
  signature labels. `contextGuardLimitRejections` and
  `contextGuardInputTrims` are initialized to zero so an empty running window
  is distinguishable from an older process.

## Local publication checklist

The operator's local `cpa-injector` directory is a Git checkout of this
repository with a deliberately narrow `.git/info/exclude`. The request filter
under `tools/agentrouter-codex-filter/`, root generator `*.py`, `tests/*.py`,
`requirements.txt`, this README, the license and `.github/workflows/` are
eligible to be tracked. Local accounts, `config.yaml`, `.env`, `out/`,
`_work-backups/`, `.runtime/`, `node_modules/`, logs, operator configuration,
browser profiles and desktop tooling must never be committed.

```powershell
cd <path-to-cpa-injector>
git status --short          # review only source/tests, never operator data
git add -A
git commit -m "filter: ..."
git push origin main
```

A push runs the core checks and notifies `cpa2sub2api`. Do not run a service
from a working tree that still points at a local test runtime; the production
adapter is started only from the built image.

## Operator documentation synchronization rule (2027-01-01)

The operator's fixed rule (recorded in the local `AGENTS.md`) is that **every
change to this project must also update the local illustrated tutorial**
`docs/VPS全链路部署与故障排查-20261209.html`. This applies to code, tests,
configuration, scripts, toolkit menus, rules, versions, images, deployment or
rollback, documentation, and source contracts. The HTML update must include
the date, change summary, executed commands, key output or timeline, at least
one new or updated image under `docs/images/` that is actually referenced by
the HTML, acceptance evidence, and boundaries or rollback notes. A pure
documentation, test, rule or synchronization change is not exempt. Work is not
complete until the illustrated HTML tutorial has been updated. The tutorial
and `AGENTS.md` are local operator files and are intentionally not part of
this narrow published core repository; see the local
`docs/图文教程同步与固定规矩-20270101.md` for the 2027-01-01 record.

## Boundaries

- A response that has already delivered semantic output is never replayed.
  With buffering active, undelivered text/reasoning or fully identified client
  tool proposals can be discarded and regenerated on a retryable failure only
  when no provider-side action occurred, the request is not bound/stateful and
  compaction is not involved. Hosted/server actions, refusals, malformed
  lifecycle payloads and delivered output still block replay.
- Synthetic guard usage and the local compaction fallback require an enabled
  guard and a stable session identity. Without them a compact request is
  forwarded unchanged instead of being rejected locally.
- The guard is fail-open to the forwarding path: unknown limits, unavailable
  state or unsupported request shapes leave the request unchanged.
- Server-side filtering cannot fix a timeout that occurs at the Cloudflare
  edge before any byte reaches this service. Sub2API keepalive/failover and the
  adapter's pre-first-byte heartbeat reduce that window but cannot eliminate
  edge policy limits.
- Stateful requests (`previous_response_id`, `conversation`, `store:true`,
  `background:true`, compaction/item references or top-level non-reasoning
  encrypted content) are preserved byte-for-byte on the request path. The
  filter no longer answers them with a local new-session error; it skips
  history filtering, compression, guard signals and turn-window rewrites and
  lets the upstream decide. Store-only requests may later use a bounded
  same-session signature recovery that strips hidden/unportable history while
  retaining the visible conversation and the original store choice.
- A local extractive summary cannot restore information that was never sent
  to the filter, and it is lossier than a model-written summary. Long-term
  session accuracy still depends on the upstream model's handling of the
  summary and the retained recent turns.
- WebSocket Responses upgrades, Chat Completions, Messages and other Nginx
  routes bypass this filter in the remote topology; the 16 recorded error
  classes in `错误.docx` are Responses HTTP/SSE cases.

See `cpa2sub2api` documentation for deployment, image tags and rollback. This
repository does not contain deployment credentials or VPS configuration.
