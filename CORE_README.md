# cpa-injector request-processing core

This repository contains the **request-processing core** of the local
`cpa-injector` project. It is intentionally limited to code that decides how
Codex Responses requests are guarded, compressed and recovered. Accounts,
API keys, local configuration, probes, browser tooling, logs, runtime state and
Windows helpers are **not** published here.

The full local toolkit remains on the operator machine. This repository is the
source that `cpa2sub2api` checks out when building its remote filter image.

## What is in scope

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

Setting `REMOTE_FILTER_DASHBOARD_TOKEN` (16-256 URL-safe characters) enables a
read-only remote observatory at `/__remote_filter__/ui`. When the variable is
empty, every UI path remains 404. The Nginx entry point should expose only
`/__remote_filter__/ui`, `/__remote_filter__/ui/login`,
`/__remote_filter__/ui/logout`, `/__remote_filter__/ui/session`,
`/__remote_filter__/ui/stream` and `/__remote_filter__/ui/snapshot`; health,
metrics and all other `/__remote_filter__/*` paths stay loopback/private.

- Authentication: `POST /ui/login` with `Content-Type: application/json` and
  `{"token":"..."}` compares the token in constant time and sets an `HttpOnly`,
  `SameSite=Strict`, path-scoped cookie (browser `Max-Age` 12 hours; `Secure`
  when the request is HTTPS directly or `X-Forwarded-Proto: https`). When
  `NODE_ENV=production`, login over non-HTTPS is rejected with
  `https_required`; Nginx must forward `X-Forwarded-Proto`. The token is never
  returned to JavaScript or persisted in browser storage. A URL fragment
  (`#token`) is consumed once, validated and removed from browser history.
  `Authorization: Bearer <token>` is supported for read-only automation.
  Query-string tokens are intentionally rejected. Browser login/logout with
  foreign `Origin`/`Sec-Fetch-Site` metadata are rejected. `POST /ui/logout`
  clears the browser cookie.
- Expiry/revocation boundary: the 12-hour period and logout are enforced by the
  browser cookie, not by a server-side session registry. A copied cookie can
  be replayed until it is replaced, and an already-open SSE stream is not
  revalidated per tick. To revoke dashboard access (and all existing streams),
  rotate `REMOTE_FILTER_DASHBOARD_TOKEN` and restart the container. Login
  bodies are limited to 4 KiB by the filter (8 KiB by the provided Nginx
  entry); login itself is not rate-limited beyond the high-entropy token.
- Data access: `/ui/session` checks the session; `/ui/snapshot` and `/ui/stream`
  require it. The HTML page itself contains no runtime data and sends
  `Content-Security-Policy` (`connect-src 'self'`, `frame-ancestors 'none'`),
  `X-Frame-Options: DENY` and `Cache-Control: no-store`.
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

## Continuity recovery (filter v48, package 12.9.0)

- When a prompt-based native compaction request (or `/responses/compact`) is
  rejected, the filter can return a bounded local extractive summary as an
  assistant message instead of ending the Codex thread. The summary is built
  from the conversation the client already sent, never claims to be an
  upstream/model summary, and is only used before anything was delivered to
  the client. Authentication/quota rejections are not disguised as success.
- A compacted request is fully buffered (with heartbeats); if a heartbeat has
  already committed SSE headers, the summary is appended as normal assistant
  events rather than opening a second response.
- Hard turn/context rejections before output can be folded once with the safe
  turn-window planner and retried. Near-250K evidence is treated as a soft
  pressure signal: the retry folds once and asks Codex to compact. When native
  compaction has failed for a window, later turns use a safe local fold while
  that pause is active. Bound/stateful requests, unsafe histories, tool
  actions and delivered output are never replayed.
- Sub2API's masked generic 400 wrapper is handled conservatively: if local
  guard evidence or the observer's channel capabilities show an item/turn
  threshold or an unavailable-model account, the filter makes a bounded fresh
  replay; explicit text-only / missing-source-model / pool `auth_unavailable`
  rejections also get bounded replays. Source-model decisions use observer
  evidence only when it exists.
- Nested encrypted content parts inside message content are dropped on the
  lazy history-degradation pass while adjacent text and tool records are kept.
  Top-level non-reasoning encrypted items still produce the explicit
  `encrypted_context_not_portable` error.
- Buffered client tool argument frames (`function_call_arguments`,
  `custom_tool_call_input`) are not treated as server actions because they
  have not been delivered to Codex. Hosted/server tool actions, refusals,
  unknown frames and delivered output continue to block replay.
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
repository with a deliberately narrow `.git/info/exclude`: only
`tools/agentrouter-codex-filter/` source/tests, this README, the license and
`.github/workflows/` are eligible to be tracked. Local accounts, `config.yaml`,
`.env`, `out/`, `_work-backups/`, `.runtime/`, `node_modules/`, logs and
desktop tooling must never be committed.

```powershell
cd <path-to-cpa-injector>
git status --short          # review only the safe request-processing core
git add -A
git commit -m "filter: ..."
git push origin main
```

A push runs the core checks and notifies `cpa2sub2api`. Do not run a service
from a working tree that still points at a local test runtime; the production
adapter is started only from the built image.

## Boundaries

- A response that has already delivered semantic output is never replayed.
  The filter can only recover before output is committed, or from errors
  explicitly proven safe to retry.
- Native Responses compaction requires the guard to be enabled and a stable
  session identity, matching the local filter contract.
- The guard is fail-open to the forwarding path: unknown limits, unavailable
  state or unsupported request shapes leave the request unchanged.
- Server-side filtering cannot fix a timeout that occurs at the Cloudflare
  edge before any byte reaches this service. Sub2API keepalive/failover and the
  adapter's pre-first-byte heartbeat reduce that window but cannot eliminate
  edge policy limits.
- A stateful request (`previous_response_id`, `conversation`, encrypted
  compaction) is never passed through the history-filter rejection path on
  this remote adapter; it keeps Sub2API's native semantics unless a safe
  compaction signal is available.
- A local extractive summary cannot restore information that was never sent
  to the filter, and it is lossier than a model-written summary. Long-term
  session accuracy still depends on the upstream model's handling of the
  summary and the retained recent turns.
- WebSocket Responses upgrades, Chat Completions, Messages and other Nginx
  routes bypass this filter in the remote topology; the 16 recorded error
  classes in `错误.docx` are Responses HTTP/SSE cases.

See `cpa2sub2api` documentation for deployment, image tags and rollback. This
repository does not contain deployment credentials or VPS configuration.
