'use strict';

// Single-file dashboard served at /__codex_filter__/ui. No external assets:
// charts are hand-rolled SVG and data arrives over a token-gated SSE stream.

const rawTurnWindowPort = String(process.env.TURN_WINDOW_SERVICE_PORT || '').trim();
const parsedTurnWindowPort = /^[0-9]{1,5}$/.test(rawTurnWindowPort) ? Number(rawTurnWindowPort) : 0;
const turnWindowPort = parsedTurnWindowPort >= 1024 && parsedTurnWindowPort <= 65535 ? parsedTurnWindowPort : 3447;
const turnWindowOrigin = 'http://127.0.0.1:' + turnWindowPort;

module.exports = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Codex 过滤观测台</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0b1020; --card: rgba(255,255,255,.035); --border: rgba(255,255,255,.09);
    --text: #e6eaf2; --muted: #8a93a8; --accent: #6ea8fe; --ok: #34d399; --bad: #f87171;
    --warn: #fbbf24; --cancel: #94a3b8; --violet: #a78bfa; --cyan: #22d3ee;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: radial-gradient(1200px 600px at 80% -10%, rgba(110,168,254,.12), transparent), var(--bg);
    color: var(--text); font: 14px/1.5 system-ui, "Segoe UI", "Microsoft YaHei", sans-serif; }
  header { position: sticky; top: 0; z-index: 5; display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    padding: 14px 22px; background: rgba(11,16,32,.85); backdrop-filter: blur(8px); border-bottom: 1px solid var(--border); }
  header h1 { font-size: 16px; margin: 0 14px 0 0; font-weight: 600; letter-spacing: .5px; }
  .chip { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 999px;
    border: 1px solid var(--border); background: var(--card); font-size: 12px; color: var(--muted); }
  .chip b { color: var(--text); font-weight: 600; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }
  .dot.live { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
  .dot.down { background: var(--bad); box-shadow: 0 0 8px var(--bad); }
  main { padding: 18px 22px 40px; display: flex; flex-direction: column; gap: 16px; max-width: 1400px; margin: 0 auto; }
  .grid { display: grid; gap: 16px; }
  .g3 { grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); }
  .g2 { grid-template-columns: repeat(auto-fit, minmax(min(100%, 430px), 1fr)); }
  .card { min-width: 0; background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 14px 16px; }
  .card h2 { margin: 0 0 4px; font-size: 13px; font-weight: 600; color: var(--muted); letter-spacing: .5px; }
  .card .sub { font-size: 11px; color: var(--muted); margin-bottom: 8px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
  .kpi { padding: 10px 12px; border-radius: 10px; background: rgba(255,255,255,.03); border: 1px solid var(--border); }
  .kpi .v { font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .kpi .l { font-size: 11px; color: var(--muted); }
  .kpi.ok .v { color: var(--ok); } .kpi.bad .v { color: var(--bad); } .kpi.acc .v { color: var(--accent); }
  .kpi.warn .v { color: var(--warn); } .kpi.violet .v { color: var(--violet); }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th { text-align: left; color: var(--muted); font-weight: 500; padding: 4px 8px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  td { padding: 4px 8px; border-bottom: 1px solid rgba(255,255,255,.04); font-variant-numeric: tabular-nums; white-space: nowrap; }
  tr:last-child td { border-bottom: 0; }
  td.num, th.num { text-align: right; }
  .bar-row { display: grid; grid-template-columns: 110px 1fr 70px; gap: 8px; align-items: center; margin: 4px 0; }
  .bar-track { height: 10px; border-radius: 6px; background: rgba(255,255,255,.06); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 6px; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; border: 1px solid var(--border); }
  .b-success { color: var(--ok); border-color: rgba(52,211,153,.4); background: rgba(52,211,153,.08); }
  .b-failed { color: var(--bad); border-color: rgba(248,113,113,.4); background: rgba(248,113,113,.08); }
  .b-canceled { color: var(--cancel); border-color: rgba(148,163,184,.4); background: rgba(148,163,184,.08); }
  .b-running { color: var(--accent); border-color: rgba(110,168,254,.4); background: rgba(110,168,254,.08); }
  .b-warn { color: var(--warn); border-color: rgba(251,191,36,.4); background: rgba(251,191,36,.08); }
  svg { display: block; width: 100%; }
  svg text { fill: var(--muted); font-size: 10px; font-family: inherit; }
  .legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--muted); margin-top: 6px; }
  .legend i { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 5px; }
  #login { max-width: 420px; margin: 18vh auto; text-align: center; }
  #login input { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border);
    background: var(--card); color: var(--text); font-size: 14px; margin: 12px 0; }
  #login button { padding: 9px 22px; border-radius: 10px; border: 0; background: var(--accent); color: #08101f; font-weight: 600; cursor: pointer; }
  .hint { color: var(--muted); font-size: 12px; }
  .mono { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .cost-main { color: var(--ok); font-weight: 600; }
  .cost-account { color: var(--warn); font-size: 11px; margin-top: 2px; }
  .cost-long { display: inline-block; padding: 0 5px; border-radius: 4px; font-size: 10px; color: var(--warn);
    border: 1px solid rgba(251,191,36,.35); background: rgba(251,191,36,.1); }
  .empty { color: var(--muted); font-size: 12px; padding: 12px 4px; }
  .req-note { display: block; font-size: 11px; line-height: 1.6; white-space: normal; overflow-wrap: anywhere; color: #a8b4cc; }
  #reqRows td { vertical-align: top; }
  #reqRows .diagnostic { min-width: 140px; max-width: 310px; white-space: normal; overflow-wrap: anywhere; }
  @media (max-width: 560px) {
    main, header { padding-inline: 10px; }
    header { position: static; }
    .card { padding-inline: 12px; overflow-wrap: anywhere; }
    .chip { max-width: 100%; flex-wrap: wrap; overflow-wrap: anywhere; }
    .requests .scroll { max-height: 65vh; }
    .requests table, .requests tbody { display: block; }
    .requests thead { position: absolute; width: 1px; height: 1px; clip-path: inset(50%); overflow: hidden; }
    #reqRows tr { display: grid; grid-template-columns: 1fr 1fr; gap: 5px 12px; padding: 9px 0; border-top: 1px solid var(--border); }
    #reqRows td { white-space: normal; overflow-wrap: anywhere; padding: 2px 0; border: 0; text-align: left; min-width: 0; }
    #reqRows td::before { content: attr(data-name); font: 11px/1.5 system-ui; color: #a8b4cc; margin-right: .6em; }
    #reqRows td.diagnostic, #reqRows td.empty, #reqRows td.usage { grid-column: 1 / -1; min-width: 0; max-width: none; }
    #turnWindowCard table, #turnWindowCard tbody { display: block; width: 100%; }
    #turnWindowCard thead { position: absolute; width: 1px; height: 1px; clip-path: inset(50%); overflow: hidden; }
    #turnWindowCard tbody tr { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 5px 12px; padding: 9px 0; border-top: 1px solid var(--border); }
    #turnWindowCard td { white-space: normal; overflow-wrap: anywhere; padding: 2px 0; border: 0; text-align: left; min-width: 0; }
    #turnWindowCard td::before { content: attr(data-label); display: block; font: 11px/1.5 system-ui; color: #a8b4cc; }
    #turnWindowCard td:nth-child(5) { grid-column: 1 / -1; }
  }
  .scroll { max-height: 420px; overflow: auto; }
  .scroll::-webkit-scrollbar { width: 8px; height: 8px; }
  .scroll::-webkit-scrollbar-thumb { background: rgba(255,255,255,.12); border-radius: 4px; }
  .turn-window-frame { display: block; width: 100%; height: min(78vh, 860px); min-height: 460px; margin-top: 10px; border: 1px solid var(--border); border-radius: 10px; background: var(--bg); }
  .turn-window-details { margin-top: 10px; }
  #turnWindowCard { scroll-margin-block-start: 84px; }
  #turnWindowCard h3 { margin: 16px 0 6px; font-size: 13px; }
  #turnWindowCard .kpi { min-width: 0; overflow-wrap: anywhere; }
  #turnWindowCard .scroll { max-height: 260px; overflow: auto; }
  #turnWindowCard table { width: 100%; table-layout: fixed; }
  #turnWindowCard td { vertical-align: top; overflow-wrap: anywhere; }
  #turnWindowCard details summary { padding: 6px 0; }
  #turnWindowCard a { color: var(--accent); }
  .turn-window-details summary { color: var(--accent); cursor: pointer; user-select: none; }
</style>
</head>
<body>
<div id="login" style="display:none">
  <h1>Codex 过滤观测台</h1>
  <p class="hint">本页数据仅限本机访问。观测台会优先自动读取本机认证信息；自动连接失败时，检查过滤器服务状态并重新运行 <b>node filter.cjs ui</b>。</p>
  <input id="token" type="password" autocomplete="current-password" placeholder="本机访问令牌" autofocus>
  <button id="go">连接</button>
</div>
<div id="app" style="display:none">
<header>
  <h1>Codex 过滤观测台</h1>
  <span class="chip"><span id="connDot" class="dot"></span><span id="connText">连接中…</span></span>
  <span class="chip">服务 <b id="serviceState">-</b></span>
  <span class="chip">上下文守卫 <b id="guardHead">-</b></span>
  <span class="chip">上游 <b id="upstream" class="mono">-</b></span>
  <span class="chip">版本 <b id="fver">-</b></span>
  <span class="chip">活跃 <b id="activeCount">0</b></span>
  <span class="chip" id="clockChip">数据更新 <b id="clock">-</b></span>
</header>
<main>
  <div class="card">
    <h2>今日事件总览（本机日期）</h2>
    <div class="sub">开始量计入请求开始当天；完成量、用量与重试事件计入发生当天。跨午夜请求可使今日完成量大于开始量。</div>
    <div class="kpis">
      <div class="kpi acc"><div class="v" id="kReqs">0</div><div class="l">开始请求</div></div>
      <div class="kpi ok"><div class="v" id="kOk">0</div><div class="l">成功</div></div>
      <div class="kpi bad"><div class="v" id="kFail">0</div><div class="l">失败</div></div>
      <div class="kpi"><div class="v" id="kCancel">0</div><div class="l">取消</div></div>
      <div class="kpi warn"><div class="v" id="kRetries">0</div><div class="l">重试执行</div></div>
      <div class="kpi ok"><div class="v" id="kAvoided">0</div><div class="l">重试并最终成功</div></div>
      <div class="kpi acc"><div class="v" id="kTtfb">-</div><div class="l">今日平均首包延迟</div></div>
      <div class="kpi violet"><div class="v" id="kTokens">-</div><div class="l">累计 tokens (入/出)</div></div>
      <div class="kpi"><div class="v" id="kKept">-</div><div class="l">历史思维链保留/移除</div></div>
      <div class="kpi warn"><div class="v" id="kDegrade">0</div><div class="l">报错后降级请求</div></div>
    </div>
  </div>

  <div class="card" id="guardCard">
    <h2>上下文守卫 · 轮次与输入项预警</h2>
    <div class="sub">达到安全阈值后，只在下一次成功的 response.completed 中改写 usage.total_tokens 触发 Codex 原生压缩；不删除正文，不重放已经输出的流。</div>
    <div class="kpis">
      <div class="kpi acc"><div class="v" id="guardState">-</div><div class="l">守卫状态</div></div>
      <div class="kpi ok"><div class="v" id="guardSignals">0</div><div class="l">已触发压缩信号</div></div>
      <div class="kpi warn"><div class="v" id="guardSkipped">0</div><div class="l">已跳过 / 未注入</div></div>
      <div class="kpi"><div class="v" id="guardCompactions">0</div><div class="l">原生压缩请求 / 完成</div></div>
      <div class="kpi"><div class="v" id="guardLimits">-</div><div class="l">守卫阈值（轮 / 输入项）</div></div>
      <div class="kpi"><div class="v" id="guardTokens">-</div><div class="l">自动压缩 token 阈值</div></div>
    </div>
    <div class="hint" id="guardHint" style="margin-top:8px"></div>
    <details class="turn-window-details" id="compressionDetails" hidden>
      <summary id="compressionHeadline">压缩引擎与预设</summary>
      <div class="hint" id="compressionPreset"></div>
      <div class="hint" id="compressionList" style="white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.8"></div>
    </details>
  </div>

  <div class="card" id="observerCard">
    <h2>实时学习 · 本机 Codex 日志 → 渠道能力与限额</h2>
    <div class="sub">只读本机 Codex 会话、CC Switch 日志、过滤器日志与本机已配置的只读 Sub2API 运维接口；不保存提示词、图片、密钥或完整上游正文。</div>
    <div class="kpis">
      <div class="kpi"><div class="v" id="observerStatus">-</div><div class="l">学习器状态</div></div>
      <div class="kpi"><div class="v" id="observerCodexErrors">0</div><div class="l">窗口内留存报错</div></div>
      <div class="kpi"><div class="v" id="observerLinks">0</div><div class="l">时间关联线索</div></div>
      <div class="kpi"><div class="v" id="observerChannelsCount">0</div><div class="l">已见渠道</div></div>
      <div class="kpi"><div class="v" id="observerEvidenceCount">0</div><div class="l">累计学习证据</div></div>
      <div class="kpi"><div class="v" id="observerRetryEffect">-</div><div class="l">能力 400 重试恢复 / 失败</div></div>
    </div>
    <div class="hint" id="observerHint" style="margin-top:8px">工具箱菜单 29 立即学习；守护进程随智能分流自动刷新。</div>
    <section id="observerLocalPanel" hidden>
      <h3>本机最近报错</h3>
      <div class="sub">按快照窗口列出最近 20 条。仅显示本机日志分类，时间接近不能证明渠道归属。</div>
      <div id="observerLocalErrors" class="scroll"></div>
    </section>
    <h3>渠道能力与观察计数</h3>
    <div class="scroll" id="observerChannels"></div>
    <h3>本机 Codex 报错 ↔ 上游账号证据</h3>
    <div class="sub">同一时间窗、同一模型的本地失败与 Sub2API 账号记录关联；用于定位渠道能力，不把时间相关当作因果证明。</div>
    <div class="scroll" id="observerLinksTable"></div>
    <h3>最近学习证据</h3>
    <div class="scroll" id="observerEvidence"></div>
  </div>

  <div class="card" id="turnWindowCard">
    <h2>轮次窗口请求效果</h2>
    <div class="sub">本机过滤器的最近 200 个请求。模型回复轮次与输入项分开计数，压缩结果以原生请求完成为准。</div>
    <div class="kpis">
      <div class="kpi acc"><div class="v" id="localTurnSignals">—</div><div class="l">已发压缩信号</div></div>
      <div class="kpi ok"><div class="v" id="localTurnComplete">—</div><div class="l">原生完成 / 请求</div></div>
      <div class="kpi"><div class="v" id="localTurnFolds">—</div><div class="l">输入折叠成功 / 尝试</div></div>
      <div class="kpi warn"><div class="v" id="localTurnIncomplete">—</div><div class="l">输出截断（max_output_tokens）</div></div>
    </div>
    <h3>渠道证据</h3>
    <div class="sub" id="routeEvidence">等待本机数据</div>
    <h3>当前学习规则</h3>
    <div class="scroll" id="learnedTurnRules"></div>
    <h3>最近活动</h3>
    <div class="sub">启用质量检查后可查看原始用户轮次、助手轮次、工具调用次数和缺项。检查只读，不调整预算。</div>
    <div class="scroll" id="localTurnRows"></div>
    <h3>独立 Magpie 插件</h3>
    <div class="sub">独立插件事件单独统计，不并入上方过滤器请求总数。插件离线时本机记录仍可用。</div>
    <div class="kpis">
      <div class="kpi" id="turnWindowStatusCard"><div class="v" id="turnWindowStatus">检测中</div><div class="l">轮次窗口本机服务</div></div>
      <div class="kpi" id="turnWindowOpenCard" hidden><a id="turnWindowOpen" href="${turnWindowOrigin}/" target="_blank" rel="noopener noreferrer">新标签页打开活动面板</a><div class="l">折叠、摘要、重试与已学上限</div></div>
    </div>
    <div class="hint" id="turnWindowHint" style="margin-top:8px">当前检查 127.0.0.1:${turnWindowPort}。可用 CPA工具箱菜单 26 检查轮次服务。</div>
    <details class="turn-window-details" id="turnWindowDetails">
      <summary>在过滤器观测台内嵌查看轮次窗口活动</summary>
      <iframe id="turnWindowFrame" class="turn-window-frame" title="Magpie 轮次窗口活动和已学上限" loading="lazy" referrerpolicy="no-referrer"></iframe>
    </details>
  </div>

  <div class="card" id="activeCard" style="display:none">
    <h2>正在处理</h2>
    <div id="activeList"></div>
  </div>

  <div class="grid g3">
    <div class="card"><h2>请求速率（每分钟）</h2><div class="sub">柱：成功/失败/取消；折线：重试调度</div><div id="chartRate"></div>
      <div class="legend"><span><i style="background:var(--ok)"></i>成功</span><span><i style="background:var(--bad)"></i>失败</span><span><i style="background:var(--cancel)"></i>取消</span><span><i style="background:var(--warn)"></i>重试</span></div></div>
    <div class="card"><h2>延迟（每分钟均值）</h2><div class="sub">首包 = 首次转发上游内容；总耗时仅统计成功请求</div><div id="chartLatency"></div>
      <div class="legend"><span><i style="background:var(--accent)"></i>首包</span><span><i style="background:var(--violet)"></i>成功总耗时</span></div></div>
    <div class="card"><h2>Token 流量（每分钟）</h2><div class="sub">来自 response.completed 的 usage</div><div id="chartTokens"></div>
      <div class="legend"><span><i style="background:var(--cyan)"></i>输入</span><span><i style="background:var(--violet)"></i>输出</span></div></div>
  </div>

  <div class="grid g2">
    <div class="card"><h2>错误分类</h2><div class="sub">按重试类别与错误码聚合</div><div id="errKinds"></div>
      <div class="scroll" style="margin-top:10px"><table><thead><tr><th>错误码</th><th class="num">次数</th></tr></thead><tbody id="errCodes"></tbody></table></div></div>
    <div class="card"><h2>重试效果</h2><div class="sub">重试真的有效吗？这里按类别给出恢复率</div><div id="retryTable" class="scroll"></div></div>
  </div>

  <div class="grid g2">
    <div class="card"><h2>首包延迟分布</h2><div id="histTtfb"></div></div>
    <div class="card"><h2>总耗时分布（成功/失败）</h2><div id="histTotal"></div></div>
  </div>

  <div class="card requests">
    <h2>最近请求</h2>
    <div class="sub">最近 200 条，按时间倒序。费用与 Sub2API 使用记录同源，按请求 ID 与调用者关联；实际费用取 actual_cost，A 费用按账户倍率计算。用量仅显示同一请求回报的数据，推理已包含在输出中。</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">
      <input id="reqSearch" placeholder="搜索编号、模型、路径或错误码" style="flex:1;min-width:180px;padding:7px 9px;border-radius:8px;border:1px solid var(--border);background:var(--card);color:var(--text)">
      <select id="reqOutcome" style="padding:7px 9px;border-radius:8px;border:1px solid var(--border);background:var(--card);color:var(--text)">
        <option value="">全部结果</option><option value="success">成功</option><option value="failed">失败</option><option value="canceled">取消</option><option value="interrupted">中断</option>
      </select>
    </div>
    <div class="scroll"><table><thead><tr><th>#</th><th>开始时间</th><th>模型</th><th>结果</th><th class="num">耗时</th><th class="num">首包</th><th class="num">重试调度</th><th>错误与处理</th><th class="num">费用（Sub2API）</th><th class="num">用量（入 / 出）</th></tr></thead>
    <tbody id="reqRows"></tbody></table></div>
  </div>
  <div class="hint" style="text-align:center">数据来自过滤层内存聚合，每秒推送；重启后保留当日累计。原始日志仍可用 node filter.cjs logs 查看。</div>
</main>
</div>
<script>
(function () {
  var ADMIN = '/__codex_filter__';
  var KIND_NAME = {image: '图片超限',resource: '资源归属', rateLimit: '限流', transport: '断流/网关', availability: '无可用渠道'};
  var CODE_NOTE = {http_524: 'HTTP 524 上游响应超时', invalid_prompt: '上游拒绝提示内容（invalid_prompt）',
    thinking_signature_invalid: '上游拒绝历史推理签名', invalid_encrypted_content: '上游拒绝加密历史内容',
    different_azure: '历史状态与上游资源不兼容', rate_limit: '上游限流', stream_incomplete: '断流/超时',
    'response_incomplete:max_output_tokens': 'incomplete / max_output_tokens（比较同请求预算与 usage）',
    upstream_turn_limit_rejected: '上游会话轮次硬限制（未换 ID 重放）',
    request_body_limit: '整份请求体上限', official_cpa_runtime_update_in_progress: '运行时正在更新',
    request_body_buffering_capacity: '上游暂时无法缓冲请求体', server_is_overloaded: '上游过载',
    upstream_response_stream_interrupted: '上游响应流中断',
    upstream_http2_stream_error: '上游 HTTP/2 流错误',
    alb_bad_request: 'ALB 网关 HTML 400', gateway_error: '网关错误', ccswitch_unavailable: 'CC Switch 不可用',
    no_available_channel: '无可用渠道', upstream_failed_without_details: 'response.failed 无详情',
    response_too_large: '响应超大小上限', session_turn_limit_exceeded: '会话轮次上限', context_length_exceeded:'上下文容量超限',
    input_item_limit_exceeded: '输入项上限', source_model_unavailable: '模型暂不可用',
    upstream_http2_stream_error_after_content: '输出后 HTTP/2 断流（不重放）',
    upstream_response_stream_interrupted_after_content: '输出后上游断流（不重放）'};
  var token = '';
  var latestRecent = [];
  try { token = localStorage.getItem('codexFilterToken') || ''; } catch (e) {}
  // Accept legacy bookmarks, then remove the fragment from browser history.
  if (location.hash.length > 1) {
    try { token = decodeURIComponent(location.hash.slice(1)); } catch (_) { token = ''; }
    if (typeof history !== 'undefined') history.replaceState(null, '', location.pathname + location.search);
  }
  function useToken(value) {
    token = value;
    try { localStorage.setItem('codexFilterToken', token); } catch (e) {}
    document.getElementById('login').style.display = 'none';
    document.getElementById('app').style.display = 'block';
  }
  function localToken() {
    return fetch(ADMIN + '/ui/token', {cache:'no-store',mode:'same-origin'}).then(function (response) {
      if (!response.ok) throw new Error('local dashboard unavailable');
      return response.json();
    }).then(function (payload) {
      if (!payload.token || typeof payload.token !== 'string') throw new Error('missing local token');
      return payload.token;
    });
  }
  function manualLogin() {
    document.getElementById('login').style.display = 'block';
    document.getElementById('go').onclick = function () {
      var value = document.getElementById('token').value.trim();
      if (!value) return;
      useToken(value); connect();
    };
    document.getElementById('token').addEventListener('keydown', function (e) { if (e.key === 'Enter') document.getElementById('go').click(); });
  }
  var el = function (id) { return document.getElementById(id); };
  var TURN_WINDOW_URL = '${turnWindowOrigin}';
  var turnProbeSequence = 0, turnProbeController = null;
  function updateTurnWindowPanel(loadFrame) {
    var sequence = ++turnProbeSequence;
    if (turnProbeController) turnProbeController.abort();
    var controller = typeof AbortController === 'function' ? new AbortController() : null;
    turnProbeController = controller;
    var options = {cache: 'no-store', redirect: 'error'};
    if (controller) options.signal = controller.signal;
    var timer = controller && typeof setTimeout === 'function' ? setTimeout(function () { controller.abort(); }, 3000) : null;
    return fetch(TURN_WINDOW_URL + '/health', options).then(function (response) {
      if (!response.ok) throw new Error('轮次窗口服务不可用');
      return response.json();
    }).then(function (health) {
      if (sequence !== turnProbeSequence) return false;
      if (health.ok !== true || health.provider !== 'turn-window' || (controller && controller.signal.aborted)) throw new Error('本机端口不是轮次窗口服务');
      el('turnWindowStatus').textContent = '运行中' + (health.version ? ' · v' + health.version : '');
      el('turnWindowOpenCard').hidden = false;
      el('turnWindowOpen').hidden = false;
      el('turnWindowDetails').hidden = false;
      el('turnWindowStatusCard').className = 'kpi ok';
      el('turnWindowHint').textContent = '展开活动面板可查看轮次折叠、摘要、上限学习与请求结果。此面板与过滤器上方统计分开。';
      var frame = el('turnWindowFrame');
      var revision = String(health.uiRev || health.version || '');
      if ((loadFrame || el('turnWindowDetails').open) &&
          (frame.dataset.loaded !== 'true' || frame.dataset.uiRev !== revision)) {
        frame.src = TURN_WINDOW_URL + '/';
        frame.dataset.loaded = 'true';
        frame.dataset.uiRev = revision;
      }
      return true;
    }).catch(function () {
      if (sequence !== turnProbeSequence) return false;
      var frame = el('turnWindowFrame');
      if (frame.dataset.loaded === 'true') {
        frame.removeAttribute('src');
        delete frame.dataset.loaded;
        delete frame.dataset.uiRev;
      }
      el('turnWindowStatus').textContent = '未加载';
      el('turnWindowOpenCard').hidden = true;
      el('turnWindowOpen').hidden = true;
      el('turnWindowDetails').hidden = true;
      el('turnWindowStatusCard').className = 'kpi';
      el('turnWindowHint').textContent = '菜单 26 可检查已加载插件。独立插件未响应，当前显示本机过滤器记录。';
      return false;
    }).finally(function () {
      if (timer !== null) clearTimeout(timer);
      if (sequence === turnProbeSequence) turnProbeController = null;
    });
  }
  if (typeof fetch === 'function') {
    updateTurnWindowPanel(false);
    setInterval(function () { updateTurnWindowPanel(false); }, 15000);
    el('turnWindowDetails').addEventListener('toggle', function () {
      if (this.open) updateTurnWindowPanel(true);
    });
  }
  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function qualityNote(q) {
    var labels={system:'缺少系统指令',tools:'缺少工具定义',user_min:'用户轮次不足',assistant_min:'助手轮次不足',assistant_max:'助手轮次超限',tool_calls:'工具调用不足'};
    var missing=(Array.isArray(q.missing)?q.missing:[]).map(function(k){return labels[k];}).filter(Boolean);
    return '质量检查 · 用户 ' + fmtInt((q.counts||{}).user) + ' 轮 · 助手 ' + fmtInt((q.counts||{}).assistant) + ' 轮 · 工具 ' + fmtInt(q.tools) + ' 次 · ' + (missing.length?missing.join('、'):'无缺项');
  }
  var fmtInt = function (n) { return (n || 0).toLocaleString('zh-CN'); };
  var fmtSec = function (ms) { return ms == null ? '-' : ms < 10000 ? (ms / 1000).toFixed(2) + 's' : (ms / 1000).toFixed(1) + 's'; };
  var fmtCost = function (n) { return Number.isFinite(n) && n >= 0 ? '$' + n.toFixed(6) : '—'; };
  function fmtBytes(n) {
    if (!n) return '0';
    if (n < 1024) return n + 'B';
    if (n < 1048576) return (n / 1024).toFixed(1) + 'KB';
    return (n / 1048576).toFixed(1) + 'MB';
  }
  function fmtClock(iso) {
    if (!iso) return '-';
    var d = new Date(iso);
    return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2) + ':' + ('0' + d.getSeconds()).slice(-2);
  }
  function fmtMinute(minute) {
    var d = new Date(minute * 60000);
    return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2);
  }
  // The remote observatory enables this and supplies a caller label on each
  // request row; the local dashboard keeps its historical table layout.
  var SHOW_CALLER = false;

  function render(snapshot, state) {
    var t = snapshot.totals;
    el('serviceState').textContent = state && state.state ? state.state : '-';
    el('serviceState').style.color = state && state.state === 'filtering' ? 'var(--ok)' : 'var(--warn)';
    el('upstream').textContent = state && state.upstream ? state.upstream.replace('http://', '') : '-';
    el('fver').textContent = 'v' + (state && state.filterVersion != null ? state.filterVersion : '?');
    el('activeCount').textContent = snapshot.active.length;
    el('clock').textContent = fmtClock(snapshot.generatedAt);
    el('kReqs').textContent = fmtInt(t.requests);
    el('kOk').textContent = fmtInt(t.success);
    el('kFail').textContent = fmtInt(t.failed);
    el('kCancel').textContent = fmtInt(t.canceled);
    el('kRetries').textContent = fmtInt(t.retriesExecuted);
    el('kAvoided').textContent = fmtInt(t.clientErrorsAvoided);
    el('kTtfb').textContent = t.ttfbSamples ? fmtSec(t.ttfbMs / t.ttfbSamples) : '-';
    el('kTokens').textContent = fmtInt(t.inputTokens) + ' / ' + fmtInt(t.outputTokens);
    el('kKept').textContent = fmtInt(t.reasoningKept) + ' / ' + fmtInt(t.reasoningRemoved);
    el('kDegrade').textContent = fmtInt(t.degradedRequests);
    var guard = state && state.contextGuard;
    var guardStats = state && state.stats ? state.stats : {};
    var guardActive = guard && guard.enabled === true;
    var guardLabel = guard ? (guardActive ? '已启用' : (guard.configured ? '待生效' : '未启用')) : '旧版进程';
    el('guardHead').textContent = guardLabel;
    el('guardState').textContent = guardLabel;
    el('guardState').style.color = guardActive ? 'var(--ok)' : 'var(--warn)';
    el('guardSignals').textContent = fmtInt(guardStats.contextGuardSignals || 0);
    el('guardSkipped').textContent = fmtInt(guardStats.contextGuardSkipped || 0);
    el('guardCompactions').textContent = fmtInt(guardStats.nativeCompactionRequests || 0) + ' / ' + fmtInt(guardStats.nativeCompactionCompleted || 0);
    el('guardLimits').textContent = guard ? ((guard.turnLimit || '-') + ' / ' + (guard.inputItemLimit || '-')) : '-';
    el('guardTokens').textContent = guard && guard.autoCompactTokenLimit ? fmtInt(guard.autoCompactTokenLimit) : '-';
    var bufferModels = guard && Array.isArray(guard.bufferModels) ? guard.bufferModels : [];
    var bufferAlwaysModels = guard && Array.isArray(guard.bufferAlwaysModels) ? guard.bufferAlwaysModels : [];
    var bufferMinTurns = guard && Number.isFinite(Number(guard.bufferMinTurns)) ? Number(guard.bufferMinTurns) : 0;
    var catalog = guard && guard.compressionCatalog;
    var availableCatalog = catalog && Array.isArray(catalog.engines) && Array.isArray(catalog.presets);
    el('compressionDetails').hidden = !availableCatalog;
    if (availableCatalog) {
      var activeEngines = catalog.engines.filter(function (item) { return item.enabled && item.available; });
      el('compressionHeadline').textContent = '压缩引擎与预设 · 已启用且可用 ' + activeEngines.length + ' / ' + catalog.engines.length;
      el('compressionPreset').textContent = '构建 ' + String(catalog.commit || '').slice(0, 12) + ' · 当前 ' + catalog.preset + ' · 支持 ' + catalog.presets.join(' / ') + '。启用状态按配置计算，实际命中还要满足请求条件。';
      el('compressionList').textContent = catalog.engines.map(function (item) {
        return (item.enabled ? '已启用' : '未启用') + ' · ' + (item.available ? '可用' : '不可用') + ' · ' + (item.lossy ? '有损' : '无损') + ' · ' + item.id;
      }).join('\\n');
    }
    var compression = guard && guard.compression;
    var compressionOptions = compression && typeof compression === 'object' ? compression : {};
    var minimumSavedBytes = Number.isSafeInteger(Number(compressionOptions.minSavedBytes))
      ? Number(compressionOptions.minSavedBytes) : 128;
    var minimumSavedRatio = Number.isFinite(Number(compressionOptions.minSavedRatio))
      ? Number(compressionOptions.minSavedRatio) : 0.001;
    var bufferHint = (bufferAlwaysModels.length
      ? (' · 输出后失败强制缓冲 ' + bufferAlwaysModels.length + ' 个模型')
      : ' · 当前无输出后失败学习模型')
      + (bufferModels.length
        ? (' · 阈值缓冲 ' + bufferModels.length + ' 个模型，从 ' + fmtInt(bufferMinTurns) + ' 轮起')
        : ' · 当前无阈值缓冲模型');
    var compressionHint = compression && compression.enabled === true
      ? (' · 压缩门槛 max(' + fmtInt(minimumSavedBytes) + 'B, ' + (minimumSavedRatio * 100).toFixed(1) + '%)'
          + ' · 低收益跳过 ' + fmtInt(guardStats.compressionLowGainSkips || 0)
          + ' · 退避跳过 ' + fmtInt(guardStats.compressionBackoffSkips || 0)
          + ' · 低收益探测 ' + fmtInt(guardStats.compressionProbes || 0)
          + ' · 压缩错误 ' + fmtInt(guardStats.compressionErrors || 0)
          + ' · CCR 门控阻塞 ' + fmtInt(guardStats.compressionCcrGateBlocked || 0) + ' 次')
      : ' · compress-core 未启用';
    el('guardHint').textContent = guard
      ? ('配置状态 ' + (guard.status || '-') + ' · 模型范围 ' + ((guard.models && guard.models.length) ? guard.models.join(', ') : '全部模型')
         + ' · agent范围 ' + ((guard.agents && guard.agents.length) ? guard.agents.join(', ') : 'codex')
         + ' · protocol范围 ' + ((guard.protocols && guard.protocols.length) ? guard.protocols.join(', ') : 'responses')
         + ' · overflow模型 ' + (guard.overflowModel || '未配置')
         + (guard.overflowModel ? ('，从 ' + fmtInt(guard.overflowAt || 0) + ' 轮起') : '')
         + bufferHint
         + ' · 缓冲选择 stream ' + fmtInt(guardStats.contextGuardBufferStreamSelections || 0)
         + ' / buffer ' + fmtInt(guardStats.contextGuardBufferBufferedSelections || 0)
         + ' · 响应落盘 ' + fmtInt(guardStats.responseBufferSpills || 0)
         + '（' + fmtInt(guardStats.responseBufferSpillBytes || 0) + ' 字节）'
          + ' · 上游硬限额拒绝 ' + (guardStats.contextGuardLimitRejections == null ? '当前运行版未提供' : fmtInt(guardStats.contextGuardLimitRejections))
          + ' · 紧急裁剪 ' + fmtInt(guardStats.contextGuardInputTrims || 0)
          + ' · 本地折叠 ' + fmtInt(guardStats.contextGuardLocalFolds || 0)
          + ' · 本地压缩回退 ' + fmtInt(guardStats.nativeCompactionLocalFallbacks || 0)
          + ' · 去嵌套密文 ' + fmtInt(guardStats.removedEncryptedParts || 0)
          + ' · 窗口容量 ' + fmtInt(state.contextGuardWindows || 0) + '/'
          + (state.contextGuardWindowLimit != null ? fmtInt(state.contextGuardWindowLimit) : '旧版未提供')
          + ' · 会话亲和 ' + fmtInt(state.sessionAffinityEntries || 0) + '/'
          + (state.sessionAffinityLimit != null ? fmtInt(state.sessionAffinityLimit) : '旧版未提供')
         + ' · compress-core 命中 ' + fmtInt(guardStats.compressedRequests || 0)
         + '（节省 ' + fmtInt(guardStats.compressedBytesSaved || 0) + ' 字节，跳过 '
         + fmtInt(guardStats.compressionSkipped || 0) + '，CCR 持久替换 '
         + fmtInt(guardStats.compressionCcrReplacements || 0) + ' 块）'
          + compressionHint
           + ' · 达到已配置或已学习的上游限制前发送原生压缩信号；不假定各渠道共用轮数。硬限额拒绝不会换会话 ID 自动重放；无输出且历史可安全折叠时会先做一次本地折叠重试，原生压缩被拒则改用本地摘要续接。详情见最近请求和错误分类。')
      : '当前过滤器进程可能早于守卫代码启动；从 CPA 工具箱重新启动过滤器后会显示真实状态与计数。';

    var active = el('activeList'); active.innerHTML = '';
    el('activeCard').style.display = snapshot.active.length ? 'block' : 'none';
    var PHASE = {waiting: ['等待上游', 'b-running'], backoff: ['退避等待重试', 'b-warn'], streaming: ['流式输出中', 'b-success']};
    snapshot.active.forEach(function (r) {
      var phase = PHASE[r.phase] || [r.phase, 'b-running'];
      var div = document.createElement('div');
      div.style.cssText = 'display:flex;gap:10px;align-items:center;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.05);flex-wrap:wrap';
      div.innerHTML = '<span class="mono">#' + esc(r.id) + '</span>' +
        '<span class="badge ' + phase[1] + '">' + esc(phase[0]) + '</span>' +
        '<span class="hint">' + esc(r.model || '未知模型') + (r.kinds.length ? ' · 已触发重试: ' + esc(r.kinds.map(function (k) { return KIND_NAME[k] || k; }).join(',')) : '') + (r.degraded ? ' · 已降级' : '') + '</span>' +
        '<span class="mono" style="margin-left:auto">' + fmtSec(r.elapsedMs) + '</span>';
      active.appendChild(div);
    });

    renderRate(snapshot.series);
    renderLatency(snapshot.series);
    renderTokens(snapshot.series);
    renderErrors(snapshot);
    renderRetry(snapshot);
    renderHist(el('histTtfb'), snapshot.ttfb, 'var(--accent)', 'ms');
    var merged = snapshot.total.counts.map(function (c, i) { return c + (snapshot.totalFailed.counts[i] || 0); });
    renderHist(el('histTotal'), {bounds: snapshot.total.bounds, counts: merged}, 'var(--violet)', 's');
    latestRecent = snapshot.recent || [];
    renderRequests(latestRecent);
    renderLocalTurns(latestRecent, guard || {}, guardStats);
    renderObserver(state && state.observer, snapshot);
  }

  var focusLearning = /[?&]view=learning(?:&|$)/.test(location.search || '');
  var OBS_KIND = {
    session_turn_limit: '回合上限', input_item_limit: '输入项上限', text_only: '仅接受文本',
    image_limit: '图片字节上限', native_compaction_rejected: '原生压缩被拒',
    compaction_unsupported: '不支持上下文压缩', source_model_unavailable: '账号缺少模型',
    request_body_limit: '整份请求体上限', official_cpa_runtime_update_in_progress: '运行时正在更新',
      request_body_buffering_capacity: '请求体缓冲容量耗尽', max_output_tokens: '单次输出未完成',
    overloaded: '上游过载', auth_unavailable: '认证不可用', http2_stream_error: 'HTTP/2 断流',
    stream_interrupted: '响应流中断', stream_timeout: '响应流超时', stream_disconnected: '完成前断连',
    thinking_signature_invalid: '加密历史签名失效', invalid_encrypted_content: '加密历史内容无效',
    gateway_timeout_524: '网关 524 超时', gateway_timeout_504: '网关 504 超时', business_limit: '账户或业务额度限制',
    context_limit: '上下文容量', compaction_interrupted: '压缩中断', generic_upstream_400: '通用 400',
    upstream_error_502: '上游 502', service_unavailable: '服务暂不可用', upstream_400: '上游 400',
    upstream_error: '上游错误', rate_limit: '限流'
  };
  var OBS_SOURCE = {'sub2api-ops': '运维接口', 'screenshot-seed': '历史截图', 'codex-session': '本机日志'};
  function obsTable(headers, values, empty) {
    if (!values.length) return '<div class="hint">' + empty + '</div>';
    return '<table><thead><tr>' + headers.map(function (v) { return '<th>' + esc(v) + '</th>'; }).join('') +
      '</tr></thead><tbody>' + values.map(function (row) {
        return '<tr>' + row.map(function (value, index) {
          return '<td data-label="' + esc(headers[index] || '') + '">' + esc(value == null ? '—' : String(value)) + '</td>';
        }).join('') + '</tr>';
      }).join('') + '</tbody></table>';
  }
  function renderObserver(observer, snapshot) {
    if (!observer || observer.status == null) {
      el('observerLocalPanel').hidden = true;
      el('observerLocalErrors').innerHTML = '';
      el('observerStatus').textContent = '未运行';
      el('observerStatus').style.color = 'var(--warn)';
      el('observerCodexErrors').textContent = '0';
      el('observerLinks').textContent = '0';
      el('observerChannelsCount').textContent = '0';
      el('observerEvidenceCount').textContent = '0';
      el('observerRetryEffect').textContent = '-';
      el('observerHint').textContent = '实时学习器尚未运行。请在 CPA 工具箱选择 29 立即学习；开启智能分流后守护进程会定时刷新。';
      el('observerChannels').innerHTML = '<div class="hint">尚无渠道学习记录</div>';
      el('observerLinksTable').innerHTML = '<div class="hint">尚无 Codex 报错与上游账号的关联</div>';
      el('observerEvidence').innerHTML = '<div class="hint">尚无学习证据</div>';
      return;
    }
    var statusText = ({ready: '运行中', degraded: '部分来源', error: '来源不可用', 'not-started': '未运行'})[observer.status] || observer.status;
    var codexSource = observer.sources && observer.sources.codexSessions || {};
    var asOf = Date.parse(observer.generatedAt || observer.updatedAt);
    var elapsed = (Date.parse(snapshot.generatedAt) || Date.now()) - asOf;
    // A local scan normally runs once a minute. A remote policy file can
    // legitimately be unchanged for days and has no local scanner heartbeat.
    var stale = !SHOW_CALLER && (!Number.isFinite(elapsed) || elapsed > 3*60000 || elapsed < -60000);
    if (SHOW_CALLER && observer.status === 'ready') statusText = '学习文件可用';
    else if (stale && observer.status !== 'not-started') statusText = '快照过期';
    else if (codexSource.pendingFiles && observer.status === 'ready') statusText = '待续读';
    else if (observer.status === 'ready') statusText = '已更新';
    el('observerStatus').textContent = statusText;
    el('observerStatus').style.color = !stale && !codexSource.pendingFiles && observer.status === 'ready' ? 'var(--ok)' : 'var(--warn)';
    var counts = observer.counts || {};
    var totals = snapshot.totals || {};
    var windowHours = Number(observer.lookbackHours) || 24;
    var windowEnd = Date.parse(observer.generatedAt || observer.updatedAt) || Date.now();
    function inObserverWindow(row) {
      var at = Date.parse(row && row.at);
      return at >= windowEnd - windowHours * 3600000 && at <= windowEnd;
    }
    var windowErrors = (observer.codexErrors || []).filter(inObserverWindow);
    var windowLinks = (observer.links || []).filter(inObserverWindow);
    el('observerLocalPanel').hidden = SHOW_CALLER;
    var localRows = SHOW_CALLER ? [] : windowErrors.slice(0,20).map(function (row) {
      var usage=row.kind==='max_output_tokens' && row.responseUsage;
      var note=usage && [usage.input,usage.output,usage.total].every(Number.isSafeInteger)
        ? '输入 '+fmtInt(usage.input)+' · 输出 '+fmtInt(usage.output)+' · 总计 '+fmtInt(usage.total)
          +'（'+(usage.verifiedDelta?'与累计差一致':'单条记录')+'，未推定输出预算）' : '—';
      return [new Date(row.at).toLocaleString('zh-CN',{hour12:false}),row.model || '模型未知',OBS_KIND[row.kind] || '其他',note];
    });
    el('observerLocalErrors').innerHTML = SHOW_CALLER ? '' : obsTable(['本机时间','模型','类型','本次响应用量'],localRows,'此窗口未留存本机错误');
    el('observerCodexErrors').textContent = fmtInt(windowErrors.length);
    el('observerLinks').textContent = fmtInt(windowLinks.length);
    el('observerChannelsCount').textContent = fmtInt(Object.keys(observer.channels || {}).length);
    el('observerEvidenceCount').textContent = fmtInt(counts.evidence || 0);
    el('observerRetryEffect').textContent = fmtInt(totals.capabilityRetryRecovered || 0) + ' / ' + fmtInt(totals.capabilityRetryFailed || 0);
    var sources = observer.sources || {};
    var codex = sources.codexSessions || {};
    var admin = sources.sub2apiOps || {};
    var cc = sources.ccSwitch || {};
    var filterLog = sources.filterLog || {};
    var stamp = Number.isFinite(asOf) ? new Date(asOf).toISOString() : '未知';
    var hint = (stale ? '快照过期或时间异常，菜单 29 可刷新。' : '') + '窗口截至 ' + stamp + ' · Codex 扫描 ' + fmtInt(codex.filesScanned || 0) + ' 文件，本次新增 '
      + fmtInt(codex.errorsThisScan || 0) + ' 条 · 近 ' + fmtInt(windowHours) + ' 小时窗口内留存 '
      + fmtInt(windowErrors.length) + ' 条，历史留存 ' + fmtInt((observer.codexErrors || []).length)
      + ' 条，累计 ' + fmtInt(counts.codexErrors || 0) + ' 条 · CC Switch 最近同步 ' + (cc.lastSyncAt ? fmtClock(cc.lastSyncAt) : '未发现')
      + ' · 过滤器原生压缩失败 ' + fmtInt(filterLog.nativeCompactionFailures || 0)
      + ' · Sub2API ' + (admin.reachable ? ('累计读取 ' + fmtInt(counts.adminRecords || 0) + ' 条，补详情 ' + fmtInt(counts.adminDetails || 0) + ' 条（本次新增 ' + fmtInt(admin.errorsThisScan || 0) + '）' + (admin.detailPending ? '，待补 ' + fmtInt(admin.detailPending) + ' 条' : '')) : ('未读取' + (admin.message ? '（' + admin.message + '）' : '')));
    if (codex.pendingFiles || codex.oversizedLines || codex.readErrors || codex.filesDeferred) {
      hint += ' · 待续读 ' + fmtInt(codex.pendingFiles || 0) + ' 文件，' + fmtInt(codex.pendingBytes || 0)
        + ' 字节，延后 ' + fmtInt(codex.filesDeferred || 0) + ' 文件，跳过超长行 ' + fmtInt(codex.oversizedLines || 0)
        + '，读取失败 ' + fmtInt(codex.readErrors || 0);
    }
    if (!admin.reachable && admin.detailPending) hint += ' · 仍待补 ' + fmtInt(admin.detailPending) + ' 条';
    if (Number.isFinite(Date.parse(admin.windowEnd))) hint += ' · 运维窗口截至 ' + new Date(admin.windowEnd).toISOString();
    if (admin.nextPage) hint += ' · 下次从第 ' + fmtInt(admin.nextPage) + ' 页续读';
    if (admin.pageTruncated || admin.backlogDropped) hint += ' · 运维来源不完整，分页截断 ' + (admin.pageTruncated?'是':'否') + '，积压超过容量 ' + fmtInt(admin.backlogDropped || 0);
    if (totals.compactionLocalDelivered) hint += ' · 本地摘要交付 ' + fmtInt(totals.compactionLocalDelivered) + ' 次（不计入上游恢复）';
    if (totals.compactionRetryRequests) {
      hint += ' · 原生压缩 400 重试恢复/失败 ' + fmtInt(totals.compactionRetryRecovered || 0) + '/' + fmtInt(totals.compactionRetryFailed || 0);
    }
    var missingHosts = observer.localConfig && Array.isArray(observer.localConfig.observedHostsNotInLocal)
      ? observer.localConfig.observedHostsNotInLocal : [];
    var retries = sources.codexRetries;
    if (retries) hint += retries.available
      ? ' · 客户端重试（近 ' + fmtInt(windowHours) + ' 小时留存' + (retries.truncated ? '，已截断' : '') + '）'
        + fmtInt(retries.events) + ' 条，识别 ' + fmtInt(retries.turns) + ' 轮，生成 ' + fmtInt(retries.sampling)
        + '，本地压缩 ' + fmtInt(retries.localCompaction)
        + '，连接发送失败 ' + fmtInt(retries.connectionFailed || 0) + '，最长退避 ' + fmtInt(retries.maxConnectionDelayMs || 0) + ' ms'
        + '，其他 ' + fmtInt(retries.other)
        + '，最高序号 ' + fmtInt(retries.highestRetry) + '，达到上限 ' + fmtInt(retries.atLimit) + ' 条'
        + (retries.lastAt ? '，最近 ' + fmtClock(retries.lastAt) : '') + '。仅统计重试，无法判断最终结果。'
      : ' · 客户端重试记录未采集或暂不可读';
    if (missingHosts.length) hint += ' · 本地 config/accounts 未包含已观测渠道：' + missingHosts.join(', ');
    el('observerHint').textContent = hint;
    var channelRows = Object.values(observer.channels || {}).sort(function (a, b) {
      return String(b.lastSeenAt || '').localeCompare(String(a.lastSeenAt || ''));
    }).map(function (channel) {
      var caps = [];
      if (channel.textOnly) caps.push('仅文本');
      if (channel.nativeCompactionUnsupported) caps.push('不支持原生压缩');
    if (channel.newSessionRequired) caps.push('上游不支持原生压缩');
      if (channel.imageLimitBytes) caps.push('单图上限 ' + fmtInt(channel.imageLimitBytes) + 'B');
      if (channel.bodyLimitBytes) caps.push((channel.bodyLimitFloor ? '整包上限下界 ' : '整包上限 ') + fmtInt(channel.bodyLimitBytes) + 'B（仅观察）');
      if (channel.hardTurnLimit) caps.push('回合上限 ' + fmtInt(channel.hardTurnLimit));
      if (channel.hardInputItemLimit) caps.push('输入项上限 ' + fmtInt(channel.hardInputItemLimit));
      if (channel.unavailableModels && channel.unavailableModels.length) caps.push('缺少模型 ' + channel.unavailableModels.join('/'));
      var errorCount = Object.values(channel.counts || {}).reduce(function (a, b) { return a + (Number(b) || 0); }, 0);
      return [channel.host, caps.length ? caps.join('；') : '仅错误计数', (channel.models || []).join(', ') || '—',
        channel.lastSeenAt ? fmtClock(channel.lastSeenAt) : '—', fmtInt(errorCount)];
    });
    el('observerChannels').innerHTML = obsTable(['渠道','状态 / 能力','模型','最近证据','错误计数'], channelRows, '尚无渠道学习记录');
    var linkRows = windowLinks.slice(0, 20).map(function (link) {
      return [link.at ? fmtClock(link.at) : '—', (link.session || '').slice(0, 8) || '—', link.model || '—',
        link.host || '账号未知', link.evidenceId != null ? '#' + link.evidenceId : '—',
        OBS_KIND[link.kind] || link.kind || '—'];
    });
    el('observerLinksTable').innerHTML = obsTable(['时间','本机会话','模型','上游渠道','上游证据','类型'], linkRows,
      '尚无本机 Codex 报错与上游账号的关联');
    var evidenceRows = (observer.recentEvidence || []).slice(0, 24).map(function (item) {
      return [item.at ? fmtClock(item.at) : '—', OBS_SOURCE[item.source] || item.source || '—',
        item.host || '账号未知', item.model || '—', OBS_KIND[item.kind] || item.kind || '—',
        item.detail || '—'];
    });
    el('observerEvidence').innerHTML = obsTable(['时间','来源','渠道','模型','类型','说明'], evidenceRows, '尚无学习证据');
    if (focusLearning) {
      focusLearning = false;
      el('observerCard').scrollIntoView({block: 'start'});
    }
  }

  function svgOpen(height) { return '<svg viewBox="0 0 600 ' + height + '" preserveAspectRatio="none" style="height:' + height + 'px">'; }
  function chartFrame(height, pad) {
    return '<line x1="' + pad + '" y1="' + (height - 16) + '" x2="596" y2="' + (height - 16) + '" stroke="rgba(255,255,255,.12)"/>';
  }
  function renderRate(rows) {
    var H = 170, pad = 8, W = 600, bottom = H - 16, top = 6;
    var max = 4;
    rows.forEach(function (r) { max = Math.max(max, r.started, r.retries); });
    var bw = rows.length ? Math.max(2, (W - 20) / rows.length - 2) : 0;
    var html = svgOpen(H) + chartFrame(H, pad);
    rows.forEach(function (r, i) {
      var x = 12 + i * ((W - 20) / rows.length);
      var scale = function (v) { return Math.min(1, v / max) * (bottom - top); };
      var parts = [['success', 'var(--ok)'], ['failed', 'var(--bad)'], ['canceled', 'var(--cancel)']];
      var y = bottom;
      parts.forEach(function (p) {
        var h = scale(r[p[0]]);
        if (h > 0) { y -= h; html += '<rect x="' + x + '" y="' + y + '" width="' + bw + '" height="' + h + '" fill="' + p[1] + '" opacity=".85"/>'; }
      });
    });
    if (rows.length > 1) {
      var pts = rows.map(function (r, i) {
        var x = 12 + i * ((W - 20) / rows.length) + bw / 2;
        return x + ',' + (bottom - Math.min(1, r.retries / max) * (bottom - top));
      }).join(' ');
      html += '<polyline points="' + pts + '" fill="none" stroke="var(--warn)" stroke-width="1.5" opacity=".9"/>';
    }
    var labelEvery = Math.ceil(rows.length / 6);
    rows.forEach(function (r, i) {
      if (i % labelEvery) return;
      html += '<text x="' + (12 + i * ((W - 20) / rows.length)) + '" y="' + (H - 3) + '">' + fmtMinute(r.minute) + '</text>';
    });
    html += '<text x="596" y="12" text-anchor="end">峰值 ' + max + '</text></svg>';
    el('chartRate').innerHTML = rows.length ? html : '<div class="empty">暂无数据，等待请求…</div>';
  }

  function renderLines(rows, series, maxMs, color) {
    var H = 170, bottom = 154, top = 6, W = 600;
    var html = svgOpen(H) + '<line x1="8" y1="' + bottom + '" x2="596" y2="' + bottom + '" stroke="rgba(255,255,255,.12)"/>';
    var grid = [0.25, 0.5, 0.75];
    grid.forEach(function (g) {
      var y = bottom - g * (bottom - top);
      html += '<line x1="8" y1="' + y + '" x2="596" y2="' + y + '" stroke="rgba(255,255,255,.05)"/>';
      html += '<text x="10" y="' + (y - 3) + '">' + fmtSec(maxMs * g) + '</text>';
    });
    series.forEach(function (s) {
      var points = [];
      rows.forEach(function (r, i) {
        if (!s.pick(r)) return;
        var x = 12 + i * ((W - 20) / Math.max(1, rows.length));
        var v = s.pick(r) / Math.max(1, s.count(r));
        var y = bottom - Math.min(1, v / maxMs) * (bottom - top);
        points.push([x, +y.toFixed(1)]);
      });
      if (points.length === 1) {
        html += '<circle cx="' + points[0][0] + '" cy="' + points[0][1] + '" r="4" fill="' + color[s.i] + '"/>';
      } else if (points.length > 1) {
        html += '<polyline points="' + points.map(function (p) { return p[0] + ',' + p[1]; }).join(' ')
          + '" fill="none" stroke="' + color[s.i] + '" stroke-width="1.6"/>';
      }
    });
    var labelEvery = Math.ceil(rows.length / 6);
    rows.forEach(function (r, i) {
      if (i % labelEvery) return;
      html += '<text x="' + (12 + i * ((W - 20) / Math.max(1, rows.length))) + '" y="' + (H - 3) + '">' + fmtMinute(r.minute) + '</text>';
    });
    return html + '</svg>';
  }
  function renderLatency(rows) {
    var live = rows.filter(function (r) { return r.totalSamples || r.ttfbSamples; });
    if (!live.length) { el('chartLatency').innerHTML = '<div class="empty">暂无数据</div>'; return; }
    var maxMs = 1000;
    rows.forEach(function (r) {
      if (r.ttfbSamples) maxMs = Math.max(maxMs, r.ttfbMs / r.ttfbSamples);
      if (r.totalSamples) maxMs = Math.max(maxMs, r.totalMs / r.totalSamples);
    });
    maxMs *= 1.2;
    el('chartLatency').innerHTML = renderLines(rows, [
      {i: 0, pick: function (r) { return r.ttfbSamples ? r.ttfbMs : 0; }, count: function (r) { return r.ttfbSamples || 1; }},
      {i: 1, pick: function (r) { return r.totalSamples ? r.totalMs : 0; }, count: function (r) { return r.totalSamples || 1; }}
    ], maxMs, ['var(--accent)', 'var(--violet)']);
  }
  function renderTokens(rows) {
    var max = 1;
    rows.forEach(function (r) { max = Math.max(max, r.inputTokens, r.outputTokens); });
    var H = 170, bottom = 154, top = 6, W = 600;
    var html = svgOpen(H) + '<line x1="8" y1="' + bottom + '" x2="596" y2="' + bottom + '" stroke="rgba(255,255,255,.12)"/>';
    [['inputTokens', 'var(--cyan)'], ['outputTokens', 'var(--violet)']].forEach(function (s) {
      var pts = '12,' + bottom + ' ';
      rows.forEach(function (r, i) {
        var x = 12 + i * ((W - 20) / Math.max(1, rows.length));
        pts += x + ',' + (bottom - Math.min(1, r[s[0]] / max) * (bottom - top)) + ' ';
      });
      pts += '596,' + bottom;
      html += '<polygon points="' + pts + '" fill="' + s[1] + '" opacity=".18"/>';
      var line = '';
      rows.forEach(function (r, i) {
        var x = 12 + i * ((W - 20) / Math.max(1, rows.length));
        line += (line ? ' ' : '') + x + ',' + (bottom - Math.min(1, r[s[0]] / max) * (bottom - top));
      });
      if (rows.length) html += '<polyline points="' + line + '" fill="none" stroke="' + s[1] + '" stroke-width="1.4"/>';
    });
    var labelEvery = Math.ceil(rows.length / 6);
    rows.forEach(function (r, i) {
      if (i % labelEvery) return;
      html += '<text x="' + (12 + i * ((W - 20) / Math.max(1, rows.length))) + '" y="' + (H - 3) + '">' + fmtMinute(r.minute) + '</text>';
    });
    html += '<text x="596" y="12" text-anchor="end">峰值 ' + fmtInt(max) + '</text></svg>';
    el('chartTokens').innerHTML = rows.length ? html : '<div class="empty">暂无数据</div>';
  }

  function renderErrors(s) {
    var kinds = Object.entries(s.errorsByKind);
    var max = 1;
    kinds.forEach(function (k) { max = Math.max(max, k[1]); });
    var colors = {resource: 'var(--warn)', rateLimit: 'var(--bad)', transport: 'var(--accent)', availability: 'var(--violet)', other: 'var(--cancel)'};
    el('errKinds').innerHTML = kinds.length ? kinds.sort(function (a, b) { return b[1] - a[1]; }).map(function (k) {
      var pct = Math.round(k[1] / max * 100);
      return '<div class="bar-row"><span>' + esc(KIND_NAME[k[0]] || k[0]) + '</span><div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;background:' + (colors[k[0]] || 'var(--cancel)') + '"></div></div><span class="num" style="text-align:right">' + fmtInt(k[1]) + '</span></div>';
    }).join('') : '<div class="empty">没有错误，运行顺畅</div>';
    var codes = Object.entries(s.errorsByCode).sort(function (a, b) { return b[1] - a[1]; }).slice(0, 12);
    el('errCodes').innerHTML = codes.map(function (c) {
      return '<tr><td class="mono" title="' + esc(CODE_NOTE[c[0]] || '') + '">' + esc(c[0]) + '</td><td class="num">' + fmtInt(c[1]) + '</td></tr>';
    }).join('') || '<tr><td colspan="2" class="empty">无</td></tr>';
  }

  function renderRetry(s) {
    var rows = Object.entries(s.retry).map(function (entry) {
      var k = entry[1];
      var settled = k.recoveredRequests + k.exhaustedRequests;
      var rate = settled ? Math.round(100 * k.recoveredRequests / settled) : null;
      return '<tr><td>' + esc(KIND_NAME[entry[0]] || entry[0]) + '</td><td class="num">' + fmtInt(k.scheduled) + '</td><td class="num">' + fmtInt(k.executed) + '</td><td class="num" style="color:var(--ok)">' + fmtInt(k.recoveredRequests) + '</td><td class="num" style="color:var(--bad)">' + fmtInt(k.exhaustedRequests) + '</td><td class="num">' + (rate == null ? '-' : rate + '%') + '</td><td class="num">' + fmtSec(k.waitMs) + '</td></tr>';
    });
    el('retryTable').innerHTML = '<table><thead><tr><th>类别</th><th class="num">调度</th><th class="num">执行</th><th class="num">恢复</th><th class="num">耗尽</th><th class="num">恢复占比</th><th class="num">计划等待</th></tr></thead><tbody>' +
      rows.join('') + '</tbody></table>' +
      '<div class="hint" style="margin-top:8px">传输异常 <b>' + fmtInt(s.totals.transportEvents || 0) + '</b> 次，涉及 <b>' + fmtInt(s.totals.transportRequests || 0) + '</b> 个请求。重试成功 ' + fmtInt(s.totals.transportRecovered || 0) + '，失败 ' + fmtInt(s.totals.transportFailed || 0) + '，耗尽 ' + fmtInt(s.totals.transportExhausted || 0) + '，取消 ' + fmtInt(s.totals.transportCanceled || 0) + '。耗尽与失败可重叠。</div>' +
      '<div class="hint" style="margin-top:8px">恢复占比 = 恢复 ÷ (恢复+耗尽)，不含取消及其他终止；同一请求可涉及多个类别。重试并最终成功 <b>' + fmtInt(s.totals.clientErrorsAvoided) + '</b> 次；计划等待 <b>' + fmtSec(s.totals.retryWaitMs) + '</b>，取消前未等满也计入。</div>';
  }

  function renderHist(target, hist, color, unit) {
    var counts = hist.counts, bounds = hist.bounds;
    var labels = bounds.map(function (b) { return unit === 's' ? (b / 1000) + 's' : b >= 1000 ? (b / 1000) + 's' : b + 'ms'; });
    var names = ['≤' + labels[0]];
    for (var i = 1; i < labels.length; i++) names.push(labels[i - 1] + '~' + labels[i]);
    names.push('>' + labels[labels.length - 1]);
    var max = 1, sum = 0;
    counts.forEach(function (c) { max = Math.max(max, c); sum += c; });
    var html = counts.map(function (c, i) {
      var pct = Math.round(c / max * 100);
      var share = sum ? Math.round(100 * c / sum) : 0;
      return '<div class="bar-row" title="' + names[i] + '"><span style="font-size:11px">' + names[i] + '</span><div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;background:' + color + '"></div></div><span style="text-align:right;font-size:11px">' + fmtInt(c) + ' (' + share + '%)</span></div>';
    }).join('');
    target.innerHTML = sum ? html : '<div class="empty">暂无数据</div>';
  }

  var focusTurns = /[?&]view=turns(?:&|$)/.test(location.search || '');
  function renderLocalTurns(recent, guard, stats) {
    var defaults = stats.routeHeaderDefault === true ? '默认透传' : stats.routeHeaderDefault === false ? '默认过滤' : '构建证据未知';
    var imageDefaults = stats.imageRetryHeaderDefault === true ? '默认透传' : stats.imageRetryHeaderDefault === false ? '默认过滤' : '构建证据未知';
    var observed = stats.observedChannelResponses == null ? '—' : fmtInt(stats.observedChannelResponses);
    var unbound = stats.unboundResponses == null ? '—' : fmtInt(stats.unboundResponses);
    el('routeEvidence').textContent = '本次启动后，收到渠道标识 ' + observed + ' 次，缺少标识 ' + unbound +
      ' 次。按上游响应计数，包含重试。构建时 Sub2API 源码对 x-cpa-route-id ' + defaults +
      '，对 x-cpa-image-retried ' + imageDefaults + '。本机按实际响应学习，缺少标识时仅关联会话窗口。' +
      ' 退避策略来源 ' + (({active:'当前构建',previous:'上一有效构建',missing:'缺失，仅遵循服务端等待时间'})[stats.retrySource] || '未报告') +
      '。主动折叠 ' + fmtInt(stats.plannedWindows || 0) + ' 次，上游报告图片重试 ' + fmtInt(stats.upstreamImageRetries || 0) + ' 次。';
    var compact = recent.filter(function (r) {return r.nativeCompaction;});
    var folded = recent.filter(function (r) {return r.context && r.context.removed > 0;});
    var activity = recent.filter(function (r) {
      var c = r.context || {};
      return r.nativeCompaction || c.quality || c.privacyChanges || c.compression === 'applied' || c.tokenRejected || c.signaled || c.imageCount || c.removed || c.hardTurnLimit || c.hardInputItemLimit || c.hardContextTokens || c.capabilityRetry || c.compactionRetry || c.compactionLocalFallback || r.incomplete || r.transport;
    });
    var done = function (rows) {return rows.filter(function (r) {return r.outcome === 'success';}).length + ' / ' + rows.length;};
    el('localTurnSignals').textContent = recent.filter(function (r) {return r.context && r.context.signaled;}).length;
    var nativeCompleted = compact.filter(function (r) {
      return r.outcome === 'success' && !r.incomplete && !(r.context && r.context.compactionLocalFallback);
    });
    el('localTurnComplete').textContent = nativeCompleted.length + ' / ' + compact.length;
    el('localTurnFolds').textContent = done(folded);
    el('localTurnIncomplete').textContent = recent.filter(function (r) {return r.incomplete && r.incomplete.reason === 'max_output_tokens';}).length;
    function table(headers, values, empty) {
      if (!values.length) return '<div class="hint">' + empty + '</div>';
      return '<table><thead><tr>' + headers.map(function (v) {return '<th>' + esc(v) + '</th>';}).join('') +
        '</tr></thead><tbody>' + values.map(function (row) {return '<tr>' + row.map(function (v, index) {
          return '<td data-label="' + esc(headers[index] || '') + '">' + esc(v == null ? '—' : String(v)) + '</td>';
        }).join('') + '</tr>';}).join('') + '</tbody></table>';
    }
    var policies = [];
    function addRules(rules, scope) {
      Object.keys(rules || {}).sort().forEach(function (model) {
        var r = rules[model] || {};
        if (!(r.hardTurnLimit || r.hardInputItemLimit || r.hardContextTokens || r.inputItemLimit || r.turnLimit)) return;
        policies.push([model,scope,r.hardTurnLimit,r.turnLimit,r.hardInputItemLimit,r.inputItemLimit,r.hardContextTokens]);
      });
    }
    addRules(guard.modelPolicies, '模型');
    Object.values(guard.accountPolicies || {}).forEach(function (rules, i) {addRules(rules, '渠道 ' + (i+1));});
    (guard.windowLimits || []).forEach(function (rule, i) {
      if (rule && rule.model) addRules({[rule.model]:rule}, '会话窗口 ' + (i+1));
    });
    el('learnedTurnRules').innerHTML = table(['模型','范围','回复上限','轮次预警','输入上限','输入预警','窗口上限（tokens）'],policies,'尚无明确的上游限额记录');
    var rows = activity.slice(-20).reverse().map(function (r) {
      var c=r.context || {}, notes=[];
      if (r.nativeCompaction) notes.push('原生压缩');
      if (c.quality) notes.push(qualityNote(c.quality));
      if (c.privacyChanges) notes.push('历史脱敏 ' + fmtInt(c.privacyChanges) + ' 处');
      if (c.signaled) notes.push('已发信号');
      if (c.capabilityRetry) notes.push('仅文本账号 400 重试 ' + c.capabilityRetry + ' 次');
      if (c.compactionLocalFallback) notes.push(r.outcome === 'success' && !r.incomplete ? '本地摘要已交付' : '已尝试本地摘要');
      if (c.compactionRetry) notes.push('原生压缩 400 重试 ' + c.compactionRetry + ' 次');
      if (c.imageCount) notes.push('超限图片重试 · ' + c.imageCount + ' 张');
      if (c.hardTurnLimit || c.hardInputItemLimit || c.hardContextTokens) notes.push('记录上限');
      if (c.tokenRejected) notes.push('上游拒绝窗口容量');
      if (c.compression==='applied') notes.push('历史压缩 · 节省 ' + fmtInt(c.savedBytes || 0) + ' B · CCR ' + fmtInt(c.ccrReplacements || 0) + ' 处');
      if (c.planned) notes.push('主动折叠');
      if (c.reactive) notes.push('拒绝后折叠');
      if (c.removed) notes.push((c.mode==='verbatim'?'原文合并':c.mode==='excerpts'?'历史摘录':'折叠') + ' · 减少 ' + c.removed + ' 项');
      if (c.partial) notes.push('部分折叠' + (c.partialCount ? ' · 摘录 ' + c.partialCount + ' 轮' : ''));
      if (c.omitted) notes.push('省略 ' + c.omitted);
      if (r.incomplete) notes.push('未完成 · ' + r.incomplete.reason);
      if (r.transport) notes.push(r.recovered ? '重试成功' : '连接异常');
      return [r.id,r.model,c.turns,c.sentItems != null && c.inputItems != null ? c.inputItems + ' → ' + c.sentItems : c.inputItems,notes.join('、'),({success:'成功', failed:'失败', canceled:'取消', interrupted:'中断'})[r.outcome] || '处理中'];
    });
    el('localTurnRows').innerHTML = table(['编号','模型','回复轮次','原始输入 → 实发项','处理','结果'],rows,'暂未发生折叠、压缩、截断或断流');
    if (focusTurns) {focusTurns=false; el('turnWindowCard').scrollIntoView({block:'start'});}
  }

  function renderRequests(recent) {
    var query = (el('reqSearch')?.value || '').trim().toLowerCase();
    var outcome = el('reqOutcome')?.value || '';
    var filtered = recent.filter(function (r) {
      var matchesQuery = !query || [r.id, r.model, r.filterRoute, r.caller && r.caller.label, r.caller && r.caller.keyName]
        .concat(r.codes || []).join(' ').toLowerCase().includes(query);
      return matchesQuery && (!outcome || r.outcome === outcome);
    });
    var rows = filtered.slice().reverse().map(function (r) {
      var badge = r.outcome ? ({success: ['成功', 'b-success'], failed: ['失败', 'b-failed'], canceled: ['取消', 'b-canceled'], interrupted: ['中断', 'b-warn']}[r.outcome] || [r.outcome, '']) : ['进行中', 'b-running'];
      var errors = r.codes.length ? r.codes.map(function (c) { return CODE_NOTE[c] || c; }).join('、') : (r.degraded ? '报错后已降级重试' : '');
      var retryNote = r.retries ? r.retries + '次(' + r.kinds.map(function (k) { return KIND_NAME[k] || k; }).join(',') + ')' : '-';
      var ctx = r.context || {}, inc = r.incomplete, usage = inc || r.tokens;
      var num = function (n) { return Number.isSafeInteger(n) ? fmtInt(n) : '—'; };
      var budget = r.maxOutputTokens != null ? num(r.maxOutputTokens) : (r.budgetKnown && r.filterRoute !== 'non-responses' ? '跟随上游默认' : '—');
      var costCell = '<span class="hint">—</span>';
      if (r.cost) {
        costCell = '<span class="cost-main">' + esc(fmtCost(r.cost.actualCost)) + '</span>' +
          (r.cost.longContext ? ' <span class="cost-long">长上下文</span>' : '') +
          (r.cost.accountCost != null ? '<div class="cost-account">A ' + esc(fmtCost(r.cost.accountCost)) + '</div>' : '');
      } else if (r.costStatus === 'unavailable') {
        costCell = '<span class="hint" title="尚未取得 Sub2API 计费记录；不影响调用。">计费暂不可用</span>';
      } else if (!r.outcome || (r.outcome === 'success' && r.endTs && Date.now() - r.endTs < 120000)) {
        costCell = '<span class="hint">计费中</span>';
      }
      var route = ({direct: '直连', agentrouter: '过滤', 'non-responses': '其他'})[r.filterRoute] || '';
      var reason = inc ? inc.reasoning : r.reasoningTokens;
      var notes = [];
      if (r.retryStop) {
        var stop = r.retryStop;
        if (stop.reason === 'wait_budget') {
          notes.push('流式重试等待预算不足，已执行 ' + num(r.retries) + ' 次重试');
          if (stop.plannedWaitMs != null) notes.push('计划等待 ' + num(stop.plannedWaitMs) + ' ms，剩余 ' + num(stop.remainingWaitMs) + ' ms');
          if (stop.serverFloorMs > 0) notes.push('上游等待下限 ' + num(stop.serverFloorMs) + ' ms');
          if (stop.outageExtraMs > 0) notes.push('额外退避 ' + num(stop.outageExtraMs) + ' ms');
        } else if (stop.reason === 'deadline') notes.push('总期限不足或已到期');
        else if (stop.reason === 'retry_limit') notes.push('达到重试次数上限');
      }
      if (inc) {
        notes.push('未完成 · ' + (inc.source || '来源未知'));
        if (inc.reportedBudget != null) notes.push('上游回报预算 ' + num(inc.reportedBudget));
        if (inc.modelMatches === false) notes.push('回报模型与请求不一致');
        if (inc.reason === 'max_output_tokens' && inc.output != null && inc.output === (inc.reportedBudget || r.maxOutputTokens)) {
          notes.push('输出与已知预算相等');
        }
      }
      if (r.transport) {
        var tr = r.transport;
        var stage = ({queued:'等待连接', connecting:'建立连接', dns:'域名解析', tcp:'TCP 建连', tls:'TLS 握手', sending:'发送请求', 'awaiting-headers':'等待响应头',
          receiving:'接收响应', 'after-output':'交付后断开'})[tr.connectionPhase];
        if (stage) notes.push(stage + (tr.attemptMs != null ? ' ' + fmtSec(tr.attemptMs) : ''));
        if (tr.reusedSocket) notes.push('复用连接');
        if (tr.extraWaitMs) notes.push('连续断连延长等待 ' + fmtSec(tr.extraWaitMs) + (tr.woken ? '，同上游已恢复' : ''));
      }
      if (ctx.hardContextTokens) notes.push('窗口上限 ' + num(ctx.hardContextTokens) + ' tokens');
      if (ctx.privacyChanges) notes.push('历史脱敏 ' + num(ctx.privacyChanges) + ' 处');
      if (ctx.quality) notes.push(qualityNote(ctx.quality));
      if (ctx.compactFailurePause) notes.push('连续压缩失败，暂停主动提示');
      if (ctx.rapidRefills) notes.push('快速重复压缩 ' + num(ctx.rapidRefills) + ' 次');
      if (ctx.hardTurnLimit != null || ctx.hardInputItemLimit != null) {
        notes.push((ctx.scope === 'channel' ? '渠道与模型' : ctx.scope === 'window' ? '当前窗口' : '模型') + '记录的上限' +
          (ctx.hardTurnLimit != null ? ' ' + num(ctx.hardTurnLimit) + ' 轮' : '') +
          (ctx.hardInputItemLimit != null ? ' ' + num(ctx.hardInputItemLimit) + ' 项' : ''));
      }
      if (ctx.tokenRejected) notes.push('窗口容量拒绝');
      if (ctx.capabilityRetry) notes.push('仅文本 / 非文本输入 400 重试 ' + num(ctx.capabilityRetry) + ' 次');
      if (ctx.compactionLocalFallback) notes.push(r.outcome === 'success' && !r.incomplete ? '本地摘要已交付' : '已尝试本地摘要');
      if (ctx.compactionRetry) notes.push('原生压缩 400 重试 ' + num(ctx.compactionRetry) + ' 次');
      if (ctx.compression === 'applied') notes.push('历史压缩 ' + num(ctx.beforeBytes) + ' → ' + num(ctx.afterBytes) + ' B，节省 ' + num(ctx.savedBytes) + ' B，CCR ' + num(ctx.ccrReplacements) + ' 处');
      if (ctx.compression === 'skipped') notes.push('历史压缩跳过');
      if (ctx.planned) notes.push('主动折叠');
      if (ctx.reactive) notes.push('拒绝后折叠');
      if (ctx.partial) notes.push('部分折叠' + (ctx.partialCount ? ' · 摘录 ' + ctx.partialCount + ' 轮' : ''));
      if (ctx.omitted) notes.push('省略 ' + num(ctx.omitted));
      if (ctx.removed != null) notes.push('输入裁剪 ' + num(ctx.removed) + ' 项，保留 ' + num(ctx.kept) + ' 项');
      if (ctx.imageCount) notes.push('上游单图上限 ' + num(ctx.imageLimit) + ' B，压缩 ' + num(ctx.imageCount) + ' 张');
      if (ctx.bodyLimit) notes.push((ctx.bodyLimitFloor ? '整包上限下界 ' : '整包上限 ') + num(ctx.bodyLimit) + ' B，' + (ctx.bodyAfter ? '无损精简 ' + num(ctx.bodyBefore) + ' → ' + num(ctx.bodyAfter) + ' B' : '未精简') + '，未重编码图片');
      if (ctx.signaled) notes.push('已发压缩信号');
      if (r.nativeCompaction) notes.push('原生压缩');
      if (r.recovered) notes.push('重试后成功');
      function note(value) { return value ? '<span class="req-note">' + esc(value) + '</span>' : ''; }
      var windowNote = ctx.turns != null || ctx.inputItems != null ? num(ctx.turns) + ' 轮 · ' + num(ctx.inputItems) + ' 项' : '';
      var callerCell = '';
      if (SHOW_CALLER) {
        var caller = r.caller || {};
        callerCell = '<td data-name="调用者">' + esc(caller.label || '—') +
          note(caller.keyName || '') + '</td>';
      }
      var detail = '阶段: ' + (r.phase || (r.outcome ? 'done' : 'unknown')) + '\\n状态: ' + (r.status || '-') + '\\n错误: ' + (errors || '-') + '\\n重试: ' + retryNote;
      detail += '\\n输出预算 ' + budget;
      if (ctx.originalBytes != null) detail += '\\n原始输入 ' + num(ctx.originalBytes) + ' B · 首发 ' + num(r.requestBytes) + ' B · 实发输入项 ' + num(ctx.sentItems);
      detail += '\\n窗口请求 ' + num(ctx.windowRequests) + ' · 轮次预警 ' + num(ctx.turnLimit) + ' · 输入预警 ' + num(ctx.inputItemLimit);
      return '<tr title="' + esc(detail) + '"><td data-name="#" class="mono">' + esc(r.id) + '</td><td data-name="时间">' + fmtClock(new Date(r.startTs).toISOString()) + '</td>' +
        callerCell +
        '<td data-name="模型" class="mono">' + esc(r.model || '-') + note(route + (ctx.channelObserved ? ' · 已识别渠道' : '')) + '</td>' +
        '<td data-name="结果"><span class="badge ' + badge[1] + '">' + esc(badge[0]) + '</span></td>' +
        '<td data-name="耗时" class="num">' + fmtSec(r.durationMs) + '</td><td data-name="首包" class="num">' + fmtSec(r.ttfbMs) + '</td>' +
        '<td data-name="重试" class="num">' + esc(retryNote) + '</td><td data-name="处理" class="hint diagnostic">' + esc(errors || (notes.length ? '' : '—')) + notes.map(note).join('') + '</td>' +
        '<td data-name="费用" class="num cost">' + costCell + '</td><td data-name="用量（入 / 出）" class="num usage">' +
        (usage ? num(usage.input) + ' / ' + num(usage.output) : '—') + note(reason != null ? '含推理 ' + num(reason) : '') + note(windowNote) + '</td></tr>';
    });
    el('reqRows').innerHTML = rows.join('') || '<tr><td colspan="' + (SHOW_CALLER ? 11 : 10) + '" class="empty">没有匹配的请求</td></tr>';
  }

  var authRecoveryAttempts = 0;
  function connect() {
    var source = new EventSource(ADMIN + '/ui/stream?token=' + encodeURIComponent(token));
    source.addEventListener('snapshot', function (event) {
      authRecoveryAttempts = 0;
      var payload = JSON.parse(event.data);
      el('connDot').className = 'dot live';
      el('connText').textContent = '实时';
      render(payload.snapshot, payload.state);
    });
    source.onerror = function () {
      el('connDot').className = 'dot down';
      el('connText').textContent = '连接断开，自动恢复中…';
      authRecoveryAttempts++;
      if (source.readyState !== 2 && authRecoveryAttempts < 2) return;
      source.onerror = null;
      source.close();
      retryConnection();
    };
  }
  function retryConnection() {
    var wait = Math.min(30000,1000 * Math.pow(2,Math.min(5,authRecoveryAttempts-1)));
    el('connText').textContent = '连接断开，' + (wait / 1000) + ' 秒后重试';
    setTimeout(function () {
      localToken().then(function (value) {
        useToken(value); connect();
      }).catch(function () {
        authRecoveryAttempts++;
        retryConnection();
      });
    },wait);
  }
  if (token) { useToken(token); connect(); }
  else if (typeof fetch === 'function') localToken().then(function (value) {useToken(value);connect();}).catch(manualLogin);
  else manualLogin();
  ['reqSearch', 'reqOutcome'].forEach(function (id) {
    var control = el(id);
    if (control) control.addEventListener('input', function () { renderRequests(latestRecent); });
    if (control) control.addEventListener('change', function () { renderRequests(latestRecent); });
  });
})();
</script>
</body>
</html>`;
