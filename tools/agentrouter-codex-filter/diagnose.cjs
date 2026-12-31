'use strict';

// Read only the filter's existing structured events. Never inspect prompt or
// response text, record upstream URLs, or send a generation probe.
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const {spawnSync} = require('node:child_process');

async function summarize(events, since = 0, currentRun = false, both = false) {
  const pending = new Map();
  const empty = () => ({unfinished: 0, deadlines: 0, afterHeaders: 0, started: 0, success: 0, failed: 0, canceled: 0, unmatched: 0,
    retried: 0, recovered: 0, exhausted: 0, incomplete: 0, maxOutput: 0, absent: 0,
    compact524: 0, ordinary524: 0, unknown524: 0, compact524Failed: 0, compact524Recovered: 0,
    http524: 0, http524Recovered: 0, noRetryStops: 0, waitBudgetStops: 0, deadlineStops: 0,
    retryLimitStops: 0, unknownStops: 0, serverWaitStops: 0, localWaitStops: 0, unknownWaitStops: 0,
    reported: 0, reduced: 0, increased: 0, reportedOnly: 0, noBudget: 0, belowBudget: 0, aboveBudget: 0, explicit: 0, unknown: 0, equalOutput: 0, differentModel: 0, resets: 0,
    internalFailures: 0, internalLegacyTools: 0, internalLocal: 0, internalRecovered: 0, internalFailed: 0,
    signatureRejected: 0, signatureRecovered: 0, signatureFailed: 0, encryptedRejected: 0, encryptedRecovered: 0, encryptedFailed: 0,
    transportBlocks: {},
    transportEvents: 0, transportRequests: 0, transportRecovered: 0, transportFailed: 0, transportExhausted: 0, transportCanceled: 0,
    dnsFailures: 0, tcpFailures: 0, tlsFailures: 0, sendingFailures: 0, headerWaitFailures: 0,
    beforeHeaders: 0, afterOutput: 0, turnCaps: 0, itemTrims: 0, compacted: 0, learned: 0, channels: 0,
    compressed: 0, compressionSkipped: 0, savedBytes: 0, ccrReplacements: 0, tokenCaps: 0,
    plannedTrims: 0, reactiveTrims: 0, partialTrims: 0, partialCount: 0, omitted: 0,
    first: null, last: null});
  let out = empty();
  let recent = empty();
  for await (const line of events) {
    let row;
    try { row = JSON.parse(line); } catch { continue; }
    const ms = Date.parse(row?.time);
    if (!Number.isFinite(ms) || ms < since) continue;
    const time = new Date(ms).toISOString();
    if (row.event === 'listening') {
      if (currentRun) out = empty();
      else out.unfinished += pending.size;
      pending.clear();
    }
    if (both && row.event === 'listening') recent = {...out};
    if (both && !recent.runStart) recent.runStart = time;
    if (!out.first) out.first = time;
    out.last = time;
    if (!Number.isSafeInteger(row.requestId)) continue;
    const id = row.requestId;
    if (row.event === 'request-started') {
      if (pending.has(id)) out.unfinished++;
      out.started++;
      pending.set(id, {nativeCompaction: row.nativeCompaction, budget: row.maxOutputTokens, retried: false, incomplete: false});
      continue;
    }
    const entry = pending.get(id);
    if (!entry) { if (row.event === 'request-finished') out.unmatched++; continue; }
    if (row.event === 'stream-error' && row.errorCode === 'internal_server_error' && !entry.internalFailure) {
      entry.internalFailure = true;
      out.internalFailures++;
      if (row.evidence?.localProposal === true && row.evidence.forwarded === false) out.internalLocal++;
      else if (row.evidence?.toolOutput === true && typeof row.evidence.localProposal !== 'boolean') out.internalLegacyTools++;
    }
    if (row.event === 'stream-error' || row.event === 'http-error') {
      const diagnosis = row.diagnosticCode || row.errorCode;
      if (diagnosis === 'thinking_signature_invalid' && !entry.signatureRejected) {
        entry.signatureRejected = true;
        out.signatureRejected++;
      }
      if (diagnosis === 'invalid_encrypted_content' && !entry.encryptedRejected) {
        entry.encryptedRejected = true;
        out.encryptedRejected++;
      }
    }
    if (row.event === 'retry-dispatched' && entry.internalFailure) entry.internalRetried = true;
    if (row.event === 'retry-dispatched') {
      if (entry.signatureRejected) entry.signatureRetried = true;
      if (entry.encryptedRejected) entry.encryptedRetried = true;
    }
    switch (row.event) {
      case 'upstream-http-error':
      case 'http-error':
        if (row.status === 524 && !entry.http524) {
          entry.http524 = true; out.http524++;
          if (entry.nativeCompaction === true) out.compact524++;
          else if (entry.nativeCompaction === false) out.ordinary524++;
          else out.unknown524++;
        }
        break;
      case 'retry-dispatched':
        if (!entry.retried) out.retried++;
        entry.retried = true; break;
      case 'retry-exhausted':
        if (row.errorCode === 'request_deadline' && !entry.deadline) { out.deadlines++; entry.deadline = true; }
        if (!entry.exhausted) {
          out.exhausted++;
          if (row.retries === 0 && !entry.retried) out.noRetryStops++;
          const atCap = (value, max) => Number.isSafeInteger(value) && Number.isSafeInteger(max) && max >= 0 && value >= max;
          if (row.waitBudgetExceeded === true) {
            out.waitBudgetStops++;
            const valid = value => Number.isFinite(value) && value >= 0;
            if (!valid(row.serverFloorMs) || !valid(row.remainingWaitMs)) out.unknownWaitStops++;
            else if (row.serverFloorMs > row.remainingWaitMs) out.serverWaitStops++;
            else if (valid(row.plannedWaitMs) && row.plannedWaitMs > row.remainingWaitMs) out.localWaitStops++;
            else out.unknownWaitStops++;
          } else if (row.deadline === true || row.errorCode === 'request_deadline') out.deadlineStops++;
          else if (atCap(row.retries,row.maxRetries) || atCap(row.kindRetries,row.maxKindRetries)) out.retryLimitStops++;
          else out.unknownStops++;
        }
        entry.exhausted = true; break;
      case 'transport-error': {
        out.transportEvents++;
        if (row.retryable === false && !entry.transportBlocked) {
          entry.transportBlocked = true;
          const reason = ['policy','tls','sent','action-or-unknown','forwarded','protocol','bound','upstream-veto']
            .includes(row.retryBlockedBy) ? row.retryBlockedBy : 'unknown';
          out.transportBlocks = {...out.transportBlocks, [reason]: (out.transportBlocks[reason] || 0) + 1};
        }
        if (!entry.transport) { entry.transport=true; out.transportRequests++; }
        const field = new Map([['dns','dnsFailures'],['tcp','tcpFailures'],['tls','tlsFailures'],['sending','sendingFailures'],['awaiting-headers','headerWaitFailures']]).get(row.connectionPhase);
        if (field) out[field]++;
        if (row.code === 'ECONNRESET') out.resets++;
        if (row.stage === 'before-headers') out.beforeHeaders++;
        if (row.stage === 'before-output') out.afterHeaders++;
        if (row.stage === 'after-output' || /_after_forward$/.test(row.code || '')) out.afterOutput++;
        break;
      }
      case 'stream-error': if (/_after_content$/.test(row.errorCode || '')) out.afterOutput++; break;
      case 'context-guard-limit-rejected': out.turnCaps++; break;
      case 'context-guard-token-rejected': out.tokenCaps++; break;
      case 'compression-applied':
        out.compressed++;
        if (Number.isSafeInteger(row.savedBytes) && row.savedBytes > 0) out.savedBytes += row.savedBytes;
        if (Number.isSafeInteger(row.ccrReplacements) && row.ccrReplacements > 0) out.ccrReplacements += row.ccrReplacements;
        break;
      case 'compression-skipped': out.compressionSkipped++; break;
      case 'context-guard-input-trimmed':
        out.itemTrims++;
        if (row.planned === true) out.plannedTrims++;
        if (row.retry) out.reactiveTrims++;
        if (row.partial === true || (Number.isSafeInteger(row.partial) && row.partial > 0)) out.partialTrims++;
        if (Number.isSafeInteger(row.partial) && row.partial > 0) out.partialCount += row.partial;
        if (Number.isSafeInteger(row.omitted) && row.omitted > 0) out.omitted += row.omitted;
        break;
      case 'context-guard-learned': out.learned++; if (row.accountFingerprint) out.channels++; break;
      case 'native-compaction-completed': out.compacted++; break;
      case 'response-incomplete':
        if (entry.incomplete) break;
        entry.incomplete = true;
        out.incomplete++;
        if (row.reason !== 'max_output_tokens') break;
        out.maxOutput++;
        const requested = Number.isSafeInteger(entry.budget) && entry.budget > 0;
        const reported = Number.isSafeInteger(row.reportedBudget) && row.reportedBudget > 0;
        if (entry.budget === null) out.absent++;
        else if (requested) out.explicit++;
        else out.unknown++;
        if (row.modelMatches === false) out.differentModel++;
        if (reported) {
          out.reported++;
          if (entry.budget === null) out.reportedOnly++;
          if (requested && row.reportedBudget < entry.budget) out.reduced++;
          if (requested && row.reportedBudget > entry.budget) out.increased++;
        }
        const used = row.usage?.output_tokens;
        const budget = reported ? row.reportedBudget : requested ? entry.budget : null;
        if (budget === null) out.noBudget++;
        else if (Number.isSafeInteger(used) && used >= 0) {
          if (used === budget) out.equalOutput++;
          else if (used < budget) out.belowBudget++;
          else out.aboveBudget++;
        }
        break;
      case 'request-finished':
        if (entry.internalFailure && row.outcome === 'failed') out.internalFailed++;
        if (entry.signatureRejected && row.outcome === 'failed') out.signatureFailed++;
        if (entry.encryptedRejected && row.outcome === 'failed') out.encryptedFailed++;
        if (row.outcome === 'success' && !entry.incomplete) {
          if (entry.signatureRetried) out.signatureRecovered++;
          if (entry.encryptedRetried) out.encryptedRecovered++;
        }
        if (entry.internalRetried && row.outcome === 'success' && !entry.incomplete) out.internalRecovered++;
        if (['success', 'failed', 'canceled'].includes(row.outcome)) out[row.outcome]++;
        if (row.outcome === 'success' && entry.retried && !entry.incomplete) out.recovered++;
        if (entry.http524 && row.outcome === 'success' && entry.retried && !entry.incomplete) {
          out.http524Recovered++;
          if (entry.nativeCompaction === true) out.compact524Recovered++;
        }
        if (entry.http524 && entry.nativeCompaction === true && row.outcome === 'failed') out.compact524Failed++;
        if (entry.transport) {
          if (entry.exhausted) out.transportExhausted++;
          if (row.outcome === 'success' && entry.retried && !entry.incomplete) out.transportRecovered++;
          if (row.outcome === 'failed') out.transportFailed++;
          if (row.outcome === 'canceled') out.transportCanceled++;
        }
        pending.delete(id); break;
    }
  }
  out.unfinished += pending.size;
  if (both) {
    const current = {...out, first: recent.runStart || null};
    for (const key of Object.keys(current)) {
      if (typeof current[key] === 'number') current[key] -= recent[key];
    }
    current.transportBlocks = Object.fromEntries(Object.entries(out.transportBlocks)
      .map(([key, value]) => [key, value - (recent.transportBlocks[key] || 0)]).filter(([, count]) => count > 0));
    return {metrics: out, current};
  }
  return out;
}

async function main() {
  const runtime = path.join(__dirname, '.runtime');
  const file = path.join(runtime, 'filter.log');
  const rows = () => fs.existsSync(file) ? readline.createInterface({input: fs.createReadStream(file), crlfDelay: Infinity}) : [];
  const since = Date.now() - 86400000;
  const {metrics, current} = await summarize(rows(), since, false, true);
  const status = spawnSync(process.execPath, [path.join(__dirname, 'filter.cjs'), 'status'],
    {encoding:'utf8', timeout:15000, windowsHide:true});
  let state = {}, build = {};
  try { state = JSON.parse(status.stdout); } catch {}
  try { build = JSON.parse(fs.readFileSync(path.join(runtime,'upstream-sync.json'),'utf8')); } catch {}
  const verified = [build?.results, build?.references].filter(Array.isArray).flat().filter(v => v?.ok === true && /^[0-9a-f]{40}$/.test(v.commit)).length;
  const version = require('./proxy.cjs').FILTER_VERSION;
  const number = value => Number.isSafeInteger(value) ? value : '未知';
  const flag = value => value == null ? '未知' : value ? '可达' : '不可达';
  const lines = [
    '源码 v' + version + '   运行 v' + number(state.filterVersion) + '   活动请求 ' + number(state.stats?.activeRequests),
    '下一跳 ' + flag(state.upstreamReachable) + '   本机 CC Switch ' + flag(state.ccSwitchReachable),
    '上次构建验证来源 ' + (build?.version >= 2 ? verified : '旧清单未记录') + '   运行时来源 ' + number(state.stats?.verifiedSources),
    '最近 24 小时内留存日志（UTC） ' + (metrics.first || '无样本') + ' — ' + (metrics.last || '无样本'),
    '最近启动段（仅留存部分） ' + (current.first || '无样本') + '   成功 ' + current.success + '   失败 ' + current.failed + '   取消 ' + current.canceled,
    '该段重试后成功 ' + current.recovered + '   停止重试 ' + current.exhausted + '   连接重置 ' + current.resets + '   未见结束 ' + current.unfinished,
    '该段传输异常事件 ' + current.transportEvents + '   涉及请求 ' + current.transportRequests + '   重试成功 ' + current.transportRecovered + '   失败 ' + current.transportFailed + '   其中停止重试 ' + current.transportExhausted + '   取消 ' + current.transportCanceled,
    '该段已识别阶段（事件） DNS ' + current.dnsFailures + '   TCP ' + current.tcpFailures + '   TLS ' + current.tlsFailures + '   发送 ' + current.sendingFailures + '   等待响应头 ' + current.headerWaitFailures,
    '全部留存段请求 ' + metrics.started + '   成功 ' + metrics.success + '   失败 ' + metrics.failed + '   取消 ' + metrics.canceled + '   未匹配结束 ' + metrics.unmatched,
    '有重试的请求 ' + metrics.retried + '   重试后成功 ' + metrics.recovered + '   停止重试 ' + metrics.exhausted,
    ...[['该段',current],['全部留存段',metrics]].flatMap(([label,s]) => [
      label + ' 传输重试受阻（按请求） ' + (Object.entries(s.transportBlocks).map(([key,value]) => key + ' ' + value).join('   ') || '无'),
      label + ' 流内服务器内部错误（请求） ' + s.internalFailures + '   未交付本地工具提议 ' + s.internalLocal + '   工具类型未知 ' + s.internalLegacyTools + '   重试恢复 ' + s.internalRecovered + '   最终失败 ' + s.internalFailed,
      label + ' 历史推理签名拒绝（请求） ' + s.signatureRejected + '   重试恢复 ' + s.signatureRecovered + '   最终失败 ' + s.signatureFailed,
      label + ' 加密历史拒绝（请求） ' + s.encryptedRejected + '   重试恢复 ' + s.encryptedRecovered + '   最终失败 ' + s.encryptedFailed,
      label + ' HTTP 524 请求 ' + s.http524 + '   重试后成功 ' + s.http524Recovered + '   各类停止中明确 0 次重试 ' + s.noRetryStops,
      label + ' 524 分类 普通 ' + s.ordinary524 + '   未知 ' + s.unknown524 + '   原生压缩 ' + s.compact524 + '   其中失败 ' + s.compact524Failed + '   其中重试恢复 ' + s.compact524Recovered,
      label + ' 停止原因（请求） 等待预算 ' + s.waitBudgetStops + '   总期限 ' + s.deadlineStops + '   次数上限 ' + s.retryLimitStops + '   未知 ' + s.unknownStops,
      label + ' 等待预算明细 上游要求已超出 ' + s.serverWaitStops + '   叠加本地等待后超出 ' + s.localWaitStops + '   证据不足 ' + s.unknownWaitStops
    ]),
    '连接重置 ' + metrics.resets + '   响应头前失败（新记录） ' + metrics.beforeHeaders + '   响应头后输出前 ' + metrics.afterHeaders + '   输出后失败 ' + metrics.afterOutput + '   总期限到期 ' + metrics.deadlines,
    '历史压缩 ' + metrics.compressed + '   跳过 ' + metrics.compressionSkipped + '   节省字节 ' + metrics.savedBytes + '   CCR 替换 ' + metrics.ccrReplacements,
    '主动折叠 ' + metrics.plannedTrims + '   拒绝后折叠 ' + metrics.reactiveTrims + '   部分折叠 ' + metrics.partialTrims + '   摘录轮数 ' + metrics.partialCount + '   省略 ' + metrics.omitted + '   窗口容量拒绝 ' + metrics.tokenCaps,
    '轮次拒绝 ' + metrics.turnCaps + '   输入项裁剪 ' + metrics.itemTrims + '   原生压缩完成 ' + metrics.compacted,
    '学到限额 ' + metrics.learned + '   其中有渠道证据 ' + metrics.channels,
    '未完成 ' + metrics.incomplete + '   max_output_tokens ' + metrics.maxOutput + '   其中显式预算 ' + metrics.explicit + '   未指定 ' + metrics.absent + '   未知 ' + metrics.unknown,
    '上游回报预算 ' + metrics.reported + '   请求未指定但有回报 ' + metrics.reportedOnly + '   回报低于请求 ' + metrics.reduced + '   高于请求 ' + metrics.increased,
    '无可用预算 ' + metrics.noBudget + '   输出低于预算 ' + metrics.belowBudget + '   高于预算 ' + metrics.aboveBudget,
    '输出等于已知预算 ' + metrics.equalOutput + '   回报模型不同 ' + metrics.differentModel,
    '按同一进程内的请求编号关联。仅计有开始记录的请求，重试接受不算成功。未见结束包含活动请求或日志缺口。未指定预算时不能推断服务商默认值。'
  ];
  console.log(lines.join('\n'));
}
if (require.main === module) main().catch(() => { console.error('读取本地诊断失败，请检查日志和清单格式。'); process.exitCode = 1; });
module.exports = {summarize};
