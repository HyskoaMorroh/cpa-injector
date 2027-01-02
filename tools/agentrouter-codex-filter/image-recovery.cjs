'use strict';
const {spawn} = require('node:child_process');
const path = require('node:path');
const {build: upstreamBuild} = require('./online-policy.cjs');

// Called only on JSON already accepted by JSON.parse. Check object members
// against the wire form before using a last-value-wins result for a replay.
// Skip string contents, including large data URLs. Names are scoped per object.
function uniqueJsonMembers(text) {
  const objects = [];
  for (let i=0; i<text.length; i++) {
    if (text[i]==='{') objects.push(new Set());
    else if (text[i]==='}') objects.pop();
    else if (text[i]==='"') {
      const start = i;
      for (;;) {
        i = text.indexOf('"', i+1);
        if (i<0) return false;
        let j=i-1;
        while (text[j]==='\\') j--;
        if ((i-j)%2) break;
      }
      let end = i+1;
      while (end<text.length && /\s/.test(text[end])) end++;
      if (text[end]!==':') continue;
      const current = objects.at(-1);
      const name = JSON.parse(text.slice(start,i+1));
      if (!current || current.has(name)) return false;
      current.add(name);
    }
  }
  return objects.length===0;
}

// A complete request ceiling is independent of image dimensions and context.
// Only a single, unqualified rejection can establish a wire-size target.
function observedRequestBytes(message, selectedBuild=upstreamBuild, details=null) {
  if (typeof message!=='string' || message.length>512) return null;
  const formatter=selectedBuild?.bodyLimit;
  if (formatter && message.trim().startsWith(formatter.prefix)) {
    const scaled=/^([1-9]\d*)([KMGT]i?B)$/.exec(message.trim().slice(formatter.prefix.length));
    if (scaled && scaled[2]===formatter.unit) {
      const size=Number(scaled[1])*formatter.factor;
      if (!Number.isSafeInteger(size) || size<=0) return null;
      if (details) details.limitFloor=true;
      return size;
    }
  }
  const hit=/^(?:(?:the\s+)?request body (?:is )?too large[,;:.]?\s*(?:the )?(?:limit|maximum(?: request(?: body)? size)?)(?: is| of|:|=)?|(?:max(?:imum)? (?:allowed )?request(?: body)? size|request body size limit)(?: is| of|:|=)?|请求体过大[，,。:]?\s*(?:限制|上限)(?:为|是|[:：])?)\s*((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*(bytes?|[kmgt]i?b|B|字节)[.。]?$/i.exec(message.trim());
  if (!hit || hit[2]==='b') return null;
  const unit=hit[2].toLowerCase(), exponent='kmgt'.indexOf(unit[0])+1;
  const [whole,fraction='']=hit[1].replace(/,/g,'').split('.');
  const factor=(unit.includes('i')?1024n:1000n)**BigInt(exponent);
  const bytes=Number(BigInt(whole+fraction)*factor/(10n**BigInt(fraction.length)));
  return Number.isSafeInteger(bytes)&&bytes>0 ? bytes : null;
}

// Restrict retries to plain, complete error envelopes. A duplicate field,
// response payload, competing status, action or usage makes delivery uncertain.
function requestRejection(decoded,status,media,selectedBuild=upstreamBuild) {
  if (![413,503].includes(status) || !decoded || decoded.length>8192 || decoded.includes('\ufffd')) return null;
  let error;
  if (/^\s*\{/.test(decoded)) {
    let obj;
    try { obj=JSON.parse(decoded); } catch { return null; }
    if (!uniqueJsonMembers(decoded) || Object.keys(obj).length!==1 || !Object.hasOwn(obj,'error')) return null;
    error=obj.error;
  } else if (status===413 && /^text\/plain\b/i.test(media)) error=decoded;
  else return null;
  const simple=typeof error==='string';
  if (!simple && (!error || typeof error!=='object' || Array.isArray(error) ||
      Object.keys(error).some(k=>!['code','type','message'].includes(k)))) return null;
  const text=simple?error:error.message;
  const codes=simple?[]:[error.type,error.code].filter(v=>v!=null);
  if (status===503) {
    const busy='official_cpa_runtime_update_in_progress';
    if ((text===busy || (text==null && codes.includes(busy))) && codes.every(v=>v===busy||v==='service_unavailable_error')) return {code:busy};
    return null;
  }
  if (codes.some(v=>!['invalid_request_error','content_too_large','request_too_large','request_body_too_large','payload_too_large'].includes(v))) return null;
  const details={};
  const limitBytes=observedRequestBytes(text,selectedBuild,details);
  return limitBytes ? {code:'request_body_limit',limitBytes,...details} : null;
}

function compactRejectedRequest(raw,limitBytes) {
  if (!Buffer.isBuffer(raw) || !Number.isSafeInteger(limitBytes) || limitBytes<=0 || raw.length<=limitBytes) return null;
  const text=raw.toString('utf8');
  if (text.includes('\ufffd') || !uniqueJsonMembers(text)) return null;
  // The wire has already been parsed. Keep exact number spellings, string
  // whitespace, key order, tool history and media. JSON.stringify on the
  // entire object would round large integers and high-precision decimals.
  const out=Buffer.allocUnsafe(limitBytes);
  let size=0,quoted=false;
  for (let i=0;i<raw.length;i++) {
    let ch=raw[i];
    if (!quoted && (ch===32 || ch===9 || ch===10 || ch===13)) continue;
    if (ch===34) quoted=!quoted;
    else if (quoted && ch===92) {
      ch=raw[++i];
      if (ch!==47) {
        if (size>=limitBytes) return null;
        out[size++]=92;
      }
    }
    if (size>=limitBytes) return null;
    out[size++]=ch;
  }
  return quoted || !size ? null : out.subarray(0,size);
}

function visibleImageOutput(item) {
  const text = item.text;
  const formatOnly = text && typeof text === 'object' && !Array.isArray(text) &&
    Object.keys(text).every(key=>['format','verbosity'].includes(key)) &&
    ['text','json_schema','json_object'].includes(text.format?.type) &&
    [undefined,null,'low','medium','high'].includes(text.verbosity);
  return (text && !formatOnly) || [item.item,item.refusal,item.output_text,item.delta,item.content,item.part,item.result,
    item.tool_call,item.function_call,item.choices,item.tool_calls,item.output].some(value=>Array.isArray(value) ? value.length : value) ||
    ['output_tokens','completion_tokens'].some(key=>![undefined,null,0,'0'].includes(item.usage?.[key]));
}

// Check the full rejection only. A partial frame or a second result cannot
// prove that this attempt ended before text or tools were generated.
function imageDiagnostic(decoded, media) {
  if (!decoded || Buffer.byteLength(decoded)>65536 || decoded.includes('\ufffd')) return null;
  const body = decoded.replace(/^\ufeff/,'');
  const stream = /^text\/event-stream\b/i.test(media);
  if (/^\s*[\[{]/.test(body)) {
    let value;
    try { value=JSON.parse(body); } catch { return null; }
    if (!value || Array.isArray(value) || !uniqueJsonMembers(body) || (stream && (!value.error || typeof value.error!=='object' || Array.isArray(value.error)))) return null;
    return value;
  }
  if (!stream && !/^\s*(?:event|data|id|retry):/m.test(body)) {
    if (/^\s*</.test(body) || /^(?:application\/json|[^;]+\+json)\b/i.test(media)) return null;
    return body;
  }
  const frames = body.replace(/\r\n?/g,'\n').split('\n\n');
  let rejection = null;
  for (const [index,frame] of frames.entries()) {
    const rows = frame.split('\n').filter(line=>line && !line.startsWith(':'));
    if (!rows.length) continue;
    if (rejection) {
      if (frame.trim()==='data: [DONE]') continue;
      return null;
    }
    if (index===frames.length-1 || rows.some(line=>!/^(?:data|event|id|retry):/.test(line))) return null;
    const names = rows.filter(line=>line.startsWith('event:')).map(line=>line.slice(6).trim());
    const data = rows.filter(line=>line.startsWith('data:')).map(line=>line.slice(5).replace(/^ /,'')).join('\n');
    let value;
    try { value=data ? JSON.parse(data) : {}; } catch { return null; }
    if (!value || typeof value!=='object' || Array.isArray(value) || !uniqueJsonMembers(data)) return null;
    const kind = value.type===undefined ? names[0] || '' : value.type;
    if (typeof kind!=='string' || names.some(name=>name!==kind)) return null;
    if (['ping','keepalive','heartbeat'].includes(kind)) {
      if (Object.keys(value).some(key=>key!=='type')) return null;
      continue;
    }
    if (!data) return null;
    if (['response.created','response.in_progress','response.queued'].includes(kind)) {
      if (value.response!=null && (typeof value.response!=='object'||Array.isArray(value.response))) return null;
      if (require('./context-guard.cjs').terminalRejectionEvidence(value,true)) return null;
      if ([value,value.response].some(v=>v && (visibleImageOutput(v) || v.error || v.errors ||
          ['completed','failed','incomplete','cancelled','canceled','done'].includes(v.status)))) return null;
      continue;
    }
    if (!['error','response.failed'].includes(kind) && (kind || !value.error)) return null;
    rejection = value;
  }
  return rejection;
}

// Shared vetoes apply to both learning and replay. A scope other than one image cannot establish its byte cap.
const conflicts = /payment[ _-]+required|payment[ _-]+failed|insufficient[ _-]+funds|(?:需要|要求|请先)(?:付款|付费|支付|充值)|(?:余额|费用)不足|(?:全部|所有|多个|多张|本批|本次)(?:的)?(?:附件|文件|图片|图像|上传内容)|(?:加起来|相加|合起来|累加|汇总|合算|总和|总量)|(?:现已|已经|已|现|本次)(?:放开|解除|不再执行|停用|撤销)(?:限制)?|仅(?:为|供)(?:举例|示意|演示)|(?:例子|举例|示例|范例|示意值)|(?:\b(?:per|for|each|every|within|over)[\s_-]+|\/\s*)(?:(?:the|this|that|all|a|an|both|each|entire|whole|single|api|file|last|next|rolling)[\s_-]+){0,4}(?:[0-9][0-9,.]{0,16}[\s_-]*(?:api[\s_-]+)?|(?:two|three|four|five|six|seven|eight|nine|ten)[\s_-]+)?(?:users?|organi[sz]ations?|orgs?|projects?|keys?|tenants?|workspaces?|teams?|devices?|ips?|groups?|messages?|requests?|batches|batch|accounts?|sessions?|conversations?|clients?|calls?|uploads?|payloads?|seconds?|minutes?|hours?|days?|weeks?|months?|years?|ms|s|secs?|mins?|hrs?|h)(?![a-z])|(?:\b(?:per|for|each|every|within|over)[\s_-]+|\/\s*)(?:(?:the|this|that|a|an|each|entire|whole|single|api|file|last|next|rolling)[\s_-]+){0,4}(?:[0-9][0-9,.]{0,16}|two|three|four|five|six|seven|eight|nine|ten|multiple|several|all|both)[\s_-]*(?:images|files|pictures|attachments)(?![a-z])|\b(?:ignored|exempt(?:ed|ion)?|informational(?:[ _-]only)?|non[ _-]?binding|(?:enforcement|(?:this[ _-]+)?limit)[ _-]+(?:is[ _-]+)?off)\b|(?:\/\s*|每(?:隔)?\s*)(?![1一]\s*张)[0-9一二三四五六七八九十百千万两,.]{1,16}\s*(?:毫秒|秒|分(?:钟)?|小时|天|日|周|月|年|张|个请求|条消息|次|个用户)|(?:没有|无|不设|不受)(?:单张)?(?:图片|图像)?(?:文件)?(?:大小|容量|字节数)?(?:上限|限制)|不设限|豁免|仅作说明|仅供告知|(?:限制|上限)(?:已被|被|已)?忽略|too[ _-]many[ _-]requests|content[ _-](?:filter|policy|moderation)|safety[ _-](?:policy|filter|violation)|(?:auth[ _-])?token[ _-](?:expired|invalid|revoked)|(?:expired|invalid|revoked)[ _-](?:access[ _-])?token|unsupported[ _-](?:images?(?![ _-]size(?![a-z_]))|media[ _-]type)|(?:unsupported|invalid)[ _-](?:(?:mime|file)[ _-](?:type|format)|base64|image[ _-]data)|images?[ _-](?:(?:parse|decod(?:e|ing))[ _-](?:error|failed)|cannot[ _-]be[ _-]decoded)|corrupt(?:ed)?[ _-]image(?![a-z])|images?[ _-](?:(?:is|are)[ _-])?(?:corrupt(?:ed)?|damaged|malformed)(?![a-z])|(?:图片|图像)(?:文件)?(?:已|已经)?(?:损坏|破损|无效)|token[ _-]limit[ _-]exceeded|images?[ _-]too[ _-]small|(?:图片|图像)(?:尺寸|大小)?过小|invalid[ _-]image[ _-]format|image[ _-]moderation|images?[ _-](?:not[ _-]supported|unsupported)|does[ _-]not[ _-]support[ _-]images?|不支持(?:上传)?(?:图片|图像)|内容(?:安全|审核|违规)|访问令牌(?:过期|失效)|请求过于频繁|(?:\b(?:per|for|each|every)[\s_-]+|\/\s*)(?:(?:the|all|each|entire|whole|single|api|file)[\s_-]+){0,3}(?:users?|organi[sz]ations?|orgs?|projects?|keys?|tenants?|workspaces?|teams?|devices?|ips?|groups?|messages?|requests?|batches|batch|accounts?|sessions?|conversations?|clients?|calls?|uploads?|seconds?|minutes?|hours?|days?|weeks?|months?|years?)(?![a-z])|\b(?:old|previous(?:ly)?|former(?:ly)?|revoked|abolished|obsolete|expired|historical|deprecated|suggest(?:ed|ion)?|across|including\s+(?:all|both|the\s+entire)|per\s+(?:[0-9,]+\s+)?tokens?)\b|\b(?:inactive|example|illustrative|together|(?:all|both)\s+(?:the\s+)?(?:images|files|attachments|pictures))\b|(?:\/\s*|\bper\s+)(?:ms|s|secs?|mins?|hrs?|min|h)(?![a-z])|(?:\/\s*|每)(?:毫秒|秒|分钟?|小时|天|日|周|月)|(?:已)?过期|没有(?:大小|容量)?上限|[示范]例|举例|废弃|已废|旧版|原先|从前|未生效|无上限|仅供参考|按量计费|合并计算|总共|所有图像|全部图像|\b(?:soft[ _-]+(?:limit|cap)|(?:can|may)\s+be\s+exceeded|(?:permitted|allowed)\s+to\s+exceed|lifted|waived|across\s+(?:the\s+|a\s+)?(?:batch|request|message|images|files|all))\b|不生效|不限(?:制|大小)|整批|软限制|允许超出|已(?:被)?(?:移除|去除|撤销|废止|失效|取消|关闭|放宽|废除)|不再(?:生效|限制|适用)|历史值|每(?:个|位|一)?(?:用户|组织|项目|账号|账户|密钥|团队|租户|工作区|客户端|设备|请求)|(?:只收|仅支持|只支持)(?:纯)?文本|(?:only (?:accepts?|supports?) (?:plain )?text|text[- ]only (?:model|input|endpoint))|unsupported_input_modality|model[ _-]not[ _-]found|\bmodel\s+[^\n]{1,128}\s+does not exist\b|upstream_stream_duration_exceeded|upstream response exceeded the maximum stream duration|upstream (?:http\/2|http2) stream failed|upstream_(?:idle_timeout|aborted)|stream disconnected|auth_unavailable|no auth available|invalid[ _-]api[ _-]key|authentication|unauthorized|forbidden|permission[ _-]denied|quota|billing|insufficient[ _-]balance|rate[ _-]limit|usage[ _-]limit|(?:session[ _-]turn|context[ _-]length|input[ _-]item)[ _-]limit|context_length_exceeded|model_cooldown|max_output_tokens|source_model_unavailable|额度不足|配额|鉴权失败|次数(?:已)?超限/i;

function observedImageBytes(message, type = '', forRetry = false) {
  if (typeof message==='string' && require('./context-guard.cjs').limitDisclaimed(message)) return null;
  if (typeof message !== 'string' || message.length > 8192 || conflicts.test(type) || conflicts.test(message)) return null;
  if (/\brequest[ _-]+(?:body|size|payload)\b|请求体|整包|请求总大小/i.test(message)) return null;
  const text = message.replace(/\b(?:must\s+not\s+exceed|no\s+more\s+than)\b/gi,'cannot exceed');
  if (/\b(no|not|without|unlimited|unrestricted|unenforced|ineffective|total|overall|combined|aggregate|pixels?|megapixels?|dimensions?|resolution|disabled|removed|withdrawn|optional|recommend(?:ed|ation)?|advisory|allowed to upload)\b|\b(?:are|is|but|still)\s+(?:supported|accepted|permitted|allowed)\b|不限制|没有限制|无限制|不限(?:制|大小|字节)?|未(?:强制|执行|生效)|取消|已解除|未启用|合计|总计|总大小|所有图片|全部图片|累计|建议|推荐|可以上传|允许上传|分辨率|像素/i.test(text)) return null;
  // Accept two sizes only when the error identifies which one is the actual single-image limit.
  const explicit = /^(?:此|该)?(?:图片|图像)(?:大小)?(?:超过|大于|为)\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:bytes?|[kmgt]i?b|字节)\s*[,，。]\s*(?:实际|单张)(?:限制|上限)(?:为|是)\s*((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:bytes?|[kmgt]i?b|字节))[。.]?$/i.exec(text.trim())
    || /^(?:the )?image(?: (?:file|size))? (?:is (?:larger|greater) than|exceeds|is)\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:bytes?|[kmgt]i?b)\s*[,;.]\s*(?:the )?actual (?:per[- ]image )?(?:limit|maximum)(?: is|:)\s*((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:bytes?|[kmgt]i?b|字节))\.?$/i.exec(text.trim());
  if (explicit) return observedImageBytes('Image size limit is ' + explicit[1], type, forRetry);
  const clean = text.replace(/(?:\b(?:received|got|actual (?:file )?size(?: is)?)|当前图片(?:大小)?为|实际大小(?:为|是)?)\s*[:：]?\s*[\d,.]+\s*(?:bytes?|[kmgt]i?b|字节)/gi, '');
  const values = [...clean.matchAll(/(?<![\d,.])((?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)\s*(bytes?|[kmgt]i?b|字节)(?![a-z])/gi)];
  if (values.length !== 1) return null;
  const match = values[0];
  const prefix = clean.slice(0, match.index);
  if (!/(?:\bimages?(?: (?:file|payload|data|upload))?(?: size)?(?: is)?\s+(?:larger than|greater than|exceeds?|cannot exceed|must be (?:under|below|at most|less than|smaller than|cannot exceed|<=|≤|<)|max(?:imum)?|limit(?:ed)?)|\b(?:max(?:imum)?|limit)(?: allowed)?(?: size)?(?: for)? (?:per[- ]|each )?images?(?: file)?(?: size)?)(?:\s+(?:is|of|to|the|allowed|max(?:imum)?|permitted|size|limit)){0,5}\s*[:=]?\s*$|(?:图片|图像)(?:文件)?(?:大小)?(?:最大(?:允许)?(?:限制|大小)?|上限|不能超过|不得超过|不超过|不能大于|不得大于|超过|大于|限制为|必须小于)(?:为|是|不超过)?[：:\s]*$/i.test(prefix)) return null;
  const unit = match[2].toLowerCase();
  const exponent = 'kmgt'.indexOf(unit[0]) + 1;
  // Work in decimal digits so 1.001 MB stays 1001000 bytes. The diagnostic is already bounded.
  const [whole, fraction = ''] = match[1].replace(/,/g,'').split('.');
  const factor = (unit.includes('i') ? 1024n : 1000n) ** BigInt(exponent);
  const numerator = BigInt(whole + fraction) * factor;
  const strict = forRetry && /\bmust\s+be\s*(?:under\b|below\b|(?:less|smaller)\s+than\b|<(?![=]))|必须小于/i.test(prefix);
  const bytes = Number((numerator - (strict ? 1n : 0n)) / (10n ** BigInt(fraction.length)));
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : null;
}

function verifiedOpsRejections(value) {
  if (!value || typeof value !== 'object') return null;
  const groups = value.auth, business = value.business;
  if (!Array.isArray(groups) || !Array.isArray(business) || !groups.length || !business.length
      || groups.length > 256 || business.length > 256) return null;
  const codes = [...groups, ...business];
  if (!codes.every(code => typeof code === 'string' && /^[a-z0-9_]{1,80}$/.test(code))
      || new Set(codes).size !== codes.length) return null;
  return {auth:[...groups], business:[...business]};
}

// Inspect only rejected requests. Never walk metadata, parameter schemas,
// stringified tools or user prose for a data URL. No network image loading.
function candidates(input, rejection, selectedBuild = upstreamBuild) {
  if (input?.store === true || input?.background === true || input?.conversation || input?.previous_response_id) return null;
  // Check only the diagnostic envelope. A secondary throttle or account
  // denial takes precedence even when the primary message names a byte cap.
  const policy = verifiedOpsRejections(selectedBuild?.opsRejections);
  const guard=require('./context-guard.cjs');
  if (guard.terminalRejectionEvidence(rejection, true, selectedBuild) || guard.limitEvidenceConflict(rejection,{kind:'imageLimit'})) return null;
  const qualifiers = new Set();
  const pending = [rejection];
  for (let i=0; i<pending.length; ++i) {
    if (pending.length > 64) return null;
    const item = pending[i];
    if (Array.isArray(item)) {
      if (item.length > 64) return null;
      pending.push(...item);
      continue;
    }
    if (typeof item === 'string') {
      if (/^\s*[\[{]/.test(item)) {
        try {
          if (!uniqueJsonMembers(item)) return null;
          pending.push(JSON.parse(item));
        } catch { return null; }
      } else qualifiers.add(item);
      continue;
    }
    if (!item) continue;
    for (const key of ['response','error','errors','cause','detail','details','inner_error','incomplete_details','codex_error_info','upstream_error_message','error_message','upstream_message','upstream_error_detail','reason']) {
      const child = item[key];
      if (child && (typeof child === 'object' || typeof child === 'string')) pending.push(child);
    }
    if (['status','status_code','http_status','code'].some(key=>['401','402','403','429'].includes(String(item[key]))) ||
        (typeof item.type==='string' && item.type.startsWith('response.') && !['response.created','response.in_progress','response.queued','response.failed'].includes(item.type)) ||
        ['completed','incomplete','cancelled','canceled','done','requires_action'].includes(item.status) ||
        item.required_action!=null || item.incomplete_details!=null || item.retryable===false || item.retry_after_ms>0 ||
        /(?:_call|_call_output|_tool_result)$/.test(item.type) ||
        /^response\.(?:completed|incomplete|done|cancelled|canceled)$/.test(item.type) ||
        visibleImageOutput(item)) return null;
    for (const key of ['code','type','message','detail','reason','error','upstream_error_message','error_message','codex_error_info']) {
      if (typeof item[key] !== 'string') continue;
      if (conflicts.test(item[key])) return null;
      if (!['type','code'].includes(key)) qualifiers.add(item[key]);
    }
  }
  const detail = rejection?.error ?? rejection?.response?.error ?? rejection;
  const message = typeof detail === 'string' ? detail : detail?.message ?? detail?.detail;
  if (!Array.isArray(input?.input) || typeof message !== 'string' || message.length > 65536 ||
      !/(?:\bimage(?:s)?\b|图像|图片)/i.test(message) || !/\d\s*(?:bytes?|[KMGT]i?B|字节)/i.test(message)) return null;
  // Secondary diagnostics may qualify or contradict the primary rejection.
  // Never send headers, metadata or the full request envelope to the codec.
  const primary=observedImageBytes(message,'',true);
  for (const text of qualifiers) {
    if (text===message) continue;
    const alternate=observedImageBytes(text,'',true);
    if ((alternate && primary && alternate!==primary) || /\bno (?:size )?limit\b|无限制|无上限/i.test(text)) return null;
  }
  const rejectionText = [...new Set([message,...qualifiers])].join('\n');
  if (Buffer.byteLength(rejectionText) > 65536 || conflicts.test(rejectionText)) return null;
  const pictures = [];
  for (const item of input.input) {
    const parts = item?.type === 'function_call_output' || item?.type === 'custom_tool_call_output'
      ? item.output : item?.type === 'message' || item?.role ? item.content : null;
    if (!Array.isArray(parts)) continue;
    for (const part of parts) {
      if (!['input_image','image_url','image'].includes(part?.type)) continue;
      const holder = typeof part.image_url === 'string' ? part : part.image_url;
      const key = holder === part ? 'image_url' : 'url';
      const value = holder?.[key];
      if (typeof value !== 'string') continue;
      const prefix = /^data:image\/[a-z0-9.+-]+;base64,/i.exec(value);
      if (prefix) pictures.push({holder, key, data:value.slice(prefix[0].length)});
    }
  }
  return pictures.length ? {pictures, message:rejectionText, opsRejections:policy} : null;
}

function shrinkRejected(plan, signal, remainingMs = 30000) {
  if (!plan || signal?.aborted || remainingMs <= 0) return Promise.resolve(null);
  const {message, pictures} = plan;
  return new Promise(resolve => {
    const limit = pictures.reduce((n,p)=>n+p.data.length,65536);
    const chunks=[]; let size=0;
    const worker = spawn(process.env.CPA_IMAGE_PYTHON || 'python',
      ['-I','-B','-X','utf8',path.join(__dirname,'image-recovery.py')],
      {stdio:['pipe','pipe','ignore'],windowsHide:true,signal,timeout:Math.min(30000,remainingMs)});
    worker.on('error',()=>resolve(null));
    worker.stdin.on('error',()=>resolve(null));
    worker.stdout.on('error',()=>resolve(null));
    worker.stdout.on('data',chunk=>{
      size+=chunk.length;
      if(size>limit){worker.kill(); resolve(null);return;}
      chunks.push(chunk);
    });
    worker.once('close',code=>{
      if (code!==0 || !size || size>limit || signal?.aborted) return resolve(null);
      try {
        const {changed, limit:cap}=JSON.parse(Buffer.concat(chunks));
        if (!Number.isSafeInteger(cap) || cap<1 || !changed?.length) return resolve(null);
        const updates=new Map();
        for(const [index,data,mime] of changed){
          const p=pictures[index];
          if(!p || updates.has(p) || !['image/png','image/jpeg'].includes(mime) ||
             typeof data!=='string' || !data || Buffer.from(data,'base64').length>cap ||
             Buffer.from(p.data,'base64').length<=cap) return resolve(null);
          updates.set(p,'data:'+mime+';base64,'+data);
        }
        resolve({cap,count:updates.size,apply(){for(const [p,value] of updates)p.holder[p.key]=value;}});
      } catch {resolve(null);}
    });
    worker.stdin.end(JSON.stringify({message,images:pictures.map(p=>p.data), opsRejections:plan.opsRejections ?? null}));
  });
}
module.exports={candidates,shrinkRejected,imageDiagnostic,uniqueJsonMembers,observedImageBytes};
Object.assign(module.exports,{observedRequestBytes,requestRejection,compactRejectedRequest});
