import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';

// Upstream model-turn ceilings and the local planner's 500-turn fold window
// are separate boundaries. Keep persisted evidence wide enough for large caps.
const MAX_LEARNED_LIMIT = 100000;

// Only explicit conversation-size errors qualify. Token limits, rate limits and
// arbitrary numbers in model names or request ids must never become turn caps.
export function turnLimitError(reply) {
  let value=reply;
  if(typeof value==='string') {try{value=JSON.parse(value);}catch{value={message:value};}}
  const error=value?.error ?? value?.response?.error ?? value;
  const code=String(error?.code ?? error?.type ?? value?.code ?? '');
  const message=typeof error==='string'?error:String(error?.message ?? value?.message ?? '');
  const evidence = [value,value?.response,error].flatMap(item=>['code','type','status','status_code','http_status']
    .map(key=>item?.[key]).filter(field=>typeof field==='string'||typeof field==='number')).join(' ');
  if (/\b(?:401|403|429)\b|quota|(?:usage|rate)[_ -]?limit|billing|too_many_requests|invalid[_ -]?api[_ -]?key|authentication[_ -]?error|unauthori[sz]ed|forbidden|permission[_ -]?denied|insufficient[_ -]?(?:balance|credit)|额度|配额|余额不足|认证失败|权限不足|频率限制/i.test(evidence+' '+message)) return null;
  if (/\b(?:per|each|every)\s+(?:\d+\s+)?(?:second|minute|hour|day|week|month)s?\b|每\s*(?:\d+\s*)?(?:秒|分钟|小时|天|日|周|月)/i.test(message)) return null;
  const known=/^(session_turn_limit_exceeded|conversation_turn_limit_exceeded|max_turns_exceeded|too_many_turns)$/i.test(code);
  const patterns=[/(?:当前会话已满|(?:会话|对话|轮次|轮数)[^\n。]{0,24}?(?:上限|最多|限制|已满))\s*[:：为是]?\s*(\d{1,6})\s*(?:轮|次)/i,/(?:最多|上限|限制)\s*[:：为是]?\s*(\d{1,6})\s*轮(?:对话|会话)?/i,/(?:maximum|max|limit(?:\s+is)?|limited\s+to)\s*(?:of\s*)?[:=]?\s*(\d{1,6})\s*(?:conversation\s+|session\s+)?turns?\b(?!\s+per\s+(?:second|minute|hour|day|week|month)\b)/i,/(?:conversation|session|turn)\s*(?:turns?\s*)?limit\s*(?:is|of|:|=)?\s*(\d{1,6})\b/i];
  patterns.push(/(?:当前会话模型已回复|(?:this\s+)?conversation has reached|(?:this\s+)?session (?:has )?reached)\s*(\d{1,6})\s*(?:轮|turns?|model turns?)(?!\s+per\s+(?:second|minute|hour|day|week|month)\b)/i);
  // “本会话累计调用已达 100 次上限”按模型调用次数计数，不按用户发言数：
  // 一条用户消息经工具循环会变成多次模型调用。按 assistant 口径计数。
  patterns.push(/(?:本|当前)?会话[^\n。]{0,24}?(?:累计)?(?:调用|请求)[^\n。]{0,16}?(?:已达|达到)\s*(\d{1,6})\s*(?:次|个)?\s*上限/i);
  const found=patterns.map(re=>re.exec(message)).find(Boolean);
  if(!known && !found)return null;
  let limit=found?Number(found[1]):null;
  if(known && limit===null)for(const k of ['max_turns','turn_limit','maximum_turns'])if(Number.isInteger(error?.[k])){limit=error[k];break;}
  if(limit!==null && (limit<2 || limit>MAX_LEARNED_LIMIT))return null;
  const countBy=(known || /模型已回复|model turns?|\bturns?\b|累计调用|(?:model\s+)?calls?\s+(?:limit|reached)/i.test(message))?'assistant':'';
  return {limit,code:'turn_limit',...(countBy?{countBy}:{})};
}

export function limitScope(provider,model,protocol,countBy,identity='') {
  return createHash('sha256').update(JSON.stringify([provider.toLowerCase(),model,protocol,countBy,identity])).digest('hex');
}

export function createAdaptiveLimits(file,now=Date.now) {
  let entries={};
  try{const data=JSON.parse(fs.readFileSync(file,'utf8'));if(data.version===1)entries=data.entries || {};}catch{}
  function get(scope){const e=entries[scope];return e&&Number.isInteger(e.limit)&&e.limit>=2&&e.limit<=MAX_LEARNED_LIMIT?{...e}:null;}
  function set(scope,fields) {
    entries[scope]={...get(scope),...fields,at:now()};
    entries=Object.fromEntries(Object.entries(entries).sort((a,b)=>b[1].at-a[1].at).slice(0,512));
    const tmp=file+'.'+process.pid+'.tmp';
    try{fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(tmp,JSON.stringify({version:1,entries}),{mode:0o600});fs.renameSync(tmp,file);}catch{try{fs.unlinkSync(tmp);}catch{}}
    return get(scope);
  }
  return {
    get,
    clear(scope) {
      const next = {...entries};
      if (scope) delete next[scope];
      const kept = scope ? next : {};
      const tmp = file + '.' + process.pid + '.tmp';
      fs.mkdirSync(path.dirname(file), {recursive:true});
      fs.writeFileSync(tmp, JSON.stringify({version:1,entries:kept}), {mode:0o600});
      fs.renameSync(tmp,file);
      entries = kept;
    },
    choose(scope,fallback,canRecover,before) {
      const e=get(scope);
      if(!e)return {limit:fallback,source:'initial',probing:false};
      // A saved lower ceiling takes effect immediately, even if an older
      // request verified a larger bound. Cached evidence never raises it.
      if(e.limit>=fallback)return {limit:fallback,source:e.limit===fallback?(e.source || 'learned'):'initial',probing:false};
      // Probe with real traffic only, while the host can hide a refusal. No
      // synthetic model calls and no test that could interrupt an older host.
      if(canRecover && before>e.limit && now()>=(e.probeAt || 0) && e.limit<MAX_LEARNED_LIMIT) {
        set(scope,{probeAt:now()+1800000});
        return {limit:fallback,source:'probe',probing:true,previous:e.limit};
      }
      return {limit:e.limit,source:e.source || 'learned',probing:false};
    },
    learn(scope,limit,source='learned') {return set(scope,{limit,source,probeAt:now()+1800000});},
    success(scope,limit,previous) {
      const current=get(scope);
      // An overlapping request that learned a smaller bound wins over a stale
      // probe. A successful request never invents a limit above what was sent.
      if(current && (previous===null || previous!==undefined && current.limit!==previous))return;
      if(!current || limit>current.limit)set(scope,{limit,source:'verified',probeAt:now()+1800000});
    },
  };
}
