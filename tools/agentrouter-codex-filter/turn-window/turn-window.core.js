// Shared request shaping for Bun and the network-free Magpie middleware.
import { estimateTokenCount } from "./vendor/tokenx.js";

export function clip(text, max) {
  if (text.length <= max) return text;
  if (max < 2) return "";
  const cut = max - 1;
  const tail = text.charCodeAt(cut - 1);
  return text.slice(0, tail >= 0xd800 && tail <= 0xdbff ? cut - 1 : cut) + "…";
}

export function textOf(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map(part => {
    if (["image", "image_url", "input_image", "input_audio", "input_file", "document"].includes(part?.type)) return "[attachment]";
    return textOf(part);
  }).filter(Boolean).join("\n");
  if (typeof content?.text === "string") return content.text;
  if (content && typeof content === "object") return textOf(content.content);
  return "";
}

// Model-side Responses items without a role: one run of them is one model reply.
const MODEL_ITEM = /^(?:reasoning|function_call|custom_tool_call|local_shell_call|computer_call|web_search_call|file_search_call|tool_search_call|code_interpreter_call|image_generation_call|mcp_call|mcp_list_tools|mcp_approval_request)$/;
function side(item) {
  const role = item?.role;
  if (role === "assistant") return "model";
  if (role === "system" || role === "developer") return "";
  if (!role && typeof item?.type === "string" && MODEL_ITEM.test(item.type)) return "model";
  return "input";
}
function unit() { return { items: [], users: 0, count: 0, user: "", next: "", assistant: "", tools: [], toolTexts: [], reply: true }; }
// Records text, tool names and tool results of one item into a unit (any protocol).
// User text before the unit's model reply goes to `user`, text after it to `next`.
function absorb(current, item, field = "user") {
  current.items.push(item);
  const role = item?.role, parts = Array.isArray(item?.content) ? item.content : [];
  if (role === "user") {
    current.users++;
    for (const part of parts) if (part?.type === "tool_result") {
      const text = textOf(part.content);
      if (text) current.toolTexts.push(text);
    }
    const own = textOf(parts.length ? parts.filter(part => part?.type !== "tool_result") : item.content);
    if (own) current[field] += (current[field] ? "\n" : "") + own;
  }
  if (role === "assistant") {
    const text = textOf(parts.length ? parts.filter(part => part?.type !== "tool_use") : item.content);
    if (text) current.assistant += (current.assistant ? "\n" : "") + text;
    for (const call of Array.isArray(item.tool_calls) ? item.tool_calls : []) if (typeof call?.function?.name === "string") current.tools.push(call.function.name);
    if (typeof item.function_call?.name === "string") current.tools.push(item.function_call.name);
    for (const part of parts) if (part?.type === "tool_use" && typeof part.name === "string") current.tools.push(part.name);
  }
  if (!role && typeof item?.name === "string" && MODEL_ITEM.test(item?.type || "")) current.tools.push(item.name);
  if (role === "tool" || role === "function" || /_output$/.test(item?.type || "")) {
    const raw = item.output ?? item.content;
    const text = textOf(raw) || (raw && typeof raw === "object" ? JSON.stringify(raw) : "");
    if (text) current.toolTexts.push(text);
  }
}

// Counting model replies: a unit is one model reply plus the tool results and input that follow it.
// The first unit also holds the input before the first reply. Kept history therefore always starts
// with a model reply whose tool calls and results stay together.
function parseSteps(protocol, items) {
  const lead = [], turns = [];
  let current = null, pre = null, prev = "", before = 0;
  for (const item of items) {
    const s = side(item);
    if (!current) {
      if (s === "" && !pre) { lead.push(item); continue; }
      if (s !== "model") { if (!pre) pre = unit(); absorb(pre, item); continue; }
      current = pre || unit(); pre = null; turns.push(current);
    } else if (s === "model" && prev !== "model") { current = unit(); turns.push(current); }
    if (s === "model" && (protocol !== "responses" ? item?.role === "assistant" : prev !== "model")) { current.count++; before++; }
    absorb(current, item, s === "model" || current.count ? "next" : "user");
    if (s) prev = s;
  }
  if (pre) { pre.reply = false; turns.push(pre); }
  return { items, lead, turns, before, leadCount: 0, extra: 0, countBy: "assistant" };
}

export function safeHistory(body) {
  if (!Array.isArray(body?.input) || body.previous_response_id || body.conversation || body.store === true || body.background === true) return false;
  const calls = new Map(), seen = new Set();
  for(const item of body.input){
    if (!item || typeof item !== 'object' || item.encrypted_content != null || item.tool_calls || item.function_call || item.image_url || item.file_id) return false;
    if (['function_call','custom_tool_call'].includes(item.type)) {
      if (typeof item.call_id !== 'string' || !item.call_id.trim() || seen.has(item.call_id)) return false;
      if (typeof item.name !== 'string' || !item.name || (item.arguments != null && typeof item.arguments !== 'string') ||
          (item.input != null && typeof item.input !== 'string')) return false;
      seen.add(item.call_id);
      calls.set(item.call_id,item.type+'_output');
    } else if (['function_call_output','custom_tool_call_output'].includes(item.type)) {
      if (!item.call_id || calls.get(item.call_id)!==item.type || typeof item.output!=='string') return false;
      calls.delete(item.call_id);
    } else if ((item.type && item.type!=='message') || !['user','assistant','developer','system'].includes(item.role)) return false;
    if (item.content != null && typeof item.content !== 'string' && (!Array.isArray(item.content) ||
      item.content.some(p=>!['text','input_text','output_text'].includes(p?.type)||typeof p.text!=='string'))) return false;
  }
  return calls.size === 0;
}

export function parseTurns(protocol = "chat", body, countBy = "user") {
  if (!["chat", "anthropic", "responses"].includes(protocol) || !body) return null;
  if (protocol === "responses" && (body.previous_response_id || body.conversation)) return null;
  const items = protocol === "responses" ? body.input : body.messages;
  if (!Array.isArray(items)) return null;
  if (countBy === "auto") {
    const users = parseTurns(protocol, body, "user"), models = parseSteps(protocol, items);
    return models.before >= users.before ? models : users;
  }
  if (countBy === "assistant") return parseSteps(protocol, items);
  const lead = [], turns = [];
  let current, before = 0;
  for (const item of items) {
    const role = item?.role;
    if (role === "user") before++;
    const parts = Array.isArray(item?.content) ? item.content : [];
    const toolContinuation = protocol === "anthropic" && parts.some(part => part?.type === "tool_result");
    if (role === "user" && (!toolContinuation || !current)) {
      current = { items: [item], users: 1, user: textOf(item.content), assistant: "", tools: [], toolTexts: [] };
      turns.push(current);
    } else if (!current) lead.push(item);
    else {
      current.items.push(item);
      if (role === "user") current.users++;
      if (role === "assistant") {
        const text = textOf(item.content);
        if (text) current.assistant += (current.assistant ? "\n" : "") + text;
        for (const call of Array.isArray(item.tool_calls) ? item.tool_calls : []) {
          if (typeof call?.function?.name === "string") current.tools.push(call.function.name);
        }
        if (typeof item.function_call?.name === "string") current.tools.push(item.function_call.name);
        for (const part of parts) if (part?.type === "tool_use" && typeof part.name === "string") current.tools.push(part.name);
      }
      if (["function_call", "custom_tool_call"].includes(item?.type) && typeof item.name === "string") current.tools.push(item.name);
      if (role === "tool" || role === "function" || ["function_call_output", "custom_tool_call_output", "tool_result"].includes(item?.type)) {
        const raw = item.output ?? item.content;
        const text = textOf(raw) || (raw && typeof raw === "object" ? JSON.stringify(raw) : "");
        if (text) current.toolTexts.push(text);
      }
      for (const part of parts) if (part?.type === "tool_result") {
        const text = textOf(part.content);
        if (text) current.toolTexts.push(text);
      }
      if (toolContinuation) {
        const extra = textOf(parts.filter(part => part?.type !== "tool_result"));
        if (extra) current.user += "\n" + extra;
      }
    }
  }
  for (const turn of turns) turn.count = turn.users;
  return { items, lead, turns, before, leadCount: lead.filter(item => item?.role === "user").length, extra: 1, countBy: "user" };
}

const oneLine = (text, max) => clip(text.slice(0, max * 4).replace(/\s+/g, " ").trim(), max);
export function turnLine(turn, cfg, depth = 1) {
  const chars = Math.max(16, Math.floor(cfg.digestChars / depth));
  const parts = [];
  if (turn.user || (!turn.assistant && !turn.tools.length && !turn.next)) parts.push("user: " + oneLine(turn.user, chars));
  if (turn.assistant) parts.push("assistant: " + oneLine(turn.assistant, Math.floor(chars / 2)));
  if (turn.tools.length) parts.push("tools: " + oneLine(turn.tools.slice(0, 16).join(","), 180));
  if (cfg.toolHead && turn.toolTexts.length) parts.push("last tool result: " + oneLine(turn.toolTexts[turn.toolTexts.length - 1], Math.max(12, Math.floor(cfg.toolHead / depth))));
  if (turn.next) parts.push("then user: " + oneLine(turn.next, chars));
  return "- " + parts.join(" | ");
}

// Sticky folding: the folded count only takes values on a fixed grid (first, first+step, ...).
// The boundary, the summary block and so the upstream prompt-cache prefix stay the same for `step`
// requests in a row instead of moving on every new turn. At each fold, exactly foldTo stay verbatim.
export function foldGrid(parsed, cfg) {
  const leadCount = parsed.leadCount ?? 0, extra = parsed.extra ?? 1;
  const room = cfg.limit - leadCount - extra;
  const first = Math.max(1, cfg.limit + 1 - leadCount - cfg.foldTo);
  const step = Math.max(1, room - cfg.foldTo + 1);
  const sum = parsed.turns.reduce((n, turn) => n + turn.count, 0);
  const over = parsed.before > cfg.limit;
  const need = over ? sum - room : 0;
  const folded = need <= 0 ? 0 : need <= first ? first : first + Math.ceil((need - first) / step) * step;
  return { room, first, step, sum, over, folded };
}
// Index of the first unit after a folded count `target` (units are never split).
function cutAt(turns, target) {
  let cut = 0, acc = 0;
  while (cut < turns.length && acc < target) acc += turns[cut++].count;
  return cut;
}
// The next grid fold, so its summary can be prepared before the request that needs it.
// `remaining` is how many more counted messages arrive before that fold applies.
export function nextFold(parsed, cfg) {
  const grid = foldGrid(parsed, cfg);
  const target = grid.folded ? grid.folded + grid.step : grid.first;
  const remaining = grid.folded ? grid.folded + grid.room + 1 - grid.sum : cfg.limit + 1 - parsed.before;
  const cut = cutAt(parsed.turns, target);
  // Only a closed prefix: the newest unit still grows while the agent works.
  if (cut < 1 || cut > parsed.turns.length - 1) return null;
  return { cut, remaining };
}

export function estimateText(text) {
  // Chunk large strings so large attachment encodings don't hit engine regexp limits.
  let tokens = 0;
  for (let i = 0; i < text.length; i += 8192) {
    const chunk = text.slice(i, i + 8192);
    tokens += Math.max(Math.ceil(chunk.length / 7), estimateTokenCount(chunk));
  }
  return tokens;
}
const estimateItems = items => items.reduce((sum, item) => sum + 4 + estimateText(JSON.stringify(item)), 0);
const instructions = item => item?.role === "system" || item?.role === "developer";
const inputFields = ["system", "instructions", "tools", "functions", "tool_choice", "response_format", "text"];
function fixedTokens(body) {
  return 8 + inputFields.reduce((sum, key) => body[key] == null ? sum : sum + estimateText(JSON.stringify(body[key])), 0);
}
export function estimatedInput(body, parsed) {
  return fixedTokens(body) + estimateItems(parsed.items);
}

// Quoted history is supplied as data. A synthetic assistant reply would count
// against reply limits and would incorrectly assert that the model consented.
function historyPair(protocol, block) {
  if (protocol === "anthropic") return [{ role:"user", content:[{ type:"text", text:block }] }];
  if (protocol === "responses") return [{ type:"message", role:"user", content:[{ type:"input_text", text:block }] }];
  return [{ role:"user", content:block }];
}

const OMIT_NOTE = "[turn-window] Earlier turns were omitted by magpie to fit the request budget; the newest turns follow unchanged.";

export function planWindow(protocol, body, parsed, cfg) {
  const beforeTokens = cfg.contextTokens ? estimatedInput(body, parsed) : null;
  if (parsed.before <= cfg.limit && (!cfg.contextTokens || beforeTokens <= cfg.contextTokens)) return { beforeTokens };
  const turns = parsed.turns;
  if (!turns.length) return { beforeTokens, reason:"budget_unmet" };
  const count = turn => turn.count;
  const leadCount = parsed.leadCount ?? 0, extra = parsed.extra ?? 1, byModel = parsed.countBy === "assistant";
  const pairOf = text => historyPair(protocol, text);
  const lead = parsed.lead.slice();
  const budget = cfg.contextTokens;
  // The turn limit decides a sticky cut on the fold grid; units (a turn, or a model reply with its
  // tool results) are never split, and the newest unit is always kept.
  const grid = foldGrid(parsed, cfg);
  let cut = grid.over ? Math.min(turns.length - 1, cutAt(turns, grid.folded)) : 0;
  let tokens = 0;
  if (budget) {
    // The independent token budget may fold further, never less.
    const reserve = Math.min(320, Math.max(128, Math.ceil(budget * 0.12)));
    let protectedCost = 0;
    for (const turn of turns) protectedCost += estimateItems(turn.items.filter(instructions));
    const costs = turns.map(turn => estimateItems(turn.items.filter(item => !instructions(item))));
    if (beforeTokens > budget) cut = Math.min(turns.length - 1, Math.max(cut, 1));
    const base = fixedTokens(body) + estimateItems(lead) + protectedCost;
    let keptCost = 0;
    for (let i = cut; i < turns.length; i++) keptCost += costs[i];
    while (cut < turns.length - 1 && base + keptCost + reserve > budget) keptCost -= costs[cut++];
    tokens = base + keptCost;
  }
  const folded = turns.slice(0, cut), kept = turns.slice(cut);
  for (const turn of folded) for (const item of turn.items) if (instructions(item)) lead.push(item);
  const trailing = [];
  for (const turn of kept) for (const item of turn.items) trailing.push(item);
  const keptCount = kept.reduce((n, turn) => n + count(turn), 0);
  const canAdd = !!folded.length && keptCount + leadCount + extra <= cfg.limit;
  const fits = text => canAdd && text.length <= cfg.digestBudget && (!budget || tokens + estimateItems(pairOf(text)) <= budget);
  function finish(text, mode, metadata = {}) {
    // Kept model-reply history starts with a reply; a short user note keeps the request well formed.
    const block = text || (byModel && folded.length ? OMIT_NOTE : "");
    const pair = block ? pairOf(block) : [];
    const afterTokens = budget ? tokens + estimateItems(pair) : null;
    const after = keptCount + leadCount + (block ? extra : 0);
    const out = { ...body, [protocol === "responses" ? "input" : "messages"]: lead.concat(pair, trailing) };
    const reason = after > cfg.limit ? "turn_limit_unmet" : budget && afterTokens > budget ? "budget_unmet" : "";
    if (reason || !folded.length) return { out:undefined, mode:"unchanged", reason:reason||"budget_unmet", beforeTokens, afterTokens:beforeTokens, after:parsed.before, folded:0, kept:parsed.turns.length, modelCovered:0, excerpts:0, omitted:0, merged:0 };
    return { out, mode:text?mode:"omitted", reason:text?reason:"history_omitted", beforeTokens, afterTokens, after, folded:folded.length, kept:kept.length, ...metadata, ...(!text?{modelCovered:0,excerpts:0,merged:0,omitted:folded.length}:{}) };
  }
  return { folded, kept, beforeTokens, canAdd, fits, finish, tokenRoom:budget ? budget-tokens : Infinity, historyCost:text=>budget ? estimateItems(pairOf(text)) : 0 };
}

// The raw option preserves message text and order, not role boundaries. Never flatten calls, media, metadata or instructions.
export function mergeHistory(window, cfg) {
  if (!cfg.mergeOriginal || !window.canAdd) return "";
  const lines = ["[turn-window] Earlier messages (verbatim text; original roles are labels):"];
  let left = cfg.digestBudget - lines[0].length;
  for (const turn of window.folded) for (const item of turn.items) {
    if (instructions(item)) continue; // Already retained, with original authority, in lead.
    if (["function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output"].includes(item?.type)) {
      const line = "quoted tool record: " + JSON.stringify(item);
      left -= line.length + 1;
      if (left < 0) return "";
      lines.push(line);
      continue;
    }
    if (!item || !["user", "assistant"].includes(item.role) || Object.keys(item).some(key => !["role", "content", "type"].includes(key)) || (item.type && item.type !== "message")) return "";
    const c = item.content;
    const plainParts = Array.isArray(c) && c.length && c.every(p => p && ["text", "input_text", "output_text"].includes(p.type) && typeof p.text === "string" && Object.keys(p).every(key => key === "type" || key === "text"));
    if (typeof c !== "string" && !plainParts) return "";
    const text = typeof c === "string" ? c : c.map(part => part.text).join("\n");
    left -= 1 + item.role.length + 2 + text.length;
    if (left < 0) return "";
    lines.push(item.role + ": " + text);
  }
  const text = lines.join("\n");
  return window.fits(text) ? text : "";
}

export function excerpts(window, cfg, start = 0, base = "") {
  const folded = window.folded, end = folded.length;
  if (!window.canAdd) return { text:"", excerpts:0, omitted:end - start };
  const header = base || "[turn-window] Earlier turns were compressed by magpie (excerpts only, details may be missing). The newest turns follow unchanged.";
  // Do not present a pinned question as the entire first turn when there are results.
  const firstTurn = folded[0];
  const pinned = !start && !base && cfg.pinFirst && firstTurn?.user && !firstTurn.tools?.length && !firstTurn.toolTexts?.length && !firstTurn.assistant && firstTurn.user;
  const from = pinned ? 1 : start;
  const render = (head, lines, omitted) => [head, omitted ? "(+" + omitted + " earlier turns elided for length)" : "", ...lines].filter(Boolean).join("\n");
  // Reserve room for the omission notice. Try deep then shallow excerpts; when needed, keep only the newest.
  let head = header;
  if (pinned) for (const cap of [2400, 600, 150, 40]) {
    const title = cap === 2400 && pinned.length <= cap ? "(kept word for word)" : "(excerpt)";
    const candidate = header + "\n\n-- start of this conversation " + title + " --\nuser: " + clip(pinned, cap);
    if (window.fits(render(candidate, [], end - from))) { head = candidate; break; }
  }
  const pinCount = head !== header ? 1 : 0;
  const first = pinCount ? from : start;
  let best = { text: render(head, [], end - first), excerpts:pinCount, omitted:end - first };
  for (const depth of [1, 4, 12]) {
    const reversed = [];
    let chars = head.length, tokens = window.historyCost(head);
    const notice = "(+" + (end-first) + " earlier turns elided for length)";
    const noticeChars = notice.length + 1, noticeTokens = estimateText(JSON.stringify(notice)) + 4;
    for (let i = end - 1; i >= first; i--) {
      const line = turnLine(folded[i], cfg, depth), cost=estimateText(JSON.stringify(line))+4;
      if (chars+line.length+1+(i>first?noticeChars:0)>cfg.digestBudget || tokens+cost+(i>first?noticeTokens:0)>window.tokenRoom) break;
      reversed.push(line); chars+=line.length+1; tokens+=cost;
    }
    const lines = reversed.reverse();
    // One exact check (binary-searching a suffix only if estimates were optimistic), not quadratic prefix re-estimates.
    let size=lines.length;
    const candidate=n=>render(head,lines.slice(lines.length-n),end-first-n);
    if (!window.fits(candidate(size))) {
      let low=0,high=size;
      while(low<high){const middle=Math.ceil((low+high)/2);if(window.fits(candidate(middle)))low=middle;else high=middle-1;}
      size=low;
    }
    const omitted = end-first-size;
    if (size+pinCount>best.excerpts) best={text:candidate(size),excerpts:size+pinCount,omitted};
    if (!omitted) break;
  }
  if (!window.fits(best.text)) return { text:base && window.fits(base) ? base : "", excerpts:0, omitted:end - start };
  return { ...best, partial:best.excerpts };
}
