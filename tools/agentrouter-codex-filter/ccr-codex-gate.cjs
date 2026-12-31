'use strict';

// CCR gate compatibility for native Codex (0.180+, `tool_mode: code_mode_only`).
//
// Codex 0.180 advertises its MCP tools as *deferred namespaces* in a developer
// message:
//
//   <tools>
//   Deferred tool namespaces:
//   - mcp__ccr_retrieve
//   - ...
//   </tools>
//
// When `tool_mode` is `code_mode_only`, the request has no client `tool_search`
// function and no `additional_tools` input item. Instead the only way to call
// the deferred tool is the custom `exec` code tool, whose global `tools` object
// exposes the nested tool as `mcp__ccr_retrieve__omniroute_ccr_retrieve` (also
// listed in `ALL_TOOLS`). Verified against the exact request captured from
// codex-cli 0.180.0 with model gpt-6.3-astra.
//
// The synchronized compress-core `harness.js` requires a client `tool_search`
// or `additional_tools` declaration for the standalone `- mcp__ccr_retrieve`
// line, so native Codex code-mode requests are classified `none`
// (`no_retrieve_tool`) and CCR never replaces anything. This module recognizes
// only that concrete, verifiable capability: an `exec` code tool plus a trusted
// `Deferred tool namespaces` listing. It never scans user/assistant text and
// never claims capability from a bare tool mention.
//
// It also builds/injects the matching `[CCR protocol]` instruction that tells
// the model to call the tool through `exec` (the generic upstream instruction
// only names the bare `omniroute_ccr_retrieve` tool, which is not callable from
// code-mode tool declarations).

const CCR_RETRIEVE_TOOL_NAME = 'omniroute_ccr_retrieve';
const CCR_PROTOCOL_MARKER_SENTINEL = '[CCR protocol]';
const STANDALONE_CCR_NAMESPACES = new Set(['mcp__ccr_retrieve', 'mcp__ccr-retrieve']);
const NAMESPACE_LINE_RE = /^-\s+(mcp__[A-Za-z0-9_.-]+)(?::\s*(.*))?$/;

/** Normalize a deferred namespace to the JS identifier Codex exposes on `tools`. */
function codexToolIdentifier(namespace) {
  return String(namespace).replace(/-/g, '_');
}

/** The nested tool name Codex exposes for the standalone CCR namespace. */
function codexRetrieveToolName(namespace) {
  return codexToolIdentifier(namespace) + '__' + CCR_RETRIEVE_TOOL_NAME;
}

/** Trusted tool-contract text only: system/instructions and developer messages. */
function trustedContractTexts(body) {
  const out = [];
  const take = value => { if (typeof value === 'string') out.push(value); };
  if (!body || typeof body !== 'object') return out;
  take(body.instructions);
  take(body.system);
  for (const part of Array.isArray(body.systemInstruction?.parts) ? body.systemInstruction.parts : []) {
    take(part?.text);
  }
  if (Array.isArray(body.system)) {
    for (const part of body.system) if (typeof part?.text === 'string') take(part.text);
  }
  for (const messages of [body.messages, body.input]) {
    if (!Array.isArray(messages)) continue;
    for (const message of messages) {
      if (!message || (message.role !== 'system' && message.role !== 'developer')) continue;
      // Responses `input` may carry non-message developer items; only messages
      // carry a trusted tool listing for this purpose.
      if (messages === body.input && message.type !== undefined && message.type !== 'message') continue;
      take(message.content);
      if (Array.isArray(message.content)) {
        for (const part of message.content) {
          if (part && (part.type === 'text' || part.type === 'input_text' || part.type === 'output_text')) {
            take(part.text);
          }
        }
      }
    }
  }
  return out;
}

/**
 * Replay the tool-listing updates in trusted contract text and return the
 * currently listed deferred namespaces (namespace -> description).
 *
 * Mirrors the upstream `harness.js` parser semantics: a full
 * `Deferred tool namespaces:` block resets the set, `Added`/`Removed` blocks
 * update it, and a truncated/empty notice clears it.
 */
function deferredNamespaceList(texts) {
  const namespaces = new Map();
  for (const text of texts) {
    let section = null;
    for (const rawLine of String(text).split(/\r?\n/)) {
      const line = rawLine.trim();
      if (line === 'Deferred tool namespaces:') {
        namespaces.clear();
        section = 'available';
        continue;
      }
      if (line === 'Added deferred tool namespaces:') {
        section = 'available';
        continue;
      }
      if (line === 'Removed deferred tool namespaces:') {
        section = 'removed';
        continue;
      }
      if (line === 'No deferred tool namespaces remain.' ||
          (section && /^\.\.\. \d+ additional namespaces omitted\.$/.test(line))) {
        // A truncated update can hide a changed or removed namespace.
        namespaces.clear();
        section = null;
        continue;
      }
      if (!line.startsWith('- ')) {
        section = null;
        continue;
      }
      if (!section) continue;
      const match = NAMESPACE_LINE_RE.exec(line);
      if (!match) continue;
      const [, namespace, description = ''] = match;
      namespaces.delete(namespace);
      if (section === 'available') namespaces.set(namespace, description);
    }
  }
  return namespaces;
}

/**
 * Codex code-mode `exec` tool: a custom (or function) tool named `exec` whose
 * description exposes nested tools on the global `tools` object / ALL_TOOLS.
 */
function findCodexCodeModeTool(body) {
  const tools = Array.isArray(body?.tools) ? body.tools : [];
  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    if (tool.name !== 'exec' || (tool.type !== 'custom' && tool.type !== 'function')) continue;
    const description = typeof tool.description === 'string' ? tool.description : '';
    if (/global\s+`?tools`?\s+object/i.test(description) || /\bALL_TOOLS\b/.test(description)) return tool;
  }
  return null;
}

/**
 * Detect the native Codex code-mode deferred CCR capability.
 * Returns null unless BOTH the code-mode executor and a trusted deferred CCR
 * namespace listing are present.
 */
function detectCodexCodeModeRetrieve(body) {
  if (!body || typeof body !== 'object') return null;
  // A listed deferred tool is usable only if the current request permits exec.
  const choice = body.tool_choice;
  const permitsExec = opt => ['custom','function'].includes(opt?.type) && (opt.name || opt.function?.name || opt.custom?.name) === 'exec';
  if (choice != null && !['auto','required','any'].includes(choice) && !permitsExec(choice) &&
      !(choice.type === 'allowed_tools' && Array.isArray(choice.tools) && choice.tools.some(permitsExec))) return null;
  if (String(body.tool_config?.function_calling_config?.mode || body.toolConfig?.functionCallingConfig?.mode || '').toUpperCase() === 'NONE') return null;
  const codeModeTool = findCodexCodeModeTool(body);
  if (!codeModeTool) return null;
  const namespaces = deferredNamespaceList(trustedContractTexts(body));
  for (const [namespace] of namespaces) {
    if (!STANDALONE_CCR_NAMESPACES.has(namespace)) continue;
    const normalized = codexToolIdentifier(namespace);
    const toolName = codexRetrieveToolName(namespace);
    return {
      mode: 'deferred',
      via: 'codex-exec',
      namespace: normalized,
      toolName,
      callHint: 'from the Codex `exec` code tool call `await tools.' + toolName + '({ hash })`'
        + ' (the tool is listed in `ALL_TOOLS` as `' + toolName + '`)'
    };
  }
  return null;
}

/** Protocol instruction matching the code-mode calling convention. */
function buildCodexCodeModeCcrInstruction(detection) {
  const toolName = detection && detection.toolName
    ? detection.toolName : codexRetrieveToolName('mcp__ccr_retrieve');
  return CCR_PROTOCOL_MARKER_SENTINEL + ' This conversation uses content-compression-retrieve (CCR).'
    + ' When you see a marker like `[CCR retrieve hash=<24hex> chars=N]` in a message, it means the full'
    + ' original text (N characters) was stored and replaced with this marker to save space — retrieve it'
    + ' from the Codex `exec` code tool: `await tools.' + toolName + '({ hash: "<24hex>" })`.'
    + ' The tool is listed in `ALL_TOOLS` as `' + toolName + '`; filter ALL_TOOLS by name if you are unsure.'
    + ' Copy the hash EXACTLY as written — all 24 hexadecimal characters, never truncated, abbreviated, or'
    + ' reformatted — a single wrong character will make the retrieval fail.'
    + ' If you instead see a marker like `[dedup:ref sha=...]`, it means that content already appeared'
    + ' earlier in this conversation — look back in the message history for it; do NOT call CCR retrieve for it.';
}

function textContainsSentinel(text) {
  return typeof text === 'string' && text.includes(CCR_PROTOCOL_MARKER_SENTINEL);
}

/** Would adding the instruction duplicate one already present in the request? */
function bodyHasCcrProtocolSentinel(body) {
  if (!body || typeof body !== 'object') return false;
  if (textContainsSentinel(body.instructions) || textContainsSentinel(body.system)) return true;
  if (Array.isArray(body.system)) {
    for (const part of body.system) if (textContainsSentinel(part?.text)) return true;
  }
  for (const part of Array.isArray(body.systemInstruction?.parts) ? body.systemInstruction.parts : []) {
    if (textContainsSentinel(part?.text)) return true;
  }
  for (const messages of [body.messages, body.input]) {
    if (!Array.isArray(messages)) continue;
    for (const message of messages) {
      if (!message || typeof message !== 'object') continue;
      if (textContainsSentinel(message.content)) return true;
      if (Array.isArray(message.content)) {
        for (const part of message.content) if (textContainsSentinel(part?.text)) return true;
      }
    }
  }
  return false;
}

/**
 * Inject the Codex code-mode CCR instruction on the Responses `instructions`
 * field (same field the upstream injector uses for responses). Returns true
 * only when the request text changed.
 */
function injectCodexCodeModeCcrInstruction(body, detection) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  if (bodyHasCcrProtocolSentinel(body)) return false;
  const instruction = buildCodexCodeModeCcrInstruction(detection);
  if (typeof body.instructions === 'string' && body.instructions.length > 0) {
    body.instructions = body.instructions + '\n\n' + instruction;
  } else {
    body.instructions = instruction;
  }
  return true;
}

module.exports = {
  CCR_RETRIEVE_TOOL_NAME,
  CCR_PROTOCOL_MARKER_SENTINEL,
  trustedContractTexts,
  deferredNamespaceList,
  findCodexCodeModeTool,
  detectCodexCodeModeRetrieve,
  buildCodexCodeModeCcrInstruction,
  bodyHasCcrProtocolSentinel,
  injectCodexCodeModeCcrInstruction
};
