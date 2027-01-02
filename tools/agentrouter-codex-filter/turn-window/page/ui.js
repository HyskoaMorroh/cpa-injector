const TOKEN = window.__TW_PAGE_TOKEN__ || "";
const VERSION = window.__TW_VERSION__ || "";
const COMPACTION_PRESETS = [
  { id: "concise", label: "简洁摘要" },
  { id: "detailed", label: "详细摘要" },
  { id: "handoff", label: "交接报告" },
  { id: "checklist", label: "检查清单" },
  { id: "english", label: "English summary" },
];
const INITIAL_CHANNEL = {
  enabled: true,
  limit: 105,
  foldTo: 0,
  countBy: "user",
  maxRetries: 4,
  retryOnLimit: true,
  adaptiveLimits: true,
  qualityGuard: false,
  qualitySeedEnabled: false,
  qualityMinUserTurns: 2,
  qualityMinAssistantTurns: 15,
  qualityMaxAssistantTurns: 100,
  qualityMinToolCalls: 1,
  qualityMinOutputTokens: 512,
  compactionPrompt: "",
  compactionPresets: [],
  compactionPromptEnabled: false,
  summaryOn: false,
  summaryBackground: true,
  summaryModels: [],
};

let currentConfig = null;
let currentCatalog = { channels: [], modelCount: 0, error: "", summaryHealth: {} };
let clearKeyRequested = false;
const addedChannels = new Map();
let openComboClose = null;

const $ = (id) => document.getElementById(id);
function toast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, 3200);
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

document.addEventListener("mousedown", (e) => {
  if (openComboClose && !e.target.closest(".combo.open")) {
    openComboClose();
  }
});

// 通用可搜索下拉框：搜索输入与下拉选项合二为一，点击展开，输入即筛选，点选或回车即触发 onSelect。
function mountSearchCombo(container, { placeholder, emptyText, getGroups, onSelect }) {
  container.innerHTML = `
    <div class="combo-control">
      <input type="text" class="combo-input" autocomplete="off" spellcheck="false" placeholder="${escapeHtml(placeholder)}">
      <span class="combo-arrow">▾</span>
    </div>
    <div class="combo-menu" hidden></div>
  `;
  const input = container.querySelector(".combo-input");
  const menu = container.querySelector(".combo-menu");
  let flatOptions = [];
  let activeIdx = -1;

  const close = () => {
    container.classList.remove("open");
    menu.hidden = true;
    activeIdx = -1;
    if (openComboClose === close) openComboClose = null;
  };

  const renderMenu = () => {
    const q = input.value.trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const groups = getGroups();
    flatOptions = [];
    let html = "";
    for (const g of groups) {
      const matched = g.items.filter((item) => {
        if (!tokens.length) return true;
        const hay = `${g.label || ""} ${item.label} ${item.value} ${item.sub || ""}`.toLowerCase();
        return tokens.every((t) => hay.includes(t));
      });
      if (!matched.length) continue;
      if (g.label) html += `<div class="combo-group">${escapeHtml(g.label)} (${matched.length})</div>`;
      for (const item of matched) {
        const idx = flatOptions.length;
        flatOptions.push(item);
        html += `<button type="button" class="combo-opt" data-idx="${idx}"><span class="mono">${escapeHtml(item.label)}</span>${item.sub ? `<span class="combo-opt-sub">${escapeHtml(item.sub)}</span>` : ""}</button>`;
      }
    }
    if (!flatOptions.length) {
      html = `<div class="combo-empty">${escapeHtml(tokens.length ? "没有匹配的选项" : (emptyText || "暂无可选项"))}</div>`;
    }
    menu.innerHTML = html;
    activeIdx = flatOptions.length ? 0 : -1;
    highlight();
    menu.querySelectorAll(".combo-opt").forEach((btn) => {
      btn.addEventListener("mousedown", (e) => {
        e.preventDefault();
        const chosen = flatOptions[Number(btn.dataset.idx)];
        if (chosen) pick(chosen);
      });
    });
  };

  const highlight = () => {
    const btns = menu.querySelectorAll(".combo-opt");
    btns.forEach((b, i) => b.classList.toggle("active", i === activeIdx));
    if (activeIdx >= 0 && btns[activeIdx]) btns[activeIdx].scrollIntoView({ block: "nearest" });
  };

  const open = () => {
    if (openComboClose && openComboClose !== close) openComboClose();
    openComboClose = close;
    container.classList.add("open");
    menu.hidden = false;
    renderMenu();
  };

  const pick = (item) => {
    input.value = "";
    close();
    onSelect(item);
  };

  input.addEventListener("focus", open);
  input.addEventListener("click", () => { if (menu.hidden) open(); });
  input.addEventListener("input", () => {
    if (menu.hidden) open();
    else renderMenu();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { close(); input.blur(); return; }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (menu.hidden) { open(); return; }
      if (flatOptions.length) { activeIdx = (activeIdx + 1) % flatOptions.length; highlight(); }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (flatOptions.length) { activeIdx = (activeIdx - 1 + flatOptions.length) % flatOptions.length; highlight(); }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (!menu.hidden && activeIdx >= 0 && flatOptions[activeIdx]) pick(flatOptions[activeIdx]);
    }
  });

  return { close, refresh: renderMenu };
}

async function api(path, options = {}) {
  const cleanPath = String(path || "").replace(/^\/+/, "");
  const res = await fetch(cleanPath, {
    cache: "no-store",
    ...options,
    headers: {
      "content-type": "application/json",
      "x-tw-token": TOKEN,
      ...(options.headers || {}),
    },
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

function bindTabs() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".panel").forEach((p) => { p.hidden = p.id !== `panel-${btn.dataset.tab}`; });
      if (btn.dataset.tab === "activity") void loadActivityAndLimits();
    });
  });
}

function catalogById() {
  const map = new Map();
  for (const ch of currentCatalog.channels || []) map.set(ch.id, ch);
  return map;
}

function makeDraft(raw = {}) {
  const list = [...new Set([raw.summaryModel, ...(Array.isArray(raw.summaryFallbackModels) ? raw.summaryFallbackModels : [])].map((s) => String(s || "").trim()).filter(Boolean))];
  return {
    enabled: raw.enabled !== false,
    limit: raw.limit ?? INITIAL_CHANNEL.limit,
    foldTo: raw.foldTo ?? INITIAL_CHANNEL.foldTo,
    countBy: raw.countBy || INITIAL_CHANNEL.countBy,
    maxRetries: raw.maxRetries ?? INITIAL_CHANNEL.maxRetries,
    retryOnLimit: raw.retryOnLimit !== false,
    adaptiveLimits: raw.adaptiveLimits !== false,
    qualityGuard: raw.qualityGuard === true,
    qualitySeedEnabled: raw.qualitySeedEnabled === true,
    qualityMinUserTurns: raw.qualityMinUserTurns ?? INITIAL_CHANNEL.qualityMinUserTurns,
    qualityMinAssistantTurns: raw.qualityMinAssistantTurns ?? INITIAL_CHANNEL.qualityMinAssistantTurns,
    qualityMaxAssistantTurns: raw.qualityMaxAssistantTurns ?? INITIAL_CHANNEL.qualityMaxAssistantTurns,
    qualityMinToolCalls: raw.qualityMinToolCalls ?? INITIAL_CHANNEL.qualityMinToolCalls,
    qualityMinOutputTokens: raw.qualityMinOutputTokens ?? INITIAL_CHANNEL.qualityMinOutputTokens,
    compactionPrompt: raw.compactionPrompt || "",
    compactionPresets: Array.isArray(raw.compactionPresets) ? [...raw.compactionPresets] : [],
    compactionPromptEnabled: raw.compactionPromptEnabled === true,
    summaryOn: raw.summaryOn === true,
    summaryBackground: raw.summaryBackground === undefined ? INITIAL_CHANNEL.summaryBackground : raw.summaryBackground === true,
    summaryModels: list,
  };
}

function hydrateAdded() {
  addedChannels.clear();
  const saved = currentConfig?.channels || {};
  const enabledList = currentConfig?.enabledChannels || [];
  const ids = new Set([...Object.keys(saved), ...enabledList]);
  for (const id of [...ids].sort((a, b) => a.localeCompare(b))) {
    addedChannels.set(id, makeDraft({ ...currentConfig.defaults, ...saved[id] }));
  }
}

function renderGatewayForm() {
  if (!currentConfig) return;
  $("cfg-gw").value = currentConfig.gatewayURL || "";
  $("cfg-key").value = "";
  $("cfg-key").placeholder = currentConfig.hasGatewayKey ? "已保存密钥（留空保持不变）" : "留空表示免鉴权或使用提供方登录 Key";
}

function renderAddCombo() {
  const availableCount = (currentCatalog.channels || []).filter((ch) => !addedChannels.has(ch.id)).length;
  mountSearchCombo($("add-combo"), {
    placeholder: availableCount ? `+ 搜索并添加供应商（${availableCount} 个可选）` : "暂无可添加的供应商",
    emptyText: (currentCatalog.channels || []).length ? "已发现的供应商均已添加" : "暂未发现可添加的供应商",
    getGroups: () => {
      const items = (currentCatalog.channels || [])
        .filter((ch) => !addedChannels.has(ch.id))
        .sort((a, b) => a.id.localeCompare(b.id))
        .map((ch) => ({ value: ch.id, label: ch.id, sub: `${ch.count} 模型` }));
      return items.length ? [{ label: "", items }] : [];
    },
    onSelect: (item) => {
      if (!addedChannels.has(item.value)) {
        addedChannels.set(item.value, makeDraft({ ...currentConfig.defaults, ...currentConfig.channels?.[item.value] }));
        renderChannels();
        toast(`已添加 ${item.value}，调整参数后点击右上角「保存配置」生效`);
      }
    },
  });
}

function updateHeaderStats() {
  const catMap = catalogById();
  let activeCount = 0;
  let modelCount = 0;
  for (const [id, d] of addedChannels.entries()) {
    if (d.enabled) {
      activeCount += 1;
      modelCount += catMap.get(id)?.count || 0;
    }
  }
  $("st-counts").textContent = `${addedChannels.size} 已添加（${activeCount} 启用） · ${modelCount} 模型`;
  $("ch-summary").textContent = addedChannels.size ? `共 ${addedChannels.size} 个` : "未添加";
}

function renderSummaryTagsHtml(list) {
  if (!list.length) {
    return `<div class="muted">未指定摘要模型：将默认使用当前请求的原模型生成摘要。</div>`;
  }
  const healthMap = currentCatalog.summaryHealth || {};
  return list.map((m, i) => {
    const h = healthMap[m];
    const label = i === 0 ? "主" : `备${i}`;
    let warnHtml = "";
    if (h && h.failures > 0) {
      const status = h.cooling ? "冷却中（自动降级）" : "曾失败";
      warnHtml = `<span class="sm-warn">失败 ${h.failures} 次 · ${status}：${escapeHtml(h.lastError || "")}</span>`;
    }
    return `
      <div class="sm-row" data-idx="${i}">
        <div class="sm-row-left">
          <span class="sm-idx">${label}</span>
          <span class="mono">${escapeHtml(m)}</span>
          ${warnHtml}
        </div>
        <div class="sm-ops">
          <button type="button" class="sm-btn sm-up" data-idx="${i}" ${i === 0 ? "disabled" : ""}>上移</button>
          <button type="button" class="sm-btn sm-down" data-idx="${i}" ${i === list.length - 1 ? "disabled" : ""}>下移</button>
          <button type="button" class="sm-btn rm sm-del" data-idx="${i}">移除</button>
        </div>
      </div>
    `;
  }).join("");
}

function renderChannels() {
  $("catalog-err").textContent = currentCatalog.error || "";
  renderAddCombo();
  updateHeaderStats();

  const box = $("channel-list");
  box.innerHTML = "";
  if (!addedChannels.size) {
    box.innerHTML = `<div class="empty">尚未添加任何供应商。<br>点击右上角搜索下拉框选择供应商即可加入，每个供应商拥有完全独立的轮次与摘要配置。</div>`;
    return;
  }

  const catMap = catalogById();
  const totalModels = (currentCatalog.channels || []).reduce((n, c) => n + (c.models?.length || 0), 0);
  for (const [id, d] of addedChannels.entries()) {
    const info = catMap.get(id);
    const modelCountText = info ? `${info.count} 模型` : "当前离线";
    const item = document.createElement("div");
    item.className = `ch-item${d.enabled ? "" : " paused"}`;
    item.innerHTML = `
      <div class="ch-head">
        <div class="ch-meta">
          <label class="check"><input type="checkbox" class="ch-enable" ${d.enabled ? "checked" : ""}> <b>${escapeHtml(id)}</b></label>
          <span class="pill ${d.enabled ? "on" : ""}">${d.enabled ? "已启用" : "已暂停"}</span>
          <span class="pill">${escapeHtml(modelCountText)}</span>
          <span class="pill mono">turn-window/${escapeHtml(id)}/…</span>
        </div>
        <button type="button" class="btn danger ch-remove">移除</button>
      </div>
      <div class="ch-cfg">
        <div class="grid4">
          <label>轮数上限 (limit)<input type="number" class="ch-limit" min="2" max="500" value="${d.limit}"></label>
          <label>折叠后保留 (foldTo, 0=自动)<input type="number" class="ch-foldTo" min="0" max="500" value="${d.foldTo}"></label>
          <label>计数口径<select class="ch-countBy">
            <option value="user" ${d.countBy === "user" ? "selected" : ""}>按用户轮 (user)</option>
            <option value="assistant" ${d.countBy === "assistant" ? "selected" : ""}>按回复轮 (assistant)</option>
          </select></label>
          <label>超限重试次数<input type="number" class="ch-maxRetries" min="0" max="8" value="${d.maxRetries}"></label>
        </div>
        <div class="sm-box">
          <div class="sm-head">
            <span class="sm-title">摘要压缩备用模型（优先复用当前对话模型，失败后按此顺序自动降级）</span>
          </div>
          <div class="combo ch-sm-combo"></div>
          <div class="sm-tags">${renderSummaryTagsHtml(d.summaryModels)}</div>
        </div>
        <div class="checks">
          <label class="check"><input type="checkbox" class="ch-compactionPromptEnabled" ${d.compactionPromptEnabled ? "checked" : ""}> 启用压缩提示词改写（可选；仅站点拒绝原压缩提示词时开启）</label>
        </div>
        <div class="compaction-prompt-box" ${d.compactionPromptEnabled ? "" : "hidden"}>
          <div class="grid2">
            <label>自定义压缩提示词（可选，留空不改）<textarea class="ch-compactionPrompt" rows="3" style="box-sizing:border-box;width:100%;max-width:100%;resize:vertical;font:inherit;color:inherit;background:inherit">${escapeHtml(d.compactionPrompt)}</textarea></label>
          </div>
          <div class="sm-box">
            <div class="sm-head"><span class="sm-title">压缩提示词预设（可多选，保留已选顺序，新增项依次追加；全不选且未填自定义=不改原提示词）</span></div>
            <div class="checks">${COMPACTION_PRESETS.map((p) => `<label class="check"><input type="checkbox" class="ch-compactionPreset" value="${p.id}" ${d.compactionPresets.includes(p.id) ? "checked" : ""}> ${p.label}</label>`).join("")}</div>
          </div>
        </div>
        <div class="checks">
          <label class="check"><input type="checkbox" class="ch-retryOnLimit" ${d.retryOnLimit ? "checked" : ""}> 历史轮数超限时折叠重试（不更换会话）</label>
          <label class="check"><input type="checkbox" class="ch-adaptiveLimits" ${d.adaptiveLimits ? "checked" : ""}> 自动记住实测上限</label>
          <label class="check"><input type="checkbox" class="ch-qualityGuard" ${d.qualityGuard ? "checked" : ""}> 质量检查（仅报告真实缺项，保留原始指令、工具、对话和输出预算）</label>
          <label class="check"><input type="checkbox" class="ch-qualitySeedEnabled" ${d.qualitySeedEnabled ? "checked" : ""}> 质量考核适配（会添加模拟对话和工具记录，并可能提高较小输出上限；仅对明确要求的渠道启用）</label>
          <label class="check"><input type="checkbox" class="ch-summaryOn" ${d.summaryOn ? "checked" : ""}> 启用滚动摘要（允许使用已缓存摘要）</label>
          <label class="check"><input type="checkbox" class="ch-summaryBackground" ${d.summaryBackground ? "checked" : ""}> 允许后台生成摘要（需同时启用滚动摘要，会向所选模型发送历史，可能计费）</label>
        </div>
        <div class="grid4 quality-thresholds" ${d.qualityGuard || d.qualitySeedEnabled ? "" : "hidden"}>
          <label>最少用户轮数<input type="number" class="ch-qualityMinUserTurns" min="0" max="50" value="${d.qualityMinUserTurns}"></label>
          <label>最少助手轮数<input type="number" class="ch-qualityMinAssistantTurns" min="0" max="200" value="${d.qualityMinAssistantTurns}"></label>
          <label>最多助手轮数<input type="number" class="ch-qualityMaxAssistantTurns" min="0" max="500" value="${d.qualityMaxAssistantTurns}"></label>
          <label>最少工具调用<input type="number" class="ch-qualityMinToolCalls" min="0" max="50" value="${d.qualityMinToolCalls}"></label>
          <label>质量模式最低输出上限<input type="number" class="ch-qualityMinOutputTokens" min="0" max="8192" value="${d.qualityMinOutputTokens}"></label>
        </div>
      </div>
    `;

    const syncFromDom = (changed) => {
      d.enabled = item.querySelector(".ch-enable").checked;
      d.limit = Number(item.querySelector(".ch-limit").value || INITIAL_CHANNEL.limit);
      d.foldTo = Number(item.querySelector(".ch-foldTo").value || 0);
      d.countBy = item.querySelector(".ch-countBy").value;
      d.maxRetries = Number(item.querySelector(".ch-maxRetries").value || 0);
      d.retryOnLimit = item.querySelector(".ch-retryOnLimit").checked;
      d.adaptiveLimits = item.querySelector(".ch-adaptiveLimits").checked;
      d.qualityGuard = item.querySelector(".ch-qualityGuard").checked;
      d.qualitySeedEnabled = item.querySelector(".ch-qualitySeedEnabled").checked;
      d.qualityMinUserTurns = Number(item.querySelector(".ch-qualityMinUserTurns").value || 0);
      d.qualityMinAssistantTurns = Number(item.querySelector(".ch-qualityMinAssistantTurns").value || 0);
      d.qualityMaxAssistantTurns = Number(item.querySelector(".ch-qualityMaxAssistantTurns").value || 0);
      d.qualityMinToolCalls = Number(item.querySelector(".ch-qualityMinToolCalls").value || 0);
      d.qualityMinOutputTokens = Number(item.querySelector(".ch-qualityMinOutputTokens").value || 0);
      // Reading another field must not normalize a custom prompt's line endings.
      if (changed?.classList.contains("ch-compactionPrompt")) d.compactionPrompt = changed.value;
      d.compactionPromptEnabled = item.querySelector(".ch-compactionPromptEnabled").checked;
      if (changed?.classList.contains("ch-compactionPreset")) {
        const key = changed.value;
        if (!changed.checked) d.compactionPresets = d.compactionPresets.filter((value) => value !== key);
        else if (!d.compactionPresets.includes(key)) d.compactionPresets.push(key);
      }
      d.summaryOn = item.querySelector(".ch-summaryOn").checked;
      d.summaryBackground = item.querySelector(".ch-summaryBackground").checked;
    };

    mountSearchCombo(item.querySelector(".ch-sm-combo"), {
      placeholder: `搜索并选择已有模型（共 ${Math.max(0, totalModels - d.summaryModels.length)} 个可选，点选即添加）`,
      emptyText: "暂无更多可选模型",
      getGroups: () => {
        const picked = new Set(d.summaryModels);
        return [...(currentCatalog.channels || [])]
          .sort((a, b) => a.id.localeCompare(b.id))
          .map((ch) => ({
            label: ch.id,
            items: (ch.models || []).filter((m) => !picked.has(m)).map((m) => ({ value: m, label: m })),
          }))
          .filter((g) => g.items.length > 0);
      },
      onSelect: (chosen) => {
        syncFromDom();
        if (!d.summaryModels.includes(chosen.value)) {
          d.summaryModels.push(chosen.value);
          renderChannels();
        }
      },
    });

    item.querySelector(".ch-enable").addEventListener("change", () => {
      syncFromDom();
      renderChannels();
    });
    item.querySelector(".ch-remove").addEventListener("click", () => {
      addedChannels.delete(id);
      renderChannels();
    });
    item.querySelectorAll(".sm-up").forEach((btn) => {
      btn.addEventListener("click", () => {
        syncFromDom();
        const idx = Number(btn.dataset.idx);
        if (idx > 0) {
          [d.summaryModels[idx - 1], d.summaryModels[idx]] = [d.summaryModels[idx], d.summaryModels[idx - 1]];
          renderChannels();
        }
      });
    });
    item.querySelectorAll(".sm-down").forEach((btn) => {
      btn.addEventListener("click", () => {
        syncFromDom();
        const idx = Number(btn.dataset.idx);
        if (idx < d.summaryModels.length - 1) {
          [d.summaryModels[idx + 1], d.summaryModels[idx]] = [d.summaryModels[idx], d.summaryModels[idx + 1]];
          renderChannels();
        }
      });
    });
    item.querySelectorAll(".sm-del").forEach((btn) => {
      btn.addEventListener("click", () => {
        syncFromDom();
        const idx = Number(btn.dataset.idx);
        d.summaryModels.splice(idx, 1);
        renderChannels();
      });
    });
    item.querySelectorAll("input:not(.ch-enable):not(.combo-input), select, textarea").forEach((el) => {
      if (el.classList.contains("ch-compactionPrompt")) el.addEventListener("input", () => syncFromDom(el));
      el.addEventListener("change", () => {
        syncFromDom(el);
        updateHeaderStats();
        const thresholds = item.querySelector(".quality-thresholds");
        if (thresholds) thresholds.hidden = !(d.qualityGuard || d.qualitySeedEnabled);
        const compactionPromptBox = item.querySelector(".compaction-prompt-box");
        if (compactionPromptBox) compactionPromptBox.hidden = !d.compactionPromptEnabled;
      });
    });
    box.appendChild(item);
  }
}

function collectPayload() {
  const saved = currentConfig?.channels || {};
  const inherited = currentConfig?.defaults || {};
  const originalIds = new Set(currentConfig?.enabledChannels || []);
  const enabledChannels = [...originalIds].filter((id) => addedChannels.has(id));
  const channels = Object.create(null);
  for (const [id, d] of addedChannels.entries()) {
    const existing = Object.hasOwn(saved, id);
    const previous = existing ? saved[id] : {};
    const baseline = makeDraft({ ...inherited, ...previous });
    const isNew = !existing && !originalIds.has(id);
    if (isNew || d.enabled !== baseline.enabled) {
      if (d.enabled && !originalIds.has(id)) enabledChannels.push(id);
      else if (!d.enabled && originalIds.has(id)) enabledChannels.splice(enabledChannels.indexOf(id), 1);
    }
    const visible = {
      enabled: d.enabled,
      limit: d.limit,
      foldTo: d.foldTo,
      countBy: d.countBy,
      maxRetries: d.maxRetries,
      retryOnLimit: d.retryOnLimit,
      adaptiveLimits: d.adaptiveLimits,
      qualityGuard: d.qualityGuard,
      qualitySeedEnabled: d.qualitySeedEnabled,
      qualityMinUserTurns: d.qualityMinUserTurns,
      qualityMinAssistantTurns: d.qualityMinAssistantTurns,
      qualityMaxAssistantTurns: d.qualityMaxAssistantTurns,
      qualityMinToolCalls: d.qualityMinToolCalls,
      qualityMinOutputTokens: d.qualityMinOutputTokens,
      compactionPrompt: d.compactionPrompt,
      compactionPresets: d.compactionPresets,
      compactionPromptEnabled: d.compactionPromptEnabled,
      summaryOn: d.summaryOn,
      summaryBackground: d.summaryBackground,
      summaryModel: d.summaryModels[0] || "",
      summaryFallbackModels: d.summaryModels.slice(1),
    };
    // Leave the provider's full per-channel settings and fallback ordering intact.
    const edits = {};
    for (const [key, value] of Object.entries(visible)) {
      const field = key === "summaryModel" || key === "summaryFallbackModels" ? "summaryModels" : key;
      if (JSON.stringify(d[field]) !== JSON.stringify(baseline[field])) edits[key] = value;
    }
    if (existing || isNew || Object.keys(edits).length) {
      channels[id] = { ...(existing ? previous : inherited), ...edits };
    }
  }
  const payload = {
    gatewayURL: $("cfg-gw").value.trim(),
    proxyAll: currentConfig?.proxyAll === true,
    enabledChannels,
    channels,
  };
  const keyVal = $("cfg-key").value.trim();
  if (keyVal) payload.gatewayKey = keyVal;
  else if (clearKeyRequested) payload.clearGatewayKey = true;
  return payload;
}

async function loadAll(refresh = false) {
  const [status, cfgRes, catRes] = await Promise.all([
    api("api/status"),
    api("api/config"),
    api(refresh ? "api/catalog/refresh" : "api/catalog", refresh ? { method: "POST" } : {}),
  ]);
  currentConfig = cfgRes.config;
  currentCatalog = catRes;
  clearKeyRequested = false;
  $("ver").textContent = `v${status.version || VERSION}`;
  $("st-provider").textContent = status.providerId || "turn-window";
  $("st-gw").textContent = status.gatewayURL || "-";
  $("st-key").textContent = status.hasAuthKey ? "已配置 Key" : "免鉴权 / 默认";
  renderGatewayForm();
  hydrateAdded();
  renderChannels();
}

function describeTurnActivity(e) {
  const count = (value) => Number.isSafeInteger(value) && value >= 0 ? value : "?";
  const fields = { system: "系统指令", tools: "工具定义", user_min: "用户轮数不足", assistant_min: "助手轮数不足", assistant_max: "助手轮数过多", tool_calls: "工具调用不足" };
  const names = (list) => Object.keys(fields).filter((key) => Array.isArray(list) && list.includes(key)).map((key) => fields[key]).join("、") || "无";
  switch (e.kind) {
    case "quality_check": return `质量检查 · 用户 ${count(e.counts?.user)} · 助手 ${count(e.counts?.assistant)} · 工具调用 ${count(e.tools)} · 缺项 ${names(e.missing)}`;
    case "quality_defaults_added": return `补入默认项 · ${names(e.added)}`;
    case "quality_output_budget": return `调整输出预算 · 最低 ${count(e.min)} tokens`;
    case "quality_seeded": return `模拟记录 · 变更前用户 ${count(e.before?.user)}、助手 ${count(e.before?.assistant)} · 变更后用户 ${count(e.after?.user)}、助手 ${count(e.after?.assistant)}`;
    case "compaction": return `压缩请求${e.ok === true ? "成功" : "失败"} · 重试 ${count(e.retries ?? 0)} 次`;
    case "folded":
    case "retry_recovered": return `${e.kind === "retry_recovered" ? "超限重试恢复" : "预防性折叠"} · ${count(e.before)} → ${count(e.after)} 轮 · 重试 ${count(e.retries ?? 0)} 次 · ${e.mode || ""}`;
    default: return "未知活动";
  }
}

async function loadActivityAndLimits() {
  const [act, lim] = await Promise.all([api("api/activity"), api("api/limits")]);
  const limBox = $("limits-list");
  limBox.innerHTML = "";
  if (!lim.limits?.length) {
    limBox.innerHTML = `<div class="empty">暂无自动学习的轮数上限。</div>`;
  } else {
    for (const item of lim.limits) {
      const row = document.createElement("div");
      row.className = "list-item ch-head";
      row.innerHTML = `<div class="mono">${escapeHtml(item.scope)} → 上限 <b>${item.limit}</b> (${escapeHtml(item.source || "learned")})</div><button class="btn">重置</button>`;
      row.querySelector("button").addEventListener("click", async () => {
        await api(`api/limits?scope=${encodeURIComponent(item.scope)}`, { method: "DELETE" });
        await loadActivityAndLimits();
      });
      limBox.appendChild(row);
    }
  }
  const actBox = $("activity-list");
  actBox.innerHTML = "";
  if (!act.entries?.length) {
    actBox.innerHTML = `<div class="empty">暂无生效记录。</div>`;
  } else {
    for (const e of act.entries) {
      const row = document.createElement("div");
      row.className = "list-item";
      let detail = "";
      if (e.kind === "summary") {
        if (e.ok) {
          const fb = Array.isArray(e.fallbackFrom) && e.fallbackFrom.length ? `（已自动降级，跳过：${e.fallbackFrom.join("、")}）` : "";
          detail = `后台摘要成功 · 覆盖 ${e.covered} 轮 · 模型 ${e.model}${fb}`;
        } else {
          const why = Array.isArray(e.failures) && e.failures.length ? e.failures.map((f) => `${f.model}: ${f.reason}`).join("；") : "调用失败";
          detail = `后台摘要失败 · 覆盖 ${e.covered} 轮 · ${why}`;
        }
      } else {
        detail = describeTurnActivity(e);
      }
      row.innerHTML = `<div class="mono">${escapeHtml(e.at)} · [${escapeHtml(e.channel || "-")}] ${escapeHtml(e.model || "")}</div><div>${escapeHtml(detail)}</div>`;
      actBox.appendChild(row);
    }
  }
}

bindTabs();
$("btn-refresh").addEventListener("click", async () => {
  try { await loadAll(true); toast("供应商与模型目录已刷新"); } catch (e) { toast(`刷新失败：${e.message}`); }
});
$("btn-save").addEventListener("click", async () => {
  try {
    const res = await api("api/config", { method: "PUT", body: JSON.stringify(collectPayload()) });
    currentConfig = res.config;
    await loadAll(true);
    toast("已保存，生效供应商列表已更新");
  } catch (e) { toast(`保存失败：${e.message}`); }
});
$("btn-clear-key").addEventListener("click", () => {
  clearKeyRequested = true;
  $("cfg-key").value = "";
  $("cfg-key").placeholder = "将在保存后清除已存密钥";
});
$("btn-clear-limits").addEventListener("click", async () => {
  await api("api/limits", { method: "DELETE" });
  await loadActivityAndLimits();
  toast("已重置全部自动学习上限");
});
$("btn-clear-activity").addEventListener("click", async () => {
  await api("api/activity", { method: "DELETE" });
  await loadActivityAndLimits();
  toast("已清空生效记录");
});

loadAll(false).catch((e) => toast(`加载失败：${e.message}`));
