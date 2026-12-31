// 带路页：整页跳转到本地控制服务（由 Magpie 注入 window.magpie.service 或回退到 127.0.0.1:3439）。
(async () => {
  let port = 3447;
  let service = "";
  let theme = null;
  try { theme = await window.magpie?.ready; } catch {}
  try {
    const s = window.magpie?.service;
    if (typeof s === "string" && /^https?:\/\//.test(s)) service = s;
  } catch {}
  try {
    const o = await window.magpie?.options?.get?.();
    const p = Number(o?.servicePort ?? o?.port ?? 0);
    if (Number.isInteger(p) && p >= 1024 && p <= 65535) port = p;
  } catch {}
  const base = (service || `http://127.0.0.1:${port}`).replace(/\/+$/, "");
  const hash = theme ? "#theme=" + encodeURIComponent(JSON.stringify(theme)) : "";
  const setSaid = (msg) => {
    const el = document.getElementById("said");
    if (el) el.textContent = msg;
  };
  setSaid(`正在连接 ${base} …`);
  const go = () => { try { location.replace(`${base}/${hash}`); } catch {} };
  go();
  let tries = 0;
  const timer = setInterval(() => {
    tries += 1;
    if (tries > 20) {
      clearInterval(timer);
      setSaid("未能连接本地服务，请确认插件已启用并点击右上角刷新重试。");
      return;
    }
    setSaid(`正在等待插件宿主启动… (${tries}/20)`);
    go();
  }, 1500);
})();
