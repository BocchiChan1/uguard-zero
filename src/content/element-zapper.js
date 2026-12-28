/**
 * uGuard Zero — Interactive Element Zapper (instant hide) & Permanent Picker
 * (uBO Zapper + AdGuard Assistant merged into one ultra-light zero-dependency overlay)
 */
(function uGuardElementZapper() {
  "use strict";
  if (window !== window.top) return; // Top frame only

  let activeMode = null; // "zapper" | "picker" | null
  let overlay = null;
  let banner = null;
  let hoveredEl = null;

  function buildStableSelector(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id && /^[A-Za-z_][A-Za-z0-9_-]{1,60}$/.test(el.id)) {
      return "#" + CSS.escape(el.id);
    }
    const parts = [];
    let cur = el;
    for (let depth = 0; depth < 4 && cur && cur.tagName !== "BODY" && cur.tagName !== "HTML"; depth++) {
      let part = cur.tagName.toLowerCase();
      const classes = [...cur.classList]
        .filter((c) => c.length >= 2 && c.length <= 40 && !/^(active|hover|focus|selected|open)$/.test(c))
        .slice(0, 2);
      if (classes.length > 0) {
        part += "." + classes.map((c) => CSS.escape(c)).join(".");
      }
      parts.unshift(part);
      const candidate = parts.join(" > ");
      try {
        if (document.querySelectorAll(candidate).length === 1) return candidate;
      } catch {
        break;
      }
      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function stopTool() {
    activeMode = null;
    hoveredEl = null;
    if (overlay) { overlay.remove(); overlay = null; }
    if (banner) { banner.remove(); banner = null; }
    document.removeEventListener("mousemove", onMouseMove, true);
    document.removeEventListener("click", onClick, true);
    document.removeEventListener("keydown", onKeyDown, true);
  }

  function onMouseMove(ev) {
    if (!activeMode || !overlay) return;
    const el = document.elementFromPoint(ev.clientX, ev.clientY);
    if (!el || el === overlay || el === banner || el.tagName === "HTML" || el.tagName === "BODY") return;
    hoveredEl = el;
    const rect = el.getBoundingClientRect();
    overlay.style.left = rect.left + "px";
    overlay.style.top = rect.top + "px";
    overlay.style.width = rect.width + "px";
    overlay.style.height = rect.height + "px";
  }

  function onClick(ev) {
    if (!activeMode || !hoveredEl) return;
    ev.preventDefault();
    ev.stopPropagation();
    ev.stopImmediatePropagation();

    const target = hoveredEl;
    if (activeMode === "zapper") {
      target.style.setProperty("display", "none", "important");
      chrome.runtime.sendMessage({ type: "UGUARD_REPORT_LOCAL_HITS", count: 1 }).catch(() => {});
      stopTool();
    } else if (activeMode === "picker") {
      const selector = buildStableSelector(target);
      target.style.setProperty("display", "none", "important");
      if (selector) {
        const host = (location.hostname || "").toLowerCase().replace(/^www\./, "");
        chrome.runtime.sendMessage({ type: "UGUARD_ADD_COSMETIC_RULE", host, selector }).catch(() => {});
        chrome.runtime.sendMessage({ type: "UGUARD_REPORT_LOCAL_HITS", count: 1 }).catch(() => {});
      }
      stopTool();
    }
  }

  function onKeyDown(ev) {
    if (ev.key === "Escape") stopTool();
  }

  function startTool(mode) {
    stopTool();
    activeMode = mode === "picker" ? "picker" : "zapper";

    overlay = document.createElement("div");
    overlay.style.cssText = [
      "position:fixed",
      "z-index:2147483646",
      "pointer-events:none",
      "box-sizing:border-box",
      activeMode === "picker"
        ? "border:2px solid #10e8b8;background:rgba(16,232,184,0.18)"
        : "border:2px solid #f59e0b;background:rgba(245,158,11,0.18)"
    ].join(";");
    document.documentElement.appendChild(overlay);

    banner = document.createElement("div");
    banner.style.cssText = [
      "position:fixed",
      "top:12px",
      "right:12px",
      "z-index:2147483647",
      "padding:8px 14px",
      "border-radius:10px",
      "font:600 13px/1.4 system-ui,sans-serif",
      "color:#f8fafc",
      "background:#0f172a",
      "border:1px solid #10e8b8",
      "box-shadow:0 8px 24px rgba(0,0,0,0.45)",
      "pointer-events:none"
    ].join(";");
    banner.textContent = activeMode === "picker"
      ? "uGuard Zero 피커: 클릭하면 이 사이트에서 영구 차단 (ESC 취소)"
      : "uGuard Zero 재퍼: 클릭하면 즉시 제거 (ESC 취소)";
    document.documentElement.appendChild(banner);

    document.addEventListener("mousemove", onMouseMove, true);
    document.addEventListener("click", onClick, true);
    document.addEventListener("keydown", onKeyDown, true);
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg?.type === "UGUARD_START_TOOL") {
        startTool(msg.mode);
        sendResponse({ ok: true });
      }
    });
  }
})();
