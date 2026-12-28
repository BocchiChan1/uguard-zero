(function uGuardPopup() {
  "use strict";

  let currentTabId = -1;
  let currentHost = "";
  let state = null;

  const elHost = document.getElementById("siteHost");
  const btnSiteToggle = document.getElementById("btnSiteToggle");
  const btnGlobal = document.getElementById("btnGlobal");
  const chk3pScript = document.getElementById("chk3pScript");
  const chk3pFrame = document.getElementById("chk3pFrame");
  const chkNoCosmetic = document.getElementById("chkNoCosmetic");
  const statDomains = document.getElementById("statDomains");
  const statRules = document.getElementById("statRules");
  const statHits = document.getElementById("statHits");
  const toastEl = document.getElementById("toast");

  function showToast(msg) {
    toastEl.textContent = msg;
    setTimeout(() => { if (toastEl.textContent === msg) toastEl.textContent = ""; }, 2200);
  }

  function extractHost(url) {
    try {
      const u = new URL(url);
      if (u.protocol !== "http:" && u.protocol !== "https:") return "";
      return u.hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      return "";
    }
  }

  function render() {
    if (!state) return;
    elHost.textContent = currentHost || "(브라우저 내부 페이지)";
    const isAllow = currentHost && state.allowlistedHosts.includes(currentHost);
    const effectiveOn = state.globalEnabled && !isAllow;

    btnSiteToggle.textContent = !state.globalEnabled ? "전체 일시중지" : (isAllow ? "사이트 OFF" : "보호 ON");
    btnSiteToggle.className = "btn-power " + (effectiveOn ? "on" : "off");
    btnSiteToggle.disabled = !currentHost || !state.globalEnabled;

    btnGlobal.textContent = state.globalEnabled ? "전체 ON" : "전체 OFF";

    const siteCfg = (currentHost && state.siteMatrix[currentHost]) || {};
    chk3pScript.checked = Boolean(siteCfg.block3pScript);
    chk3pFrame.checked = Boolean(siteCfg.block3pFrame);
    chkNoCosmetic.checked = Boolean(siteCfg.disableCosmetic);
    chk3pScript.disabled = !currentHost;
    chk3pFrame.disabled = !currentHost;
    chkNoCosmetic.disabled = !currentHost;

    document.querySelectorAll("input[data-ruleset]").forEach((cb) => {
      const id = cb.getAttribute("data-ruleset");
      cb.checked = state.enabledRulesets[id] !== false;
    });
  }

  async function sendBg(payload) {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await chrome.runtime.sendMessage(payload);
        if (res && typeof res === "object") return res;
      } catch {
        // Retry once when MV3 service worker is cold-waking
      }
      if (attempt === 0) await new Promise((r) => setTimeout(r, 120));
    }
    return null;
  }

  async function savePatch(patch, message) {
    const res = await sendBg({
      type: "UGUARD_UPDATE_STATE",
      patch,
      tabId: currentTabId,
      host: currentHost
    });
    if (res?.ok) {
      state = res.state;
      render();
      if (message) showToast(message);
    } else {
      showToast("백그라운드 응답 지연 — 다시 시도해 주세요.");
    }
  }

  async function init() {
    // Load local build stats strictly from package ('self')
    try {
      const resp = await fetch(chrome.runtime.getURL("rulesets/manifest-stats.json"));
      if (resp.ok) {
        const stats = await resp.json();
        statDomains.textContent = Number(stats.total_unique_folded_blocked_domains || 0).toLocaleString();
        statRules.textContent = Number(stats.total_compiled_dnr_rules || 0).toLocaleString();
      }
    } catch {
      // ignore
    }

    let tabs = [];
    try {
      tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tabs.length) {
        tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      }
    } catch {
      tabs = [];
    }
    const tab = tabs[0];
    if (tab) {
      currentTabId = tab.id ?? -1;
      currentHost = extractHost(tab.url || "");
    }

    const res = await sendBg({ type: "UGUARD_GET_STATE", tabId: currentTabId });
    if (res?.ok) {
      state = res.state;
      statHits.textContent = String(res.localHits || 0);
      render();
    } else {
      elHost.textContent = currentHost || "(백그라운드 초기화 중)";
    }

    btnSiteToggle.addEventListener("click", async () => {
      if (!currentHost || !state) return;
      const list = new Set(state.allowlistedHosts || []);
      if (list.has(currentHost)) {
        list.delete(currentHost);
        await savePatch({ allowlistedHosts: [...list] }, "이 사이트 보호 ON (새로고침 시 반영)");
      } else {
        list.add(currentHost);
        await savePatch({ allowlistedHosts: [...list] }, "이 사이트 예외 허용됨");
      }
    });

    btnGlobal.addEventListener("click", async () => {
      if (!state) return;
      const next = !state.globalEnabled;
      await savePatch({ globalEnabled: next }, next ? "전체 보호 ON" : "전체 보호 일시 중지");
    });

    async function updateSiteMatrixField(key, val) {
      if (!currentHost || !state) return;
      const nextMatrix = {
        ...state.siteMatrix,
        [currentHost]: { ...(state.siteMatrix[currentHost] || {}), [key]: val }
      };
      await savePatch({ siteMatrix: nextMatrix }, "사이트 매트릭스 저장됨 (새로고침 권장)");
    }

    chk3pScript.addEventListener("change", () => updateSiteMatrixField("block3pScript", chk3pScript.checked));
    chk3pFrame.addEventListener("change", () => updateSiteMatrixField("block3pFrame", chk3pFrame.checked));
    chkNoCosmetic.addEventListener("change", () => updateSiteMatrixField("disableCosmetic", chkNoCosmetic.checked));

    document.querySelectorAll("input[data-ruleset]").forEach((cb) => {
      cb.addEventListener("change", async () => {
        const id = cb.getAttribute("data-ruleset");
        await savePatch({ enabledRulesets: { [id]: cb.checked } }, `${id} ${cb.checked ? "활성화" : "비활성화"}`);
      });
    });

    async function launchTool(mode) {
      if (currentTabId < 0 || !currentHost) {
        showToast("일반 웹페이지에서 실행해 주세요.");
        return;
      }
      await chrome.tabs.sendMessage(currentTabId, { type: "UGUARD_START_TOOL", mode }).catch(() => {});
      window.close();
    }

    document.getElementById("btnZapper").addEventListener("click", () => launchTool("zapper"));
    document.getElementById("btnPicker").addEventListener("click", () => launchTool("picker"));
    document.getElementById("btnOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());
  }

  init();
})();
