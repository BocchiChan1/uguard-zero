/**
 * uGuard Zero — MV3 Service Worker (Zero-Telemetry Local Engine)
 *
 * Strictly ZERO external network calls:
 * - Zero outbound HTTP requests, zero uninstall redirects, zero telemetry,
 *   zero cloud SafeBrowsing lookups, and zero client IDs.
 * - Independent GPL-3.0 local MV3 engine with modular ruleset toggles,
 *   per-site dynamic filtering matrix, and warm-boot 0-write DNR diffing.
 */

export const ALL_RULESET_IDS = [
  "core-ads",
  "korean-ads",
  "privacy-stealth",
  "annoyances",
  "security-local"
];

export const DEFAULT_STATE = {
  globalEnabled: true,
  enabledRulesets: {
    "core-ads": true,
    "korean-ads": true,
    "privacy-stealth": true,
    "annoyances": true,
    "security-local": true
  },
  allowlistedHosts: [],
  siteMatrix: {},       // host -> { block3pScript: bool, block3pFrame: bool, disableCosmetic: bool, disableStealth: bool }
  customNetworkRules: "",
  customCosmeticRules: {} // host -> string[]
};

const ID_ALLOWLIST_START = 1000;
const ID_MATRIX_START = 5000;
const ID_CUSTOM_NET_START = 10000;
const MAX_DYNAMIC_RULES = 4000;
const ASCII_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// In-memory per-tab cosmetic/stealth local hit counts (never sent anywhere!)
const tabLocalHits = new Map();

export function normalizeHost(raw) {
  if (!raw || typeof raw !== "string") return "";
  let s = raw.trim().toLowerCase();
  if (s.includes("://")) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch {
      return "";
    }
  }
  s = s.replace(/^\.+|\.+$/g, "").replace(/^www\./, "");
  return ASCII_DOMAIN_RE.test(s) ? s : "";
}

/**
 * Compiles user's ABP/uBO-style custom network lines into valid Chrome MV3 DNR rules.
 * Supported syntax:
 *   ||ads.example.com^           -> block requestDomain
 *   ||ads.example.com^$3p        -> block thirdParty requestDomain
 *   @@||safe.example.com^        -> allow requestDomain (priority 50000)
 *   /banner-ad-                  -> block urlFilter substring
 */
export function compileCustomNetworkRules(rawText, startId = ID_CUSTOM_NET_START) {
  const rules = [];
  if (!rawText || typeof rawText !== "string") return rules;
  let nextId = startId;
  const lines = rawText.split(/\r?\n/);

  for (const rawLine of lines) {
    if (rules.length >= 1500) break;
    const line = rawLine.trim();
    if (!line || line.startsWith("!") || line.startsWith("#") || line.includes("##") || line.includes("#@#")) {
      continue;
    }

    const isAllow = line.startsWith("@@");
    const body = isAllow ? line.slice(2).trim() : line;
    const dollarIdx = body.indexOf("$");
    const pattern = (dollarIdx >= 0 ? body.slice(0, dollarIdx) : body).trim();
    const optsRaw = dollarIdx >= 0 ? body.slice(dollarIdx + 1).toLowerCase() : "";
    const opts = optsRaw ? optsRaw.split(",").map((x) => x.trim()).filter(Boolean) : [];

    if (!pattern || /[^\x20-\x7e]/.test(pattern)) continue;

    const condition = {};
    const pureDom = /^\|\|([a-z0-9.-]+)\^?$/i.exec(pattern);
    if (pureDom && ASCII_DOMAIN_RE.test(pureDom[1].toLowerCase())) {
      condition.requestDomains = [pureDom[1].toLowerCase()];
    } else {
      condition.urlFilter = pattern.slice(0, 200);
    }

    if (opts.includes("3p") || opts.includes("third-party")) {
      condition.domainType = "thirdParty";
    } else if (opts.includes("1p") || opts.includes("first-party")) {
      condition.domainType = "firstParty";
    }

    const rtMap = {
      script: "script",
      image: "image",
      subdocument: "sub_frame",
      stylesheet: "stylesheet",
      xmlhttprequest: "xmlhttprequest",
      xhr: "xmlhttprequest",
      media: "media",
      font: "font",
      ping: "ping"
    };
    const rts = opts.map((o) => rtMap[o]).filter(Boolean);
    if (rts.length > 0) condition.resourceTypes = [...new Set(rts)];

    rules.push({
      id: nextId++,
      priority: isAllow ? 50000 : 100,
      action: { type: isAllow ? "allow" : "block" },
      condition
    });
  }
  return rules;
}

/**
 * Builds complete dynamic DNR rules array from allowlist + per-site uBO matrix + custom network rules.
 */
export function buildDynamicDnrRules(state) {
  const rules = [];

  // 1. Global Pause -> high-priority allowAllRequests on all frames
  if (!state.globalEnabled) {
    rules.push({
      id: 1,
      priority: 2000000,
      action: { type: "allowAllRequests" },
      condition: { resourceTypes: ["main_frame", "sub_frame"] }
    });
    return rules;
  }

  // 2. Per-site allowlist (exact + subdomains via requestDomains & initiatorDomains)
  let allowId = ID_ALLOWLIST_START;
  for (const rawHost of state.allowlistedHosts || []) {
    const host = normalizeHost(rawHost);
    if (!host || allowId >= ID_MATRIX_START - 2) continue;
    rules.push({
      id: allowId++,
      priority: 1000000,
      action: { type: "allowAllRequests" },
      condition: {
        requestDomains: [host],
        resourceTypes: ["main_frame", "sub_frame"]
      }
    });
    rules.push({
      id: allowId++,
      priority: 999999,
      action: { type: "allow" },
      condition: {
        initiatorDomains: [host]
      }
    });
  }

  // 3. uBO-style Per-Site Dynamic Power Matrix (3rd-party scripts / frames / media)
  let matId = ID_MATRIX_START;
  const matrix = state.siteMatrix || {};
  for (const [rawHost, cfg] of Object.entries(matrix)) {
    const host = normalizeHost(rawHost);
    if (!host || !cfg || matId >= ID_CUSTOM_NET_START - 4) continue;
    const blockedTypes = [];
    if (cfg.block3pScript) blockedTypes.push("script");
    if (cfg.block3pFrame) blockedTypes.push("sub_frame");
    if (cfg.blockMedia) blockedTypes.push("media");
    if (blockedTypes.length > 0) {
      rules.push({
        id: matId++,
        priority: 500,
        action: { type: "block" },
        condition: {
          initiatorDomains: [host],
          domainType: "thirdParty",
          resourceTypes: blockedTypes
        }
      });
    }
  }

  // 4. User custom network rules
  const customRules = compileCustomNetworkRules(state.customNetworkRules, ID_CUSTOM_NET_START);
  for (const r of customRules) {
    if (rules.length >= MAX_DYNAMIC_RULES) break;
    rules.push(r);
  }
  return rules;
}

async function loadState() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_STATE));
  return {
    globalEnabled: stored.globalEnabled ?? DEFAULT_STATE.globalEnabled,
    enabledRulesets: { ...DEFAULT_STATE.enabledRulesets, ...(stored.enabledRulesets || {}) },
    allowlistedHosts: Array.isArray(stored.allowlistedHosts) ? stored.allowlistedHosts : [],
    siteMatrix: stored.siteMatrix && typeof stored.siteMatrix === "object" ? stored.siteMatrix : {},
    customNetworkRules: typeof stored.customNetworkRules === "string" ? stored.customNetworkRules : "",
    customCosmeticRules: stored.customCosmeticRules && typeof stored.customCosmeticRules === "object" ? stored.customCosmeticRules : {}
  };
}

export function normalizeRuleForDiff(r) {
  return JSON.stringify({
    id: r.id,
    priority: r.priority ?? 1,
    action: r.action,
    condition: r.condition
  });
}

export async function syncDnrEngine(state) {
  // Sync static rulesets only when state differs from Chrome's persisted DNR index
  const desiredEnable = [];
  const desiredDisable = [];
  for (const id of ALL_RULESET_IDS) {
    if (state.globalEnabled && state.enabledRulesets[id] !== false) {
      desiredEnable.push(id);
    } else {
      desiredDisable.push(id);
    }
  }
  const currentEnabled = new Set(await chrome.declarativeNetRequest.getEnabledRulesets());
  const enableRulesetIds = desiredEnable.filter((id) => !currentEnabled.has(id));
  const disableRulesetIds = desiredDisable.filter((id) => currentEnabled.has(id));
  if (enableRulesetIds.length > 0 || disableRulesetIds.length > 0) {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds,
      disableRulesetIds
    });
  }

  // Sync dynamic rules only when rule set actually changed (0 DNR writes on warm boot)
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const addRules = buildDynamicDnrRules(state);
  const sameDynamic =
    existing.length === addRules.length &&
    existing.every((r, idx) => normalizeRuleForDiff(r) === normalizeRuleForDiff(addRules[idx]));
  if (!sameDynamic) {
    const removeRuleIds = existing.map((r) => r.id);
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules
    });
  }
}

async function updateTabBadge(tabId, state, host) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    const cleanHost = normalizeHost(host);
    const isAllowlisted = cleanHost && state.allowlistedHosts.includes(cleanHost);
    if (!state.globalEnabled || isAllowlisted) {
      await chrome.action.setBadgeText({ tabId, text: "OFF" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" });
    } else {
      const hits = tabLocalHits.get(tabId) || 0;
      await chrome.action.setBadgeText({ tabId, text: hits > 0 ? String(Math.min(hits, 999)) : "0%" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#0f766e" });
    }
  } catch {
    // Tab may have closed
  }
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(async () => {
    const state = await loadState();
    await chrome.storage.local.set(state);
    await syncDnrEngine(state);

    try {
      chrome.contextMenus.removeAll(() => {
        chrome.contextMenus.create({
          id: "uguard-picker",
          title: "uGuard Zero — 이 영역 영구 차단 (피커)",
          contexts: ["all"]
        });
        chrome.contextMenus.create({
          id: "uguard-zapper",
          title: "uGuard Zero — 클릭 요소 즉시 제거 (재퍼)",
          contexts: ["all"]
        });
      });
    } catch {
      // Context menus optional
    }
  });

  chrome.runtime.onStartup.addListener(async () => {
    const state = await loadState();
    await syncDnrEngine(state);
  });

  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (!tab?.id) return;
    const mode = info.menuItemId === "uguard-picker" ? "picker" : "zapper";
    chrome.tabs.sendMessage(tab.id, { type: "UGUARD_START_TOOL", mode }).catch(() => {});
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    tabLocalHits.delete(tabId);
  });

  chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status === "loading") {
      tabLocalHits.set(tabId, 0);
      const state = await loadState();
      await updateTabBadge(tabId, state, tab?.url || "");
    }
  });

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    (async () => {
      const state = await loadState();
      switch (msg?.type) {
        case "UGUARD_GET_STATE": {
          const tabId = msg.tabId ?? sender.tab?.id;
          sendResponse({
            ok: true,
            state,
            localHits: typeof tabId === "number" ? (tabLocalHits.get(tabId) || 0) : 0
          });
          return;
        }
        case "UGUARD_UPDATE_STATE": {
          const next = {
            ...state,
            ...msg.patch,
            enabledRulesets: {
              ...state.enabledRulesets,
              ...(msg.patch?.enabledRulesets || {})
            },
            siteMatrix: msg.patch?.siteMatrix ?? state.siteMatrix,
            customCosmeticRules: msg.patch?.customCosmeticRules ?? state.customCosmeticRules
          };
          await chrome.storage.local.set(next);
          await syncDnrEngine(next);
          if (typeof msg.tabId === "number") {
            await updateTabBadge(msg.tabId, next, msg.host || "");
          }
          sendResponse({ ok: true, state: next });
          return;
        }
        case "UGUARD_ADD_COSMETIC_RULE": {
          const host = normalizeHost(msg.host || sender.tab?.url || "");
          const sel = typeof msg.selector === "string" ? msg.selector.trim() : "";
          if (!host || !sel || sel.length > 300) {
            sendResponse({ ok: false, error: "invalid_rule" });
            return;
          }
          const existing = Array.isArray(state.customCosmeticRules[host]) ? state.customCosmeticRules[host] : [];
          if (!existing.includes(sel)) {
            const nextCosmetic = { ...state.customCosmeticRules, [host]: [...existing, sel] };
            const next = { ...state, customCosmeticRules: nextCosmetic };
            await chrome.storage.local.set(next);
            sendResponse({ ok: true, state: next });
          } else {
            sendResponse({ ok: true, state });
          }
          return;
        }
        case "UGUARD_REPORT_LOCAL_HITS": {
          const tabId = sender.tab?.id;
          if (typeof tabId === "number") {
            const add = Math.max(0, Number(msg.count) || 0);
            const cur = (tabLocalHits.get(tabId) || 0) + add;
            tabLocalHits.set(tabId, cur);
            await updateTabBadge(tabId, state, sender.tab?.url || "");
          }
          sendResponse({ ok: true });
          return;
        }
        default:
          sendResponse({ ok: false, error: "unknown_message" });
      }
    })();
    return true;
  });
}
