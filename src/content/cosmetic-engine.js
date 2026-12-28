/**
 * uGuard Zero — Unified uBO Cosmetic + AdGuard ExtendedCSS Engine (ISOLATED world)
 *
 * Features:
 *  - Instant `<style>` injection for generic + domain-specific + user custom CSS selectors
 *  - AdGuard ExtendedCSS evaluator (`hasText` regex, `upward(N)` ancestor climb,
 *    `matchesCss` computed-style check, `requireDescendant`, `hide` / `remove`)
 *  - rAF-debounced MutationObserver (zero scroll lag, zero layout thrash)
 *  - 100% LOCAL: loads only bundled `chrome-extension://<self>/data/cosmetic-bundle.json`
 */
(function uGuardCosmeticEngine() {
  "use strict";

  const STYLE_ID = "uguard-zero-cosmetic-style";
  const HIDDEN_ATTR = "data-uguard-hidden";
  const host = (location.hostname || "").toLowerCase().replace(/^www\./, "");

  let activeExtendedRules = [];
  let pendingRaf = 0;
  let disabledOnSite = false;
  let reportedHits = 0;
  let cachedBundle = null;
  let observerStarted = false;

  function matchesDomain(ruleHost, pageHost) {
    if (ruleHost === "*") return true;
    return pageHost === ruleHost || pageHost.endsWith("." + ruleHost);
  }

  function syncMainShieldState(paused) {
    try {
      window.dispatchEvent(new CustomEvent("uguard-zero-state", { detail: { paused: Boolean(paused) } }));
    } catch {
      // ignore
    }
  }

  function removeStyleSheet() {
    const existing = document.getElementById(STYLE_ID);
    if (existing) existing.remove();
  }

  function reportLocalHits(delta) {
    if (delta <= 0) return;
    reportedHits += delta;
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ type: "UGUARD_REPORT_LOCAL_HITS", count: delta }).catch(() => {});
    }
  }

  // Relay hits from MAIN-world shield cleanly
  window.addEventListener("uguard-zero-hit", (ev) => {
    const c = Number(ev?.detail?.count) || 0;
    if (c > 0) reportLocalHits(c);
  });

  function injectStyleSheet(selectors) {
    if (!selectors || selectors.length === 0) return;
    const unique = [...new Set(selectors.filter((s) => typeof s === "string" && s.trim().length > 0))];
    if (unique.length === 0) return;
    const cssText = unique.join(",\n") + " { display: none !important; visibility: hidden !important; }";

    let styleEl = document.getElementById(STYLE_ID);
    if (!styleEl) {
      styleEl = document.createElement("style");
      styleEl.id = STYLE_ID;
      styleEl.setAttribute("data-uguard", "1");
      (document.head || document.documentElement).appendChild(styleEl);
    }
    styleEl.textContent = cssText;
  }

  /**
   * Pure AdGuard-inspired ExtendedCSS evaluator (also exported for unit/DOM testing).
   */
  function applyExtendedCssRules(rootDoc, rules) {
    if (!rules || rules.length === 0 || !rootDoc || !rootDoc.querySelectorAll) return 0;
    let hits = 0;

    for (const rule of rules) {
      let candidates;
      try {
        candidates = rootDoc.querySelectorAll(rule.selector);
      } catch {
        continue;
      }
      const textRe = rule.hasText ? new RegExp(rule.hasText, "i") : null;
      const maxLen = typeof rule.maxTextLen === "number" ? rule.maxTextLen : 1200;

      for (const el of candidates) {
        if (!el || el.getAttribute(HIDDEN_ATTR) === "1") continue;

        if (rule.requireDescendant) {
          try {
            if (!el.querySelector(rule.requireDescendant)) continue;
          } catch {
            continue;
          }
        }

        if (textRe) {
          const txt = (el.textContent || "").trim();
          if (!txt || txt.length > maxLen || !textRe.test(txt)) continue;
        }

        if (rule.matchesCss && typeof window.getComputedStyle === "function") {
          const cs = window.getComputedStyle(el);
          let cssOk = true;
          for (const [prop, expected] of Object.entries(rule.matchesCss)) {
            const actual = (cs.getPropertyValue(prop) || "").trim();
            if (actual !== String(expected)) {
              cssOk = false;
              break;
            }
          }
          if (!cssOk) continue;
        }

        // Climb upward(N) ancestor if configured (AdGuard :upward(N))
        let target = el;
        const up = Math.max(0, Number(rule.upward) || 0);
        for (let i = 0; i < up && target.parentElement; i++) {
          const tag = target.parentElement.tagName;
          if (tag === "BODY" || tag === "HTML" || tag === "MAIN") break;
          target = target.parentElement;
        }

        if (target.getAttribute(HIDDEN_ATTR) === "1") continue;
        if (rule.action === "remove") {
          target.setAttribute(HIDDEN_ATTR, "1");
          target.remove();
        } else {
          target.setAttribute(HIDDEN_ATTR, "1");
          target.style.setProperty("display", "none", "important");
          target.style.setProperty("visibility", "hidden", "important");
        }
        hits++;
      }
    }
    return hits;
  }

  function scheduleExtendedPass() {
    if (disabledOnSite || activeExtendedRules.length === 0 || pendingRaf) return;
    pendingRaf = window.requestAnimationFrame(() => {
      pendingRaf = 0;
      const hits = applyExtendedCssRules(document, activeExtendedRules);
      if (hits > 0) reportLocalHits(hits);
    });
  }

  async function applyState(stored) {
    const allowlist = Array.isArray(stored.allowlistedHosts) ? stored.allowlistedHosts : [];
    const isAllowlisted = allowlist.some((d) => matchesDomain(d, host));
    const siteCfg = stored.siteMatrix && stored.siteMatrix[host];
    const shieldPaused = stored.globalEnabled === false || isAllowlisted || Boolean(siteCfg && siteCfg.disableStealth);

    // Always synchronize MAIN-world shield with globalEnabled / allowlist / siteMatrix
    syncMainShieldState(shieldPaused);

    if (stored.globalEnabled === false || isAllowlisted || (siteCfg && siteCfg.disableCosmetic)) {
      disabledOnSite = true;
      activeExtendedRules = [];
      removeStyleSheet();
      return;
    }
    disabledOnSite = false;

    // Load local bundled cosmetic-bundle.json strictly from extension package ('self')
    if (!cachedBundle) {
      cachedBundle = { genericHide: [], siteHide: {}, extendedCss: {} };
      try {
        const resp = await fetch(chrome.runtime.getURL("data/cosmetic-bundle.json"));
        if (resp.ok) cachedBundle = await resp.json();
      } catch {
        // Fallback safely
      }
    }
    const bundle = cachedBundle;

    const selectors = [...(bundle.genericHide || [])];
    for (const [dom, sels] of Object.entries(bundle.siteHide || {})) {
      if (matchesDomain(dom, host)) selectors.push(...sels);
    }

    // User custom cosmetic rules for this domain (from Element Picker or Dashboard)
    const userMap = stored.customCosmeticRules || {};
    for (const [dom, sels] of Object.entries(userMap)) {
      if (matchesDomain(dom, host) && Array.isArray(sels)) {
        selectors.push(...sels);
      }
    }

    injectStyleSheet(selectors);

    const extRules = [];
    for (const [dom, list] of Object.entries(bundle.extendedCss || {})) {
      if (matchesDomain(dom, host) && Array.isArray(list)) {
        extRules.push(...list);
      }
    }
    activeExtendedRules = extRules;

    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", scheduleExtendedPass, { once: true });
    } else {
      scheduleExtendedPass();
    }

    if (!observerStarted) {
      observerStarted = true;
      const observer = new MutationObserver(() => scheduleExtendedPass());
      observer.observe(document.documentElement || document, {
        childList: true,
        subtree: true
      });
    }
  }

  async function init() {
    if (typeof chrome === "undefined" || !chrome.storage || !chrome.runtime) return;

    const keys = [
      "globalEnabled",
      "allowlistedHosts",
      "siteMatrix",
      "customCosmeticRules"
    ];
    const stored = await chrome.storage.local.get(keys);
    await applyState(stored);

    // Live-react when user toggles global OFF, site allowlist, or custom cosmetic rules
    if (chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(async (_changes, areaName) => {
        if (areaName !== "local") return;
        const latest = await chrome.storage.local.get(keys);
        await applyState(latest);
      });
    }

    // Listen for live custom selector addition from Element Picker
    chrome.runtime.onMessage.addListener(async (msg) => {
      if (msg?.type === "UGUARD_APPLY_CUSTOM_SELECTOR" && typeof msg.selector === "string") {
        const latest = await chrome.storage.local.get(keys);
        await applyState(latest);
        reportLocalHits(1);
      }
    });
  }

  // Expose helper for automated DOM verification tests
  if (typeof globalThis !== "undefined") {
    globalThis.__UGUARD_APPLY_EXTENDED_CSS__ = applyExtendedCssRules;
  }

  init();
})();
