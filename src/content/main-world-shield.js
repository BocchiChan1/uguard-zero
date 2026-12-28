/**
 * uGuard Zero — MAIN-World Local Scriptlet & Stealth Shield (run_at: document_start)
 *
 * Features:
 *  - Anti-adblock constant defusers, YouTube local JSON ad-slot pruning
 *  - Local privacy guards (tracker beacon neutralizer, <a ping> stripper, ad-popunder guard)
 *  - Live pause/resume bridge (`uguard-zero-state` CustomEvent) so allowlisted sites and
 *    global OFF cleanly bypass all MAIN-world hooks and restore original descriptors.
 *
 * Strictly 100% LOCAL — ZERO external network calls!
 */
(function uGuardMainWorldShield() {
  "use strict";
  if (window.__UGUARD_ZERO_SHIELD_ACTIVE__) return;
  window.__UGUARD_ZERO_SHIELD_ACTIVE__ = true;

  const host = (location.hostname || "").toLowerCase();
  let shieldBlocks = 0;
  let shieldPaused = false;

  function notifyHit(delta) {
    shieldBlocks += delta;
    try {
      window.dispatchEvent(new CustomEvent("uguard-zero-hit", { detail: { count: delta } }));
    } catch {
      // ignore
    }
  }

  // 1. Reversible anti-adblock constant defusers (safe, non-breaking, restorable on pause)
  const DEFUSED_PROPS = [
    ["canRunAds", true],
    ["isAdBlockActive", false],
    ["adblockDetected", false]
  ];
  const savedDescriptors = new Map();

  function applyConstants() {
    for (const [prop, value] of DEFUSED_PROPS) {
      try {
        if (!savedDescriptors.has(prop)) {
          savedDescriptors.set(prop, Object.getOwnPropertyDescriptor(window, prop) || null);
        }
        Object.defineProperty(window, prop, {
          configurable: true,
          enumerable: true,
          get() { return value; },
          set() { /* lock defused value while shield active */ }
        });
      } catch {
        // ignore non-configurable globals
      }
    }
  }

  function restoreConstants() {
    for (const [prop] of DEFUSED_PROPS) {
      try {
        const orig = savedDescriptors.get(prop);
        if (orig) {
          Object.defineProperty(window, prop, orig);
        } else {
          delete window[prop];
        }
      } catch {
        // ignore non-configurable globals
      }
    }
  }

  applyConstants();

  // Receive allowlist / global-pause toggles from isolated-world cosmetic-engine.js
  if (typeof window.addEventListener === "function") {
    window.addEventListener("uguard-zero-state", (ev) => {
      const nextPaused = Boolean(ev?.detail?.paused);
      if (nextPaused === shieldPaused) return;
      shieldPaused = nextPaused;
      if (shieldPaused) {
        restoreConstants();
      } else {
        applyConstants();
      }
    });
  }

  // 2. Local Stealth: Neutralize tracking `navigator.sendBeacon` calls
  const TRACKER_BEACON_RE = /(?:doubleclick\.net|googlesyndication\.com|google-analytics\.com|analytics\.google\.com|adservice\.google\.|facebook\.com\/tr\b|connect\.facebook\.net|wcs\.naver\.net|siape\.veta\.naver\.com|t1\.daumcdn\.net\/kas|log\.tiara\.kakao\.com|ads-partners\.coupang\.com|taboola\.com|outbrain\.com|criteo\.com|hotjar\.com|clarity\.ms|mixpanel\.com|amplitude\.com|sentry\.io\/api\/)/i;

  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
    const origSendBeacon = navigator.sendBeacon.bind(navigator);
    try {
      Object.defineProperty(navigator, "sendBeacon", {
        configurable: true,
        writable: true,
        value: function uGuardSendBeacon(url, data) {
          if (!shieldPaused) {
            try {
              const urlStr = String(url || "");
              if (TRACKER_BEACON_RE.test(urlStr)) {
                notifyHit(1);
                return true; // Pretend accepted so page scripts don't retry or throw
              }
            } catch {
              // fall through
            }
          }
          return origSendBeacon(url, data);
        }
      });
    } catch {
      // ignore
    }
  }

  // 3. Local Stealth: Strip `<a ping="...">` hyperlink auditing on click
  document.addEventListener("click", (ev) => {
    if (shieldPaused) return;
    const anchor = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("a[ping]") : null;
    if (anchor) {
      anchor.removeAttribute("ping");
      notifyHit(1);
    }
  }, true);

  // 4. Popunder / Ad-redirect `window.open` guard for known aggressive ad networks
  const POPUNDER_RE = /(?:popads\.net|popcash\.net|propellerads\.com|exoclick\.com|juicyads\.com|trafficjunky\.net|adsterra\.com|hilltopads\.net|clickadu\.com|monetag\.com)/i;
  if (typeof window.open === "function") {
    const origOpen = window.open.bind(window);
    try {
      window.open = function uGuardWindowOpen(url, ...rest) {
        if (!shieldPaused && typeof url === "string" && POPUNDER_RE.test(url)) {
          notifyHit(1);
          return null;
        }
        return origOpen(url, ...rest);
      };
    } catch {
      // ignore
    }
  }

  // 5. YouTube local JSON ad-slot pruner (`json-prune` equivalent on youtube.com)
  if (host === "www.youtube.com" || host === "m.youtube.com" || host === "youtube.com") {
    const YT_AD_KEYS = ["adPlacements", "playerAds", "adSlots", "adBreakHeartbeatParams"];
    function pruneYtObject(obj) {
      if (shieldPaused || !obj || typeof obj !== "object") return obj;
      let removed = 0;
      for (const k of YT_AD_KEYS) {
        if (Object.prototype.hasOwnProperty.call(obj, k)) {
          delete obj[k];
          removed++;
        }
      }
      if (obj.playerResponse && typeof obj.playerResponse === "object") {
        for (const k of YT_AD_KEYS) {
          if (Object.prototype.hasOwnProperty.call(obj.playerResponse, k)) {
            delete obj.playerResponse[k];
            removed++;
          }
        }
      }
      if (removed > 0) notifyHit(removed);
      return obj;
    }

    const origJsonParse = JSON.parse;
    JSON.parse = function uGuardJsonParse(text, reviver) {
      const parsed = origJsonParse.call(this, text, reviver);
      if (!shieldPaused && typeof text === "string" && (text.includes("adPlacements") || text.includes("playerAds") || text.includes("adSlots"))) {
        return pruneYtObject(parsed);
      }
      return parsed;
    };

    if (typeof Response !== "undefined" && Response.prototype && typeof Response.prototype.json === "function") {
      const origRespJson = Response.prototype.json;
      Response.prototype.json = function uGuardRespJson() {
        return origRespJson.call(this).then((data) => (shieldPaused ? data : pruneYtObject(data)));
      };
    }
  }
})();
