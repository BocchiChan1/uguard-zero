/**
 * uGuard Zero — Comprehensive Automated Security, MV3 Schema, Rule Recall,
 * Zero-FP, Scriptlet MAIN-world, and ExtendedCSS DOM E2E Verification Suite.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import {
  ALL_RULESET_IDS,
  buildDynamicDnrRules,
  compileCustomNetworkRules,
  normalizeHost,
  normalizeRuleForDiff,
  syncDnrEngine
} from "../src/background/service-worker.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

let passed = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`  [PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`  [FAIL] ${name}:`, err.message);
    process.exitCode = 1;
    throw err;
  }
}

console.log("=== uGuard Zero E2E Verification Suite ===");

// ---------------------------------------------------------------------------
// GATE 1: Zero Outbound Network & Strict CSP Security Audit
// ---------------------------------------------------------------------------
console.log("\n[Gate 1] Zero Outbound Network & Strict CSP Audit");
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8"));

check("Manifest V3 strict CSP, minimal permissions (no unused scripting), and dynamic WAR URL isolation", () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, "1.1.0", `Expected version 1.1.0, got ${manifest.version}`);
  assert.ok(!/uBO|AdGuard/i.test(manifest.name), `Extension name must not embed third-party trademarks: ${manifest.name}`);
  const perms = manifest.permissions || [];
  assert.ok(!perms.includes("scripting"), "Unused 'scripting' permission must be omitted");
  const csp = manifest.content_security_policy?.extension_pages || "";
  assert.ok(csp.includes("connect-src 'self'"), `Missing connect-src 'self' in CSP: ${csp}`);
  assert.ok(csp.includes("script-src 'self'"), `Missing script-src 'self' in CSP: ${csp}`);
  assert.ok(!csp.includes("unsafe-eval") && !csp.includes("unsafe-inline"));
  const wars = manifest.web_accessible_resources || [];
  assert.ok(wars.length > 0 && wars.every((w) => w.use_dynamic_url === true), "All web_accessible_resources entries must set use_dynamic_url: true");
});

check("Zero forbidden outbound network APIs or inline scripts in runtime src/ and web_accessible_resources/", () => {
  const forbiddenPatterns = [
    /setUninstallURL/i,
    /new\s+WebSocket\s*\(/i,
    /new\s+XMLHttpRequest\s*\(/i,
    /new\s+EventSource\s*\(/i,
    /fetch\s*\(\s*['"`]https?:/i,
    /sendHitStats/i,
    /TelemetryApi/i
  ];
  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (/\.(js|mjs|html|css)$/i.test(ent.name)) {
        const txt = fs.readFileSync(full, "utf8");
        for (const re of forbiddenPatterns) {
          assert.ok(!re.test(txt), `Forbidden pattern ${re} found in ${path.relative(ROOT, full)}`);
        }
        // Check zero inline <script> blocks in HTML
        if (ent.name.endsWith(".html")) {
          const scripts = [...txt.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
          for (const m of scripts) {
            assert.ok(/src=/.test(m[1]), `Inline <script> forbidden by MV3 CSP in ${ent.name}`);
            assert.equal(m[2].trim(), "", `Inline JS body forbidden in ${ent.name}`);
          }
        }
      }
    }
  }
  walk(path.join(ROOT, "src"));
  walk(path.join(ROOT, "web_accessible_resources"));
});

// ---------------------------------------------------------------------------
// GATE 2: Exhaustive Chrome MV3 DNR Schema Validation Across ALL Rulesets
// ---------------------------------------------------------------------------
console.log("\n[Gate 2] Exhaustive Chrome MV3 DNR Schema Validation");
const VALID_ACTIONS = new Set(["block", "redirect", "allow", "upgradeScheme", "modifyHeaders", "allowAllRequests"]);
const VALID_RT = new Set([
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font",
  "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket",
  "webtransport", "webbundle", "other"
]);
const UNSAFE_RE2 = /\(\?[=!<]|\\[1-9]/;

const loadedRulesets = {};
let totalStaticRules = 0;
let totalRegexRules = 0;
const allBlockedDomains = new Set();

check("All 5 manifest rulesets exist, pass strict MV3 schema, and stay within 30,000 guaranteed quota", () => {
  const resources = manifest.declarative_net_request?.rule_resources || [];
  assert.equal(resources.length, 5);
  for (const res of resources) {
    assert.ok(ALL_RULESET_IDS.includes(res.id));
    const full = path.join(ROOT, res.path);
    assert.ok(fs.existsSync(full), `Missing ruleset file: ${res.path}`);
    const rules = JSON.parse(fs.readFileSync(full, "utf8"));
    loadedRulesets[res.id] = rules;
    assert.ok(Array.isArray(rules) && rules.length > 0);
    totalStaticRules += rules.length;

    const seenIds = new Set();
    for (const r of rules) {
      assert.ok(Number.isInteger(r.id) && r.id >= 1, `Invalid rule id in ${res.id}`);
      assert.ok(!seenIds.has(r.id), `Duplicate id ${r.id} in ${res.id}`);
      seenIds.add(r.id);
      assert.ok(Number.isInteger(r.priority) && r.priority >= 1);
      assert.equal(r.metadata, undefined, `Unexpected AdGuard metadata field in ${res.id}`);
      assert.ok(VALID_ACTIONS.has(r.action?.type), `Invalid action type ${r.action?.type}`);

      const c = r.condition || {};
      assert.notEqual(c.urlFilter, "dummy.rule.adguard.com", "Dummy AdGuard rule leaked!");
      assert.ok(!(c.urlFilter && c.regexFilter), "Both urlFilter and regexFilter present");

      if (c.urlFilter) {
        assert.ok(!/[^\x00-\x7f]/.test(c.urlFilter), `Non-ASCII urlFilter in ${res.id}#${r.id}`);
      }
      if (c.regexFilter) {
        totalRegexRules++;
        assert.ok(!UNSAFE_RE2.test(c.regexFilter), `RE2-unsafe regex in ${res.id}#${r.id}: ${c.regexFilter}`);
        new RegExp(c.regexFilter); // must compile cleanly
      }
      if (c.resourceTypes) {
        assert.ok(c.resourceTypes.length > 0);
        for (const rt of c.resourceTypes) assert.ok(VALID_RT.has(rt), `Invalid resourceType: ${rt}`);
      }
      if (r.action.type === "allowAllRequests") {
        assert.ok(Array.isArray(c.resourceTypes) && c.resourceTypes.every((t) => t === "main_frame" || t === "sub_frame"));
      }
      if (r.action.type === "redirect" && r.action.redirect?.extensionPath) {
        const ep = r.action.redirect.extensionPath;
        assert.ok(ep.startsWith("/web_accessible_resources/"), `Unexpected extensionPath: ${ep}`);
        const diskPath = path.join(ROOT, ep.slice(1));
        assert.ok(fs.existsSync(diskPath), `Broken redirect target missing on disk: ${ep}`);
      }
      if (r.action.type === "block" && Array.isArray(c.requestDomains)) {
        for (const d of c.requestDomains) {
          assert.ok(d === d.toLowerCase() && !/[^\x00-\x7f]/.test(d), `Bad domain ${d}`);
          allBlockedDomains.add(d);
        }
      }
    }
  }
  assert.ok(totalStaticRules <= 30000, `Exceeded 30,000 guaranteed MV3 quota: ${totalStaticRules}`);
  assert.ok(totalRegexRules <= 1000, `Exceeded 1,000 regex quota: ${totalRegexRules}`);
  assert.ok(allBlockedDomains.size >= 200000, `Expected >=200,000 blocked domains, got ${allBlockedDomains.size}`);
  // Zero secret-scanner trigger token literals across all compiled rulesets
  const secretTriggerRe = /(?:api\.telegram\.org\/bot\d{7,12}:AA[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9a-zA-Z\-]{10,})/i;
  for (const res of resources) {
    const raw = fs.readFileSync(path.join(ROOT, res.path), "utf8");
    assert.ok(!secretTriggerRe.test(raw), `Secret-scanner trigger token found in ${res.path}`);
  }
  console.log(`         -> Validated ${totalStaticRules.toLocaleString()} MV3 rules, ${totalRegexRules} regex, ${allBlockedDomains.size.toLocaleString()} unique blocked domains!`);
});

// ---------------------------------------------------------------------------
// GATE 3: Real-World Ad/Tracker Recall & Zero-FP Clean-Site Verification
// ---------------------------------------------------------------------------
console.log("\n[Gate 3] Real-World Ad/Tracker Recall & Clean-Site Zero-FP Test");

function domainMatchesList(reqHost, list) {
  for (const d of list) {
    if (reqHost === d || reqHost.endsWith("." + d)) return true;
  }
  return false;
}

function matchUrlAgainstRulesets(urlStr, initiatorHost, resourceType = "script") {
  const u = new URL(urlStr);
  const reqHost = u.hostname.toLowerCase();
  const isThirdParty = initiatorHost && reqHost !== initiatorHost && !reqHost.endsWith("." + initiatorHost);
  let bestAction = null;
  let bestPrio = -1;

  for (const rules of Object.values(loadedRulesets)) {
    for (const r of rules) {
      const c = r.condition;
      if (c.domainType === "thirdParty" && !isThirdParty) continue;
      if (c.domainType === "firstParty" && isThirdParty) continue;
      if (c.resourceTypes && !c.resourceTypes.includes(resourceType)) continue;
      if (c.excludedResourceTypes && c.excludedResourceTypes.includes(resourceType)) continue;
      if (c.initiatorDomains && (!initiatorHost || !domainMatchesList(initiatorHost, c.initiatorDomains))) continue;
      if (c.excludedInitiatorDomains && initiatorHost && domainMatchesList(initiatorHost, c.excludedInitiatorDomains)) continue;
      if (c.requestDomains && !domainMatchesList(reqHost, c.requestDomains)) continue;
      if (c.excludedRequestDomains && domainMatchesList(reqHost, c.excludedRequestDomains)) continue;
      if (c.urlFilter) {
        let uf = c.urlFilter;
        if (uf.startsWith("||")) {
          const core = uf.slice(2).replace(/\^/g, "").replace(/\*/g, "");
          if (!urlStr.toLowerCase().includes(core.toLowerCase())) continue;
        } else {
          const core = uf.replace(/\^/g, "").replace(/\*/g, "");
          if (core && !urlStr.toLowerCase().includes(core.toLowerCase())) continue;
        }
      }
      if (c.regexFilter) {
        if (!new RegExp(c.regexFilter, c.isUrlFilterCaseSensitive ? "" : "i").test(urlStr)) continue;
      }
      if (r.priority >= bestPrio) {
        bestPrio = r.priority;
        bestAction = r.action.type;
      }
    }
  }
  return bestAction || "pass";
}

check("Blocks major Global + Korean ad & tracker endpoints (DoubleClick, AdSense, GA, Naver Veta, Kakao AdFit, Coupang Partners, DCInside Ads, PopAds)", () => {
  const mustBlock = [
    ["https://securepubads.g.doubleclick.net/tag/js/gpt.js", "example.com", "script"],
    ["https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "news.example.kr", "script"],
    ["https://www.google-analytics.com/analytics.js", "blog.example.com", "script"],
    ["https://siape.veta.naver.com/fxshow?su=SU100", "naver.com", "sub_frame"],
    ["https://t1.daumcdn.net/kas/static/ba.min.js", "tistory.com", "script"],
    ["https://ads-partners.coupang.com/widgets.html", "blog.example.kr", "sub_frame"],
    ["https://connect.facebook.net/en_US/fbevents.js", "shop.example.com", "script"],
    ["https://popads.net/pop.js", "stream.example.com", "script"],
    ["https://ad.dcinside.com/banner.js", "dcinside.com", "script"]
  ];
  for (const [u, init, rt] of mustBlock) {
    const act = matchUrlAgainstRulesets(u, init, rt);
    assert.ok(act === "block" || act === "redirect", `Expected block/redirect for ${u}, got: ${act}`);
  }
});

check("Zero false positives on clean main_frame navigations (Google, Naver, YouTube, GitHub, Wikipedia, Namuwiki)", () => {
  const cleanSites = [
    ["https://www.google.com/", "google.com"],
    ["https://www.naver.com/", "naver.com"],
    ["https://www.youtube.com/watch?v=dQw4w9WgXcQ", "youtube.com"],
    ["https://github.com/gorhill/uBlock", "github.com"],
    ["https://ko.wikipedia.org/wiki/Main_Page", "ko.wikipedia.org"],
    ["https://namu.wiki/w/%EB%82%98%EB%AC%B4%EC%9C%84%ED%82%A4", "namu.wiki"]
  ];
  for (const [u, init] of cleanSites) {
    const act = matchUrlAgainstRulesets(u, init, "main_frame");
    assert.notEqual(act, "block", `False positive block on clean site ${u}!`);
  }
});

// ---------------------------------------------------------------------------
// GATE 4: Service Worker Dynamic Rule Compiler & uBO Power Matrix Test
// ---------------------------------------------------------------------------
console.log("\n[Gate 4] Service Worker Dynamic Rule Compiler & Power Matrix");

check("normalizeHost, compileCustomNetworkRules, and buildDynamicDnrRules generate valid MV3 rules", () => {
  assert.equal(normalizeHost("https://www.Naver.com/news"), "naver.com");
  assert.equal(normalizeHost("invalid host!"), "");

  const custom = compileCustomNetworkRules("! comment\n||evil-ad.kr^$3p,script\n@@||safe.kr^\nexample.com##.ad\n");
  assert.equal(custom.length, 2);
  assert.equal(custom[0].action.type, "block");
  assert.deepEqual(custom[0].condition.requestDomains, ["evil-ad.kr"]);
  assert.equal(custom[0].condition.domainType, "thirdParty");
  assert.deepEqual(custom[0].condition.resourceTypes, ["script"]);
  assert.equal(custom[1].action.type, "allow");
  assert.equal(custom[1].priority, 50000);

  const dyn = buildDynamicDnrRules({
    globalEnabled: true,
    allowlistedHosts: ["trusted.example.com"],
    siteMatrix: { "heavy-site.com": { block3pScript: true, block3pFrame: true } },
    customNetworkRules: "||tracker.test^"
  });
  assert.equal(dyn.length, 4); // 2 allowlist + 1 matrix + 1 custom
  assert.equal(dyn[0].action.type, "allowAllRequests");
  assert.deepEqual(dyn[0].condition.resourceTypes, ["main_frame", "sub_frame"]);
  assert.deepEqual(dyn[2].condition.resourceTypes, ["script", "sub_frame"]);

  const paused = buildDynamicDnrRules({ globalEnabled: false });
  assert.equal(paused.length, 1);
  assert.equal(paused[0].priority, 2000000);
  assert.equal(typeof normalizeRuleForDiff, "function");
  assert.equal(typeof syncDnrEngine, "function");
});

// Verify warm-boot 0-write DNR diff check
let staticWrites = 0;
let dynamicWrites = 0;
const savedChrome = globalThis.chrome;
globalThis.chrome = {
  declarativeNetRequest: {
    async getEnabledRulesets() { return [...ALL_RULESET_IDS]; },
    async updateEnabledRulesets() { staticWrites++; },
    async getDynamicRules() { return []; },
    async updateDynamicRules() { dynamicWrites++; }
  }
};
await syncDnrEngine({
  globalEnabled: true,
  enabledRulesets: Object.fromEntries(ALL_RULESET_IDS.map((id) => [id, true])),
  allowlistedHosts: [],
  siteMatrix: {},
  customNetworkRules: ""
});
globalThis.chrome = savedChrome;
check("Warm-boot DNR diff performs 0 redundant static/dynamic writes when unchanged", () => {
  assert.equal(staticWrites, 0, `Expected 0 static writes on warm boot, got ${staticWrites}`);
  assert.equal(dynamicWrites, 0, `Expected 0 dynamic writes on warm boot, got ${dynamicWrites}`);
});

// ---------------------------------------------------------------------------
// GATE 5: MAIN-World Scriptlet & AdGuard Stealth Shield Live Execution
// ---------------------------------------------------------------------------
console.log("\n[Gate 5] MAIN-World Scriptlet & Stealth Shield Execution");

check("main-world-shield.js defuses anti-adblock, blocks tracker sendBeacon & popunders, prunes YouTube ads, and passes clean calls", () => {
  const shieldCode = fs.readFileSync(path.join(ROOT, "src/content/main-world-shield.js"), "utf8");
  const passedBeacons = [];
  const openedUrls = [];
  const events = [];
  const listeners = {};

  const sandbox = {
    location: { hostname: "www.youtube.com" },
    navigator: {
      sendBeacon(url) {
        passedBeacons.push(url);
        return true;
      }
    },
    document: { addEventListener() {} },
    CustomEvent: class CustomEvent { constructor(t, o) { this.type = t; this.detail = o?.detail; } },
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    dispatchEvent(ev) {
      events.push(ev);
      for (const fn of listeners[ev.type] || []) fn(ev);
    },
    open(url) { openedUrls.push(url); return { ok: true }; },
    JSON,
    Response: undefined
  };
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  // Clone JSON so vm gets clean test JSON object
  sandbox.JSON = { parse: JSON.parse, stringify: JSON.stringify };
  vm.runInContext(shieldCode, sandbox);

  assert.equal(sandbox.canRunAds, true);
  assert.equal(sandbox.isAdBlockActive, false);
  assert.equal(sandbox.adblockDetected, false);

  // Tracker beacon MUST be blocked locally; clean beacon MUST pass
  assert.equal(sandbox.navigator.sendBeacon("https://www.google-analytics.com/g/collect?v=2"), true);
  assert.equal(sandbox.navigator.sendBeacon("https://wcs.naver.net/b"), true);
  assert.equal(sandbox.navigator.sendBeacon("https://api.example.com/save-draft"), true);
  assert.deepEqual(passedBeacons, ["https://api.example.com/save-draft"]);

  // Popunder ad MUST be blocked; normal window.open MUST pass
  assert.equal(sandbox.open("https://popads.net/pop?id=123"), null);
  assert.ok(sandbox.open("https://github.com") !== null);
  assert.deepEqual(openedUrls, ["https://github.com"]);

  // YouTube ad JSON pruner strips adPlacements & playerAds while keeping videoDetails
  const pruned = sandbox.JSON.parse('{"adPlacements":[{"ad":1}],"playerAds":[2],"videoDetails":{"title":"Clean Video"}}');
  assert.equal(pruned.adPlacements, undefined);
  assert.equal(pruned.playerAds, undefined);
  assert.equal(pruned.videoDetails.title, "Clean Video");
  assert.ok(events.length >= 4, "Expected local hit events dispatched");

  // Pausing via uguard-zero-state (allowlist / global OFF) MUST bypass all hooks & restore globals
  sandbox.dispatchEvent(new sandbox.CustomEvent("uguard-zero-state", { detail: { paused: true } }));
  assert.equal(sandbox.canRunAds, undefined, "canRunAds must be restored when paused");
  assert.equal(sandbox.isAdBlockActive, undefined, "isAdBlockActive must be restored when paused");
  assert.equal(sandbox.navigator.sendBeacon("https://www.google-analytics.com/g/collect?v=2"), true);
  assert.equal(passedBeacons.length, 2, "Paused shield must allow sendBeacon through");
  assert.ok(sandbox.open("https://popads.net/pop?id=123") !== null, "Paused shield must allow window.open through");
  const unpruned = sandbox.JSON.parse('{"adPlacements":[{"ad":1}],"videoDetails":{"title":"Unpruned"}}');
  assert.ok(Array.isArray(unpruned.adPlacements), "Paused shield must not prune YouTube JSON");
});

// ---------------------------------------------------------------------------
// GATE 6: AdGuard ExtendedCSS Real DOM Evaluator Verification
// ---------------------------------------------------------------------------
console.log("\n[Gate 6] AdGuard ExtendedCSS Evaluator Verification");

check("cosmetic-engine.js ExtendedCSS hides Naver powerlink & removes YouTube ad-enforcement modal with 0 FP on articles", () => {
  const cosCode = fs.readFileSync(path.join(ROOT, "src/content/cosmetic-engine.js"), "utf8");
  const bundle = JSON.parse(fs.readFileSync(path.join(ROOT, "data/cosmetic-bundle.json"), "utf8"));

  // Minimal deterministic DOM node model
  class MockEl {
    constructor(tag, text, parent = null) {
      this.tagName = tag.toUpperCase();
      this.textContent = text;
      this.parentElement = parent;
      this.attrs = {};
      this.styles = {};
      this.removed = false;
      this.children = [];
      if (parent) parent.children.push(this);
      this.style = { setProperty: (k, v) => { this.styles[k] = v; } };
    }
    getAttribute(k) { return this.attrs[k] ?? null; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    remove() { this.removed = true; }
    querySelector() { return null; }
  }

  const body = new MockEl("body", "");
  const adWrapper = new MockEl("div", "파워링크 스폰서 상품 목록", body);
  const adBadge = new MockEl("span", "파워링크", adWrapper);
  const cleanArticle = new MockEl("div", "오늘 날씨와 뉴스 기사 본문입니다.", body);
  const ytModal = new MockEl("tp-yt-paper-dialog", "Ad blockers violate YouTube Terms of Service", body);

  const mockDoc = {
    querySelectorAll(sel) {
      if (sel.includes("tp-yt-paper-dialog")) return [ytModal];
      if (sel.includes("li") || sel.includes("div") || sel.includes("span")) return [adBadge, cleanArticle];
      return [];
    }
  };

  const ctx = {
    location: { hostname: "naver.com" },
    window: { addEventListener() {}, requestAnimationFrame: (f) => f() },
    document: mockDoc,
    chrome: undefined,
    globalThis: {}
  };
  vm.createContext(ctx);
  vm.runInContext(cosCode, ctx);

  const applyExt = ctx.globalThis.__UGUARD_APPLY_EXTENDED_CSS__;
  assert.equal(typeof applyExt, "function");

  const naverHits = applyExt(mockDoc, bundle.extendedCss["naver.com"]);
  assert.equal(naverHits, 1);
  assert.equal(adWrapper.styles.display, "none");
  assert.equal(cleanArticle.styles.display, undefined, "False positive on clean article!");

  const ytHits = applyExt(mockDoc, bundle.extendedCss["youtube.com"]);
  assert.equal(ytHits, 1);
  assert.equal(ytModal.removed, true);
});

// ---------------------------------------------------------------------------
// GATE 7: Public-Repo Hygiene, GPL-3.0 License & Popup Cold-Wake Resilience
// ---------------------------------------------------------------------------
console.log("\n[Gate 7] Public-Repo Hygiene, GPL-3.0 License & Popup Resilience");

check("Full GPL-3.0 LICENSE, zero local user paths, LF-only text files, and popup SW cold-wake retry", () => {
  const lic = fs.readFileSync(path.join(ROOT, "LICENSE"), "utf8");
  assert.ok(lic.length > 30000 && lic.includes("GNU GENERAL PUBLIC LICENSE") && lic.includes("Version 3, 29 June 2007"), "LICENSE must contain full GPL-3.0 text");

  const popupJs = fs.readFileSync(path.join(ROOT, "src/popup/popup.js"), "utf8");
  assert.ok(popupJs.includes("sendBg") && popupJs.includes("lastFocusedWindow"), "popup.js must include SW cold-wake retry and lastFocusedWindow fallback");

  const localPathRe = /C:\\Users\\|400\.Archive|480\.Publish|900\.Maintenance|BrowserOS|BrowserClaw/i;
  const legalRiskWordingRe = /리버싱|reverse.?engineer|api\.agrd-tm\.com|sb\.adtidy\.org|chrome\.adtidy\.org|filters\.adtidy\.org|link\.adtidy\.org/i;
  const textExts = new Set([".js", ".mjs", ".py", ".md", ".html", ".css", ".json", ".txt", ""]);
  function scan(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === "_metadata" || ent.name === ".git" || ent.name === "node_modules") continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        scan(full);
      } else {
        const ext = path.extname(ent.name).toLowerCase();
        if (!textExts.has(ext) || ent.name === "empty") continue;
        const raw = fs.readFileSync(full);
        assert.ok(!(raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf), `UTF-8 BOM found in ${path.relative(ROOT, full)}`);
        assert.ok(!raw.includes(Buffer.from("\r\n")), `CRLF found in ${path.relative(ROOT, full)}`);
        const rel = path.relative(ROOT, full);
        if (!rel.startsWith("rulesets") && rel !== path.join("tests", "verify_extension.mjs")) {
          const txt = raw.toString("utf8");
          assert.ok(!localPathRe.test(txt), `Personal/local path leaked in ${rel}`);
          assert.ok(!legalRiskWordingRe.test(txt), `Reverse-engineering or third-party vendor internal endpoint wording found in ${rel}`);
        }
      }
    }
  }
  scan(ROOT);
});

console.log(`\nALL ${passed} E2E VERIFICATION GATES PASSED (0 failures)!`);
