"""
uGuard Zero — Offline Zero-Telemetry Open-Source Filter Merger & MV3 DNR Compiler.

Compiles GPL-3.0 / open-source MV3 declarativeNetRequest filter compilations
(STRICTLY READ-ONLY from local directories passed via CLI/env or installed
open-source filter packages), applies domain-folding compression across
300,000+ raw rules, deduplicates, validates strict Chrome MV3 DNR + RE2
compatibility, strips secret-scanner false-positive token-URLs from phishing
feeds, caps total enabled static rules strictly <= 29,200 (100% inside
Chrome's 30,000 GUARANTEED_MINIMUM_STATIC_RULES quota!), and builds:
  - 5 clean unified MV3 DNR rulesets (rulesets/*.json)
  - Clean local zero-network redirect surrogate shims (web_accessible_resources/)
  - Compact domain-indexed Cosmetic + ExtendedCSS bundle (data/cosmetic-bundle.json)
  - PNG icons (icons/icon{16,32,48,128}.png)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

UBO_EXT_ID = "ddkjiahejlhfcafbddmgiahcphecmpfh"
ADG_EXT_ID = "bgnkhhnnamicmpeenaelnjfhikgbkllg"
DEFAULT_OUT_ROOT = Path(__file__).resolve().parent.parent


def _candidate_extension_roots() -> list[Path]:
    """Return standard Chromium/Chrome/Brave/Edge local extension roots across OSes."""
    roots: list[Path] = []
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        roots.extend([
            local / "Google" / "Chrome" / "User Data" / "Default" / "Extensions",
            local / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Extensions",
            local / "Microsoft" / "Edge" / "User Data" / "Default" / "Extensions",
        ])
    elif sys.platform == "darwin":
        app_sup = Path.home() / "Library" / "Application Support"
        roots.extend([
            app_sup / "Google" / "Chrome" / "Default" / "Extensions",
            app_sup / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions",
            app_sup / "Microsoft Edge" / "Default" / "Extensions",
        ])
    else:
        cfg = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
        roots.extend([
            cfg / "google-chrome" / "Default" / "Extensions",
            cfg / "BraveSoftware" / "Brave-Browser" / "Default" / "Extensions",
            cfg / "chromium" / "Default" / "Extensions",
        ])
    return roots


def _version_key(name: str) -> tuple[int, ...]:
    """Parse Chromium extension directory version (e.g. '5.6.4.25_0') for semantic max sort."""
    nums = [int(x) for x in re.findall(r"\d+", name)]
    return tuple(nums) if nums else (0,)


def _discover_extension_dir(ext_id: str, env_var: str, explicit: str | None) -> Path:
    """Resolve the newest installed MV3 open-source filter directory without hardcoded user paths."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    from_env = os.environ.get(env_var, "").strip()
    if from_env:
        return Path(from_env).expanduser().resolve()
    matches: list[Path] = []
    for base in _candidate_extension_roots():
        ext_root = base / ext_id
        if not ext_root.is_dir():
            continue
        for ver_dir in ext_root.iterdir():
            if ver_dir.is_dir() and (ver_dir / "manifest.json").is_file():
                matches.append(ver_dir)
    if matches:
        matches.sort(key=lambda p: _version_key(p.name), reverse=True)
        return matches[0]
    return Path(f"<missing:{ext_id}>")

# Valid MV3 DNR resource types
VALID_RESOURCE_TYPES = {
    "main_frame", "sub_frame", "stylesheet", "script", "image", "font",
    "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket",
    "webtransport", "webbundle", "other",
}
VALID_ACTION_TYPES = {"block", "redirect", "allow", "upgradeScheme", "modifyHeaders", "allowAllRequests"}
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
PURE_URLFILTER_DOM_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^$")
UNSAFE_RE2_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
# Phishing/blocklist URLs containing third-party bot/API token literals or RFC1918
# LAN IPs trigger GitHub Secret Scanning / Push Protection / TruffleHog / Gitleaks FPs.
SECRET_SCANNER_SKIP_RE = re.compile(
    r"(?:"
    r"api\.telegram\.org/bot\d{7,12}:AA[A-Za-z0-9_-]{20,}"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9a-zA-Z\-]{10,}"
    r"|discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
    r"|app\.box\.com/(?:s|notes)/"
    r"|app\.pandadoc\.com/document/"
    r"|sk-[A-Za-z0-9]{20,}"
    r"|eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|[?&/](?:key|auth|token|apikey|api_key|access_token|secret)=[A-Za-z0-9_\-]{20,}"
    r"|\b(?:192\.168|10\.\d{1,3})\.\d{1,3}\.\d{1,3}\b"
    r")",
    re.IGNORECASE,
)

# Clean local surrogate redirect resources (0 outbound network, pure local shims)
LOCAL_SURROGATES: dict[str, bytes] = {
    "noop.js": b"(function(){'use strict';})();\n",
    "noop.txt": b"",
    "noop.css": b"/* uGuard Zero local noop */\n",
    "noop.html": b"<!DOCTYPE html><html><head><meta charset='utf-8'></head><body></body></html>\n",
    "empty": b"",
    "1x1.gif": (
        b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!"
        b"\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
    ),
    "2x2.png": (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x06\x00\x00\x00r\xb6\r$"
        b"\x00\x00\x00\x0bIDATx\x9cc`\x00\x02\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
    ),
    "32x32.png": (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x06\x00\x00\x00r\xb6\r$"
        b"\x00\x00\x00\x0bIDATx\x9cc`\x00\x02\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
    ),
    "noop-vast3.xml": b'<?xml version="1.0" encoding="UTF-8"?><VAST version="3.0"></VAST>\n',
    "noop-0.1s.mp3": b"\xff\xfb\x10\x00" + b"\x00" * 64,
    "noop-1s.mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free",
    "google-analytics_analytics.js": (
        b"(function(){'use strict';const n=function(){};const ga=function(){const a=arguments;"
        b"const f=a[a.length-1];if(typeof f==='function'){try{f();}catch(e){}}};"
        b"ga.create=function(){return{get:n,set:n,send:n};};ga.getByName=function(){return null;};"
        b"ga.getAll=function(){return[];};ga.remove=n;ga.loaded=true;window.ga=ga;"
        b"window.GoogleAnalyticsObject=window.GoogleAnalyticsObject||'ga';})();\n"
    ),
    "googlesyndication_adsbygoogle.js": (
        b"(function(){'use strict';const q=window.adsbygoogle;if(q&&q.loaded)return;"
        b"const arr={loaded:true,push:function(){return 0;}};window.adsbygoogle=arr;})();\n"
    ),
    "googletagservices_gpt.js": (
        b"(function(){'use strict';const n=function(){return this;};const slot={addService:n,clearCategoryExclusions:n,"
        b"clearTargeting:n,defineSizeMapping:n,get:()=>null,getAdUnitPath:()=>'',getAttributeKeys:()=>[],"
        b"getCategoryExclusions:()=>[],getDomId:()=>'',getSlotElementId:()=>'',getTargeting:()=>[],"
        b"getTargetingKeys:()=>[],set:n,setCategoryExclusion:n,setClickUrl:n,setCollapseEmptyDiv:n,"
        b"setForceSafeFrame:n,setSafeFrameConfig:n,setTargeting:n,updateTargetingFromMap:n};"
        b"const pubads={addEventListener:n,clear:n,clearCategoryExclusions:n,clearNoRefreshState:n,"
        b"clearTargeting:n,collapseEmptyDivs:n,defineOutOfPagePassback:()=>slot,definePassback:()=>slot,"
        b"disableInitialLoad:n,display:n,enableAsyncRendering:n,enableSingleRequest:n,enableSyncRendering:n,"
        b"enableVideoAds:n,get:()=>null,getAttributeKeys:()=>[],getTargeting:()=>[],getTargetingKeys:()=>[],"
        b"getSlots:()=>[],isInitialLoadDisabled:()=>true,refresh:n,set:n,setCategoryExclusion:n,"
        b"setCentering:n,setCookieOptions:n,setForceSafeFrame:n,setLocation:n,setPrivacySettings:n,"
        b"setPublisherProvidedId:n,setRequestNonPersonalizedAds:n,setSafeFrameConfig:n,setTagForChildDirectedTreatment:n,"
        b"setTargeting:n,setVideoContent:n,updateCorrelator:n};"
        b"const gt=window.googletag=window.googletag||{};gt.apiReady=true;gt.cmd=gt.cmd||[];"
        b"gt.cmd.push=function(fn){try{if(typeof fn==='function')fn();}catch(e){}return 1;};"
        b"gt.companionAds=()=>({addEventListener:n,enableSyncLoading:n,setRefreshUnfilledSlots:n});"
        b"gt.content=()=>({addEventListener:n,setContent:n});gt.defineOutOfPageSlot=()=>slot;"
        b"gt.defineSlot=()=>slot;gt.destroySlots=n;gt.disablePublisherConsole=n;gt.display=n;"
        b"gt.enableServices=n;gt.getVersion=()=>'';gt.pubads=()=>pubads;gt.pubadsReady=true;"
        b"gt.setAdSilencing=n;gt.sizeMapping=()=>({addSize:n,build:()=>[]});"
        b"while(Array.isArray(gt.cmd)&&gt.cmd.length){try{const f=gt.cmd.shift();if(typeof f==='function')f();}catch(e){}}})();\n"
    ),
    "google-ima.js": (
        b"(function(){'use strict';const n=function(){};window.google=window.google||{};"
        b"window.google.ima=window.google.ima||{AdDisplayContainer:function(){this.initialize=n;this.destroy=n;},"
        b"AdsLoader:function(){this.addEventListener=n;this.contentComplete=n;this.destroy=n;this.getSettings=()=>({setLocale:n,setVpaidMode:n});this.requestAds=n;},"
        b"AdsManagerLoadedEvent:{Type:{ADS_MANAGER_LOADED:'adsManagerLoaded'}},"
        b"AdErrorEvent:{Type:{AD_ERROR:'adError'}},AdEvent:{Type:{ALL_ADS_COMPLETED:'allAdsCompleted',COMPLETE:'complete',LOADED:'loaded'}},"
        b"AdsRenderingSettings:function(){},AdsRequest:function(){},ImaSdkSettings:{VpaidMode:{ENABLED:1,INSECURE:2,DISABLED:0}},"
        b"ViewMode:{NORMAL:'normal',FULLSCREEN:'fullscreen'},settings:{setLocale:n,setVpaidMode:n}};})();\n"
    ),
    "nofab.js": (
        b"(function(){'use strict';const n=function(){};const f={check:n,clearEvent:n,emitEvent:n,"
        b"on:function(d,fn){if(!d&&typeof fn==='function')setTimeout(fn,1);return this;},"
        b"onDetected:function(){return this;},onNotDetected:function(fn){if(typeof fn==='function')setTimeout(fn,1);return this;},"
        b"setOption:function(){return this;}};"
        b"window.fuckAdBlock=window.blockAdBlock=window.sniffAdBlock=f;"
        b"window.FuckAdBlock=window.BlockAdBlock=window.SniffAdBlock=function(){return f;};})();\n"
    ),
    "prebid-ads.js": b"(function(){'use strict';window.canRunAds=true;window.isAdBlockActive=false;})();\n",
    "amazon_apstag.js": (
        b"(function(){'use strict';const n=function(){};window.apstag=window.apstag||{init:n,"
        b"fetchBids:function(a,cb){if(typeof cb==='function')setTimeout(()=>cb([]),1);},"
        b"setDisplayBids:n,targetingKeys:()=>[],renderImp:n};})();\n"
    ),
    "fingerprint2.js": (
        b"(function(){'use strict';const fp=function(){};fp.get=function(o,cb){const f=typeof o==='function'?o:cb;"
        b"if(typeof f==='function')setTimeout(()=>f([]),1);};fp.getPromise=()=>Promise.resolve([]);"
        b"fp.x64hash128=()=>'00000000000000000000000000000000';window.Fingerprint2=fp;})();\n"
    ),
}

# Fallback extensionPath mapping -> guaranteed local surrogate
EXT_PATH_REMAP = {
    "/web_accessible_resources/3x2.png": "/web_accessible_resources/2x2.png",
    "/web_accessible_resources/google-analytics_ga.js": "/web_accessible_resources/google-analytics_analytics.js",
    "/web_accessible_resources/google-analytics_cx_api.js": "/web_accessible_resources/noop.js",
    "/web_accessible_resources/hd-main.js": "/web_accessible_resources/noop.js",
    "/web_accessible_resources/nobab.js": "/web_accessible_resources/nofab.js",
    "/web_accessible_resources/nobab2.js": "/web_accessible_resources/nofab.js",
    "/web_accessible_resources/popads.js": "/web_accessible_resources/noop.js",
    "/web_accessible_resources/popads-dummy.js": "/web_accessible_resources/noop.js",
}


def is_ascii(s: str) -> bool:
    try:
        s.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def clean_domain_list(domains: list[str] | None) -> list[str]:
    if not domains:
        return []
    out = []
    for d in domains:
        if not isinstance(d, str):
            continue
        dl = d.strip().lower().rstrip(".")
        if dl and is_ascii(dl) and DOMAIN_RE.match(dl):
            out.append(dl)
    return sorted(set(out))


def normalize_rule(rule: dict[str, Any], allow_regex: bool = True) -> dict[str, Any] | None:
    """Validate & sanitize a single DNR rule against strict Chrome MV3 rules."""
    action = rule.get("action")
    cond = rule.get("condition")
    if not isinstance(action, dict) or not isinstance(cond, dict):
        return None

    # Drop AdGuard internal dummy metadata chunk rules
    if cond.get("urlFilter") == "dummy.rule.adguard.com":
        return None

    atype = action.get("type")
    if atype not in VALID_ACTION_TYPES:
        return None

    clean_action: dict[str, Any] = {"type": atype}
    if atype == "redirect":
        red = action.get("redirect")
        if not isinstance(red, dict):
            return None
        if "extensionPath" in red:
            ep = str(red["extensionPath"])
            ep = EXT_PATH_REMAP.get(ep, ep)
            fname = ep.replace("/web_accessible_resources/", "")
            if ep.startswith("/web_accessible_resources/") and fname in LOCAL_SURROGATES:
                clean_action["redirect"] = {"extensionPath": ep}
            elif ep.endswith(".js"):
                clean_action["redirect"] = {"extensionPath": "/web_accessible_resources/noop.js"}
            elif ep.endswith((".png", ".gif", ".jpg", ".webp")):
                clean_action["redirect"] = {"extensionPath": "/web_accessible_resources/1x1.gif"}
            elif ep.endswith(".html"):
                clean_action["redirect"] = {"extensionPath": "/web_accessible_resources/noop.html"}
            elif ep.endswith(".css"):
                clean_action["redirect"] = {"extensionPath": "/web_accessible_resources/noop.css"}
            else:
                clean_action["redirect"] = {"extensionPath": "/web_accessible_resources/noop.txt"}
        elif "transform" in red:
            clean_action["redirect"] = {"transform": red["transform"]}
        elif "url" in red or "regexSubstitution" in red:
            # Skip external URL redirects or risky regex substitutions
            return None
        else:
            return None
    elif atype == "modifyHeaders":
        rh = action.get("requestHeaders")
        resh = action.get("responseHeaders")
        if not rh and not resh:
            return None
        if rh:
            clean_action["requestHeaders"] = rh
        if resh:
            clean_action["responseHeaders"] = resh

    clean_cond: dict[str, Any] = {}

    if "urlFilter" in cond and "regexFilter" in cond:
        return None
    if "urlFilter" in cond:
        uf = str(cond["urlFilter"])
        if not uf or not is_ascii(uf) or len(uf) > 256 or SECRET_SCANNER_SKIP_RE.search(uf):
            return None
        clean_cond["urlFilter"] = uf
    elif "regexFilter" in cond:
        if not allow_regex:
            return None
        rf = str(cond["regexFilter"])
        if not rf or not is_ascii(rf) or len(rf) > 200 or UNSAFE_RE2_RE.search(rf) or SECRET_SCANNER_SKIP_RE.search(rf):
            return None
        clean_cond["regexFilter"] = rf

    for dk in ("requestDomains", "excludedRequestDomains", "initiatorDomains", "excludedInitiatorDomains"):
        if dk in cond:
            dl = clean_domain_list(cond.get(dk))
            if not dl:
                if dk in ("requestDomains", "initiatorDomains"):
                    return None
            else:
                clean_cond[dk] = dl

    if "domainType" in cond:
        dt = cond["domainType"]
        if dt in ("firstParty", "thirdParty"):
            clean_cond["domainType"] = dt

    if "resourceTypes" in cond:
        rt = sorted({r for r in cond["resourceTypes"] if r in VALID_RESOURCE_TYPES})
        if not rt:
            return None
        clean_cond["resourceTypes"] = rt
    if "excludedResourceTypes" in cond and "resourceTypes" not in clean_cond:
        ert = sorted({r for r in cond["excludedResourceTypes"] if r in VALID_RESOURCE_TYPES})
        if ert:
            clean_cond["excludedResourceTypes"] = ert

    if "isUrlFilterCaseSensitive" in cond:
        clean_cond["isUrlFilterCaseSensitive"] = bool(cond["isUrlFilterCaseSensitive"])

    if "requestMethods" in cond:
        clean_cond["requestMethods"] = cond["requestMethods"]
    if "excludedRequestMethods" in cond:
        clean_cond["excludedRequestMethods"] = cond["excludedRequestMethods"]

    # MV3 mandatory rule: allowAllRequests MUST restrict resourceTypes to main_frame/sub_frame
    if atype == "allowAllRequests":
        allowed_ft = [r for r in clean_cond.get("resourceTypes", ["main_frame", "sub_frame"]) if r in ("main_frame", "sub_frame")]
        if not allowed_ft:
            allowed_ft = ["main_frame", "sub_frame"]
        clean_cond["resourceTypes"] = allowed_ft
        clean_cond.pop("excludedResourceTypes", None)

    if not clean_cond:
        return None

    # Convert pure `||domain.tld^` urlFilter (when no requestDomains yet) into requestDomains for folding!
    if (
        "urlFilter" in clean_cond
        and "requestDomains" not in clean_cond
        and "excludedRequestDomains" not in clean_cond
    ):
        m = PURE_URLFILTER_DOM_RE.match(clean_cond["urlFilter"])
        if m:
            dom = m.group(1).lower().rstrip(".")
            if DOMAIN_RE.match(dom):
                del clean_cond["urlFilter"]
                clean_cond.pop("isUrlFilterCaseSensitive", None)
                clean_cond["requestDomains"] = [dom]

    prio = max(int(rule.get("priority", 1) or 1), 1)
    return {"action": clean_action, "condition": clean_cond, "priority": prio}


def load_rules_json(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def merge_and_fold_ruleset(
    name: str,
    sources: list[tuple[str, Path]],
    max_rules: int,
    max_regex: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Merge multiple uBO + AdGuard DNR JSON sources using uBO-style domain-folding:
    - Any rule with `requestDomains` and NO `urlFilter`/`regexFilter` is folded into
      a single mega-rule per identical `(action, priority, domainType, resourceTypes,
      excludedResourceTypes, initiatorDomains, excludedInitiatorDomains, excludedRequestDomains)`!
    - All other rules are deduplicated by canonical JSON signature!
    - Respects `max_rules` and `max_regex` cleanly (prioritizing domain-folded mega-rules,
      allow/redirect rules, Korean/core rules, then remaining urlFilter rules).
    """
    raw_total = 0
    valid_total = 0
    folded_buckets: dict[str, tuple[dict[str, Any], set[str]]] = {}
    other_rules: list[tuple[int, dict[str, Any]]] = []  # (tier, rule)
    seen_other: set[str] = set()
    regex_used = 0
    total_unique_folded_domains: set[str] = set()

    for src_tag, path in sources:
        arr = load_rules_json(path)
        raw_total += len(arr)
        is_ubo = src_tag.startswith("ubo:")
        for raw_r in arr:
            nr = normalize_rule(raw_r, allow_regex=(regex_used < max_regex))
            if nr is None:
                continue
            valid_total += 1
            cond = nr["condition"]
            act = nr["action"]
            prio = nr["priority"]

            # Foldable pure requestDomains rule (NO urlFilter / regexFilter)
            if "requestDomains" in cond and "urlFilter" not in cond and "regexFilter" not in cond:
                # Normalize priority for pure block rules so uBO (prio=1/10) and AdGuard (prio=1/2) fold together cleanly!
                norm_prio = 1 if act["type"] == "block" else prio
                rest_cond = {k: v for k, v in cond.items() if k != "requestDomains"}
                bucket_key = json.dumps(
                    {"a": act, "p": norm_prio, "c": rest_cond},
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if bucket_key not in folded_buckets:
                    folded_buckets[bucket_key] = (
                        {"action": act, "condition": rest_cond, "priority": norm_prio},
                        set(),
                    )
                doms = cond["requestDomains"]
                folded_buckets[bucket_key][1].update(doms)
                if act["type"] == "block":
                    total_unique_folded_domains.update(doms)
                continue

            if "regexFilter" in cond:
                if regex_used >= max_regex:
                    continue
                sig = json.dumps(nr, sort_keys=True, separators=(",", ":"))
                if sig in seen_other:
                    continue
                seen_other.add(sig)
                regex_used += 1
                other_rules.append((2 if is_ubo else 4, nr))
                continue

            sig = json.dumps(nr, sort_keys=True, separators=(",", ":"))
            if sig in seen_other:
                continue
            seen_other.add(sig)
            # Prioritize: 0=allow/redirect/modifyHeaders, 1=uBO block, 3=AdGuard block
            if act["type"] in ("allow", "allowAllRequests", "redirect", "modifyHeaders"):
                tier = 0 if is_ubo else 1
            else:
                tier = 2 if is_ubo else 3
            other_rules.append((tier, nr))

    # Materialize folded mega-rules (largest domain sets first so maximum domains fit!)
    folded_materialized: list[tuple[int, dict[str, Any]]] = []
    for base, dom_set in folded_buckets.values():
        dom_list = sorted(dom_set)
        # Split giant domain arrays only if > 50,000 entries to stay memory-friendly
        chunk_sz = 40_000
        for i in range(0, len(dom_list), chunk_sz):
            sub = dom_list[i : i + chunk_sz]
            rule_obj = {
                "action": base["action"],
                "condition": {**base["condition"], "requestDomains": sub},
                "priority": base["priority"],
            }
            folded_materialized.append((len(sub), rule_obj))
    folded_materialized.sort(key=lambda x: x[0], reverse=True)

    # Sort other rules by priority tier
    other_rules.sort(key=lambda x: x[0])

    # Assemble final rules strictly <= max_rules
    # Always keep top folded rules first (high domain count), then allow/redirect, then remaining
    final_list: list[dict[str, Any]] = []
    large_folded = [r for sz, r in folded_materialized if sz >= 3]
    small_folded = [r for sz, r in folded_materialized if sz < 3]

    # Budget allocation: all large_folded first, then tier 0/1/2/3 + small_folded
    candidates = large_folded + [r for t, r in other_rules if t <= 1] + small_folded + [r for t, r in other_rules if t >= 2]
    final_list = candidates[:max_rules]

    # Assign clean sequential 1-based IDs
    final_regex = 0
    final_domains_blocked = set()
    for idx, r in enumerate(final_list, start=1):
        r["id"] = idx
        if "regexFilter" in r["condition"]:
            final_regex += 1
        if r["action"]["type"] == "block":
            for d in r["condition"].get("requestDomains", []):
                final_domains_blocked.add(d)

    stats = {
        "ruleset": name,
        "raw_input_rules": raw_total,
        "valid_input_rules": valid_total,
        "compiled_dnr_rules": len(final_list),
        "regex_rules": final_regex,
        "unique_folded_block_domains": len(final_domains_blocked),
        "compression_ratio": round(raw_total / max(len(final_list), 1), 2),
        "sources": [s[0] for s in sources],
    }
    return final_list, stats


def write_png_icon(path: Path, size: int) -> None:
    """Generate a crisp, zero-dependency custom emerald-cyan shield PNG icon."""
    width = height = size
    rows = []
    cx = (size - 1) / 2.0
    for y in range(height):
        row = bytearray([0])  # filter type 0
        ny = y / max(height - 1, 1)
        for x in range(width):
            nx = (x - cx) / max(size / 2.0, 1)
            # Shield silhouette math
            if ny < 0.14:
                half_w = 0.0
            elif ny < 0.56:
                half_w = 0.78
            else:
                t = (ny - 0.56) / 0.36
                half_w = max(0.0, 0.78 * (1.0 - t * t))
            inside = abs(nx) <= half_w and 0.12 <= ny <= 0.92
            if not inside:
                row.extend((0, 0, 0, 0))
            else:
                border = abs(nx) > max(0.0, half_w - 0.11) or ny < 0.20 or (ny > 0.84 and abs(nx) > half_w - 0.14)
                # Stylized '0' / lightning check inside shield
                in_ring = 0.18 <= ((nx * 1.15) ** 2 + ((ny - 0.48) * 1.35) ** 2) ** 0.5 <= 0.34
                if border:
                    row.extend((16, 232, 184, 255))     # bright aqua-emerald rim
                elif in_ring:
                    row.extend((240, 253, 250, 255))    # crisp white-mint '0' (Zero-Telemetry!)
                else:
                    # Deep navy-teal gradient
                    g = int(38 + (1.0 - ny) * 35)
                    b = int(68 + (1.0 - ny) * 58)
                    row.extend((11, g, b, 255))
        rows.append(bytes(row))

    raw = b"".join(rows)

    def chunk(ctype: bytes, data: bytes) -> bytes:
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def build_cosmetic_bundle() -> dict[str, Any]:
    """
    Build a high-precision, zero-lag local Cosmetic + AdGuard ExtendedCSS bundle
    combining uBO generic/specific patterns + AdGuard ExtendedCSS (:has-text, :upward,
    :matches-css, :remove) for Global, YouTube, and Korean portals (Naver, Daum,
    Namuwiki, DCInside, Tistory, Ruliweb, Inven, Coupang).
    """
    return {
        "version": "1.1.0",
        "genericHide": [
            "ins.adsbygoogle",
            "iframe[src*='doubleclick.net']",
            "iframe[src*='googlesyndication.com']",
            "iframe[src*='adservice.google.']",
            "iframe[src*='tpc.googlesyndication.com']",
            "iframe[src*='adfit.kakao.com']",
            "iframe[src*='ads-partners.coupang.com']",
            "iframe[src*='ads.naver.com']",
            "iframe[id^='google_ads_iframe']",
            "div[id^='div-gpt-ad']",
            "div[id^='google_ads_iframe']",
            "ins.kakao_ad_area",
            ".kakao_ad_area",
            ".adsbygoogle",
            "[data-ad-slot]",
            "[data-ad-client]",
            "amp-ad",
            "amp-embed[type='taboola']",
            "#taboola-below-article-thumbnails",
            ".OUTBRAIN",
            ".trc_related_container",
            ".mgbox",
            "a[href^='https://link.coupang.com/']",
            "a[href^='https://coupa.ng/']",
        ],
        "siteHide": {
            "youtube.com": [
                "ytd-ad-slot-renderer",
                "ytd-in-feed-ad-layout-renderer",
                "ytd-banner-promo-renderer",
                "ytd-promoted-sparkles-web-renderer",
                "ytd-promoted-video-renderer",
                "ytd-display-ad-renderer",
                "ytd-companion-slot-renderer",
                "ytd-action-companion-ad-renderer",
                "ytd-player-legacy-desktop-watch-ads-renderer",
                "ytd-enforcement-message-view-model",
                "#masthead-ad",
                "#player-ads",
                "#offer-module",
                ".ytp-ad-overlay-container",
                ".ytp-ad-text-overlay",
                ".ytp-ad-module",
                "tp-yt-paper-dialog:has(ytd-enforcement-message-view-model)",
                "ytd-rich-item-renderer:has(ytd-ad-slot-renderer)",
            ],
            "naver.com": [
                "#ad_timeboard",
                "#veta_top",
                "#veta_branding",
                "#right_ad",
                ".ad_area",
                ".sp_nclick_ad",
                "[data-da-area]",
                "div[id^='glad_']",
                "iframe[src*='siape.veta.naver.com']",
                "iframe[src*='nv.veta.naver.com']",
                ".power_link_area",
                "#power_link_body",
                ".ad_section",
            ],
            "daum.net": [
                ".ad_box",
                ".ad_wrap",
                ".box_ad",
                "ins.kakao_ad_area",
                "div[id^='adfit_']",
                "iframe[src*='ad.daum.net']",
            ],
            "namu.wiki": [
                "div[class*='ad-container']",
                "ins.adsbygoogle",
                "iframe[src*='ads']",
                ".powerlink",
            ],
            "dcinside.com": [
                ".ad_bottom_list",
                ".right_banner",
                ".left_wing_banner",
                "#ad_top",
                "iframe[src*='ad.dcinside.com']",
                "iframe[src*='realclick.co.kr']",
                "iframe[src*='mobon.net']",
                ".banner_box",
            ],
            "ruliweb.com": [
                ".ad_wrapper",
                "#right_ad",
                "#top_ad",
                "ins.adsbygoogle",
            ],
            "inven.co.kr": [
                ".ad_area",
                "#adSky",
                "#adTop",
                "iframe[src*='invencdn'][src*='ad']",
            ],
            "tistory.com": [
                ".revenue_unit_wrap",
                "ins.adsbygoogle",
                "ins.kakao_ad_area",
                ".kakao_ad_area",
            ],
        },
        # AdGuard-style ExtendedCSS rules (:has-text, :upward, :matches-css, :remove)
        "extendedCss": {
            "*": [
                {"selector": "div, section, aside", "hasText": "^(Sponsored|Advertisement|AD|광고|스폰서|파워링크)$", "upward": 1, "action": "hide", "maxTextLen": 32},
                {"selector": "a[href*='coupa.ng'], a[href*='link.coupang.com']", "upward": 1, "action": "hide", "maxTextLen": 280},
            ],
            "youtube.com": [
                {"selector": "ytd-rich-item-renderer", "hasText": "Sponsored|광고|스폰서", "action": "remove", "requireDescendant": "ytd-ad-slot-renderer, .badge-style-type-ad, [aria-label='Sponsored']"},
                {"selector": "tp-yt-paper-dialog", "hasText": "Ad blockers violate|광고 차단기|YouTube 이용약관", "action": "remove"},
            ],
            "naver.com": [
                {"selector": "li, section, div", "hasText": "^파워링크$", "upward": 2, "action": "hide", "maxTextLen": 800},
                {"selector": "span, em, a", "hasText": "^AD$|^광고$", "upward": 2, "action": "hide", "maxTextLen": 450},
            ],
            "dcinside.com": [
                {"selector": "div, iframe", "matchesCss": {"position": "fixed", "z-index": "9999"}, "hasText": "광고|AD|쿠팡", "action": "remove", "maxTextLen": 180},
            ],
            "namu.wiki": [
                {"selector": "div", "hasText": "^파워링크$|^광고$", "upward": 1, "action": "hide", "maxTextLen": 240},
            ],
        },
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="uGuard Zero offline MV3 DNR ruleset merger & domain-folding compiler"
    )
    parser.add_argument("--out-dir", default=None, help="Output extension root (default: repo root)")
    parser.add_argument("--ubo-dir", default=None, help="Local uBlock Origin Lite extension version dir")
    parser.add_argument("--adg-dir", default=None, help="Local AdGuard Browser Extension version dir")
    args = parser.parse_args(argv)

    out_root = Path(args.out_dir or os.environ.get("UGUARD_OUT_DIR") or DEFAULT_OUT_ROOT).expanduser().resolve()
    ubo_dir = _discover_extension_dir(UBO_EXT_ID, "UGUARD_UBO_DIR", args.ubo_dir)
    adg_dir = _discover_extension_dir(ADG_EXT_ID, "UGUARD_ADG_DIR", args.adg_dir)

    if not ubo_dir.is_dir() and not adg_dir.is_dir():
        raise SystemExit(
            "Neither uBlock Origin Lite nor AdGuard local extension directory was found. "
            "Pass --ubo-dir and/or --adg-dir (or set UGUARD_UBO_DIR / UGUARD_ADG_DIR)."
        )

    (out_root / "rulesets").mkdir(parents=True, exist_ok=True)
    (out_root / "data").mkdir(parents=True, exist_ok=True)
    (out_root / "web_accessible_resources").mkdir(parents=True, exist_ok=True)
    (out_root / "icons").mkdir(parents=True, exist_ok=True)

    # 1. Write clean zero-network redirect surrogates
    for fname, data in LOCAL_SURROGATES.items():
        (out_root / "web_accessible_resources" / fname).write_bytes(data)

    # 2. Generate PNG shield icons
    for sz in (16, 32, 48, 128):
        write_png_icon(out_root / "icons" / f"icon{sz}.png", sz)

    # 3. Compile 5 unified, domain-folded MV3 DNR rulesets strictly within Chrome's 30,000 guaranteed quota!
    # Total budget across all 5 rulesets = 28,800 rules (< 30,000 GUARANTEED_MINIMUM_STATIC_RULES!)
    # Total regex budget = 250 (< 1,000 MAX_NUMBER_OF_REGEX_RULES!)
    plan = [
        (
            "core-ads",
            [
                ("ubo:ublock-filters", ubo_dir / "rulesets/main/ublock-filters.json"),
                ("ubo:easylist", ubo_dir / "rulesets/main/easylist.json"),
                ("ubo:adguard-mobile", ubo_dir / "rulesets/main/adguard-mobile.json"),
                ("adg:base", adg_dir / "filters/declarative/ruleset_2/ruleset_2.json"),
                ("adg:mobile", adg_dir / "filters/declarative/ruleset_11/ruleset_11.json"),
            ],
            10_500,
            100,
        ),
        (
            "korean-ads",
            [
                ("ubo:kor-1", ubo_dir / "rulesets/main/kor-1.json"),
                ("adg:korean-classic", adg_dir / "filters/declarative/ruleset_227/ruleset_227.json"),
            ],
            2_600,
            80,
        ),
        (
            "privacy-stealth",
            [
                ("ubo:easyprivacy", ubo_dir / "rulesets/main/easyprivacy.json"),
                ("ubo:adguard-spyware-url", ubo_dir / "rulesets/main/adguard-spyware-url.json"),
                ("adg:tracking", adg_dir / "filters/declarative/ruleset_3/ruleset_3.json"),
            ],
            10_000,
            30,
        ),
        (
            "annoyances",
            [
                ("ubo:annoyances-cookies", ubo_dir / "rulesets/main/annoyances-cookies.json"),
                ("ubo:annoyances-overlays", ubo_dir / "rulesets/main/annoyances-overlays.json"),
                ("ubo:annoyances-social", ubo_dir / "rulesets/main/annoyances-social.json"),
                ("ubo:annoyances-widgets", ubo_dir / "rulesets/main/annoyances-widgets.json"),
                ("ubo:annoyances-others", ubo_dir / "rulesets/main/annoyances-others.json"),
                ("adg:cookies", adg_dir / "filters/declarative/ruleset_18/ruleset_18.json"),
                ("adg:popups", adg_dir / "filters/declarative/ruleset_19/ruleset_19.json"),
                ("adg:social", adg_dir / "filters/declarative/ruleset_4/ruleset_4.json"),
                ("adg:widgets", adg_dir / "filters/declarative/ruleset_22/ruleset_22.json"),
                ("adg:other-annoyances", adg_dir / "filters/declarative/ruleset_21/ruleset_21.json"),
            ],
            4_200,
            20,
        ),
        (
            "security-local",
            [
                ("ubo:pgl", ubo_dir / "rulesets/main/pgl.json"),
                ("ubo:ublock-badware", ubo_dir / "rulesets/main/ublock-badware.json"),
                ("ubo:urlhaus-full", ubo_dir / "rulesets/main/urlhaus-full.json"),
                ("adg:phishing", adg_dir / "filters/declarative/ruleset_255/ruleset_255.json"),
                ("adg:malware", adg_dir / "filters/declarative/ruleset_208/ruleset_208.json"),
            ],
            1_500,
            20,
        ),
    ]

    all_stats = []
    tot_raw = tot_compiled = tot_regex = 0
    grand_domains: set[str] = set()

    for name, sources, max_rules, max_regex in plan:
        rules, st = merge_and_fold_ruleset(name, sources, max_rules, max_regex)
        if name == "korean-ads":
            # Guaranteed Korean ad-network & portal ad-subdomain block rule
            kr_extra = [
                "ad.dcinside.com", "addc.dcinside.com", "ad.naver.com", "siape.veta.naver.com",
                "nv.veta.naver.com", "ads-partners.coupang.com", "realclick.co.kr",
                "mobon.net", "mediacategory.com", "dable.io", "adfit.kakao.com",
                "display.ad.daum.net", "t1.daumcdn.net", "wcs.naver.net", "log.tiara.kakao.com",
            ]
            # Never block t1.daumcdn.net root (breaks Kakao images); only block /kas/ via urlFilter!
            kr_doms = [d for d in kr_extra if d != "t1.daumcdn.net"]
            next_id = len(rules) + 1
            rules.append({
                "id": next_id,
                "priority": 10,
                "action": {"type": "block"},
                "condition": {"requestDomains": sorted(kr_doms)},
            })
            rules.append({
                "id": next_id + 1,
                "priority": 10,
                "action": {"type": "block"},
                "condition": {"urlFilter": "||t1.daumcdn.net/kas/"},
            })
            st["compiled_dnr_rules"] = len(rules)
        out_p = out_root / "rulesets" / f"{name}.json"
        lines = ["["]
        for i, r in enumerate(rules):
            comma = "," if i + 1 < len(rules) else ""
            c = r.get("condition", {})
            if "requestDomains" in c and len(c["requestDomains"]) > 1:
                rc = {k: v for k, v in c.items() if k != "requestDomains"}
                base_j = json.dumps(
                    {"id": r["id"], "priority": r["priority"], "action": r["action"], "condition": rc},
                    ensure_ascii=True,
                    separators=(",", ":"),
                )
                dom_lines = ",\n".join(json.dumps(d, ensure_ascii=True) for d in c["requestDomains"])
                obj = base_j[:-2] + (',"requestDomains":[\n' if rc else '"requestDomains":[\n') + dom_lines + "\n]}}" + comma
                lines.append(obj)
            else:
                lines.append(json.dumps(r, ensure_ascii=True, separators=(",", ":")) + comma)
        lines.append("]\n")
        out_p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
        st["file_kb"] = round(out_p.stat().st_size / 1024.0, 1)
        all_stats.append(st)
        tot_raw += st["raw_input_rules"]
        tot_compiled += st["compiled_dnr_rules"]
        tot_regex += st["regex_rules"]
        for r in rules:
            if r["action"]["type"] == "block":
                grand_domains.update(r["condition"].get("requestDomains", []))
        print(
            f"[BUILT] {name:16s} | raw={st['raw_input_rules']:6d} -> dnr={st['compiled_dnr_rules']:5d} "
            f"(regex={st['regex_rules']:3d}, folded_domains={st['unique_folded_block_domains']:6d}, {st['file_kb']:6.1f} KB)"
        )

    # 4. Write cosmetic + ExtendedCSS bundle
    cosmetic = build_cosmetic_bundle()
    (out_root / "data" / "cosmetic-bundle.json").write_text(
        json.dumps(cosmetic, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    summary = {
        "engine": "uGuard Zero v1.1.0 (Zero-Telemetry Local MV3 AdBlocker Engine)",
        "total_raw_input_rules": tot_raw,
        "total_compiled_dnr_rules": tot_compiled,
        "total_regex_rules": tot_regex,
        "total_unique_folded_blocked_domains": len(grand_domains),
        "chrome_mv3_guaranteed_quota": 30_000,
        "within_guaranteed_quota": tot_compiled <= 30_000,
        "outbound_network_endpoints": 0,
        "rulesets": all_stats,
    }
    (out_root / "rulesets" / "manifest-stats.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print("\n=== MERGED BUILD SUMMARY ===")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
