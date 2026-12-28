# NOTICE & Open-Source Attribution (GPL-3.0)

`uGuard Zero` is released under the **GNU General Public License v3.0 (GPL-3.0)** in full compliance with upstream open-source licenses.

## Upstream Projects & Merged Capabilities

1. **uBlock Origin / uBlock Origin Lite** — Copyright (C) Raymond Hill (`gorhill/uBlock`, GPL-3.0)
   - Architectural inspiration: MV3 `requestDomains` domain-folding compression, per-site dynamic filtering matrix, element zapper/picker workflow, local redirect shims, and zero-telemetry design.
   - Local compiled filter inputs: `ublock-filters`, `easylist`, `easyprivacy`, `pgl`, `ublock-badware`, `urlhaus-full`, `kor-1`, `adguard-spyware-url`, `adguard-mobile`, `annoyances-*`.

2. **AdGuard Browser Extension** — Copyright (C) Adguard Software Ltd (`AdguardTeam/AdguardBrowserExtension`, GPL-3.0)
   - Architectural inspiration: ExtendedCSS surgical cosmetic filtering (`:has-text`, `:upward`, `:matches-css`, `:remove`), Stealth Mode (`sendBeacon` & `<a ping>` neutralization, URL tracking parameter stripping).
   - Local compiled filter inputs (metadata chunks & all cloud/telemetry endpoints completely stripped): `AdGuard Base`, `AdGuard Mobile`, `AdGuard Tracking Protection`, `filterslist-KO Classic`, `AdGuard Cookie/Popup/Social/Widgets/Other Annoyances`, `Phishing URL Blocklist`, `Online Malicious URL Blocklist`.

## Removed External Server Channels (Compared to AdGuard 5.6.4.24)

All outbound server endpoints identified during static audit were completely omitted from `uGuard Zero`:
- `https://api.agrd-tm.com/api/v1/event` & `/api/v1/session_start` (telemetry events & synthetic ID)
- `https://sb.adtidy.org/safebrowsing-lookup-short-hash.html` (cloud SafeBrowsing hash lookups — replaced by 100% local `security-local.json` ruleset)
- `https://chrome.adtidy.org/api/v1/{store}/check_update` (backend update checker)
- `https://filters.adtidy.org/extension` & `sendHitStats` (filter hit statistics POST)
- `https://link.adtidy.org/forward.html` (`setUninstallURL`, thank-you & promo redirects)
- Persistent `CLIENT_ID_KEY` / `TELEMETRY_SYNTHETIC_ID_KEY` generation
