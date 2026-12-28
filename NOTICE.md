### NOTICE & Open-Source Attribution (GPL-3.0)

`uGuard Zero` is an independent open-source Manifest V3 browser extension released under the **GNU General Public License v3.0 (GPL-3.0)** (see [LICENSE](LICENSE)).

#### Trademark & Non-Affiliation Disclaimer

`uGuard Zero` is **not affiliated with, endorsed by, or sponsored by** uBlock Origin (Raymond Hill), Adguard Software Ltd., EasyList, List-KR, or any upstream filter list maintainer. All product names, logos, and trademarks belong to their respective owners and are cited solely for open-source attribution under their public licenses.

#### Upstream Open-Source Projects & Filter List Attributions

All compiled static declarativeNetRequest rulesets in `rulesets/*.json` are derived strictly from publicly available open-source filter projects using our clean-room offline compiler (`tools/build_merged_rulesets.py`):

| Upstream Project / Filter List | Copyright / Maintainer | License | Official Source |
| --- | --- | --- | --- |
| **uBlock Origin / uAssets** (`ublock-filters`, `ublock-badware`, `annoyances-*`) | Raymond Hill & contributors | GNU GPL-3.0 | https://github.com/gorhill/uBlock · https://github.com/uBlockOrigin/uAssets |
| **AdGuard Filters** (`Base`, `Mobile`, `Tracking Protection`, `Annoyances`, `Phishing`, `Malware`, `Korean`) | Adguard Software Ltd. & contributors | GNU GPL-3.0 | https://github.com/AdguardTeam/AdguardFilters · https://github.com/AdguardTeam/AdguardBrowserExtension |
| **EasyList & EasyPrivacy** | EasyList Authors | Dual GNU GPL-3.0 / CC-BY-SA 3.0 | https://easylist.to · https://github.com/easylist/easylist |
| **List-KR** (`kor-1`) | List-KR Contributors | CC-BY-4.0 / Open Filter List | https://github.com/List-KR/List-KR |
| **Peter Lowe's Ad and Tracking Server List** (`pgl`) | Peter Lowe (`pgl@yoyo.org`) | Publicly available blocklist (attribution preserved) | https://pgl.yoyo.org/adservers/ |
| **URLhaus Malicious URL List** (`urlhaus-full`) | abuse.ch | CC0 1.0 Public Domain | https://urlhaus.abuse.ch/ |
| **Phishing & Online Malicious URL Blocklists** | Open-source threat-intelligence contributors (integrated via AdGuard Filters) | GNU GPL-3.0 / Public Threat Feeds | https://github.com/AdguardTeam/FiltersRegistry |

#### Summary of Modifications & Offline-Only Design (GPL-3.0 §5(a))

- **Independent Runtime Implementation**: The extension runtime (`src/`, `web_accessible_resources/`, `data/cosmetic-bundle.json`, and `icons/`) is written independently for strict offline operation under Manifest V3 CSP `connect-src 'self'`.
- **Offline-Only Scope**: By design, `uGuard Zero` contains **zero outbound network requests**. Optional online services common in general-purpose extensions (such as automatic remote filter downloads, cloud reputation/SafeBrowsing lookups, usage statistics, or uninstall feedback pages) are intentionally omitted; all filtering runs locally against bundled rulesets.
- **Filter Compilation Hygiene**: During offline compilation (`tools/build_merged_rulesets.py`), rules are domain-folded to fit within Chrome's 30,000 guaranteed static MV3 rule quota, and phishing URL entries containing third-party bot/API token literals that trigger source-code secret scanners are skipped to keep public repositories clean.
