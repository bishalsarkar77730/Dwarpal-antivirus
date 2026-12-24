# Third-party data used by Dwarpal

Dwarpal downloads public threat lists to the user's PC. It never uploads anything about the user, the PC or its files. This page lists every data source Dwarpal can download, its license, and whether that license allows use in a commercial product.

Checked on 2026-12-23. Licenses change; check them again before each release.

## Summary

| Source | Used for | Default | License | Commercial use |
|---|---|---|---|---|
| MalwareBazaar (abuse.ch) | Malware SHA-256 hashes | On, but needs an Auth-Key | CC0 1.0 | Yes |
| ThreatFox hashes (abuse.ch) | Malware SHA-256 hashes | On, but needs an Auth-Key | CC0 1.0 | Check with abuse.ch |
| URLhaus recent payloads (abuse.ch) | Warning-only SHA-256 hashes | On, but needs an Auth-Key | CC0 1.0 | Check with abuse.ch |
| VirusShare hash lists | Warning-only MD5 hashes | Off; the user downloads them | No license stated | Ask VirusShare |
| YARA Forge "core" pack (YARAHQ) | YARA rules | On | Per rule; see below | Only the rules Dwarpal keeps |
| urlhaus-filter (malware-filter) | Web Shield, malware sites | On | CC0 1.0 and MIT; URLhaus data CC0 | Yes |
| phishing-filter (malware-filter) | Web Shield, phishing sites | On | CC BY-SA 4.0; includes OpenPhish data | **Needs the owner's attention** |
| ThreatFox host file (abuse.ch) | Web Shield | Not added | CC0 1.0 | Yes, but now needs an Auth-Key |
| malicious_extension_sentry (toborrm9) | Browser extension blocklist | See extensions module | CC BY 4.0 (data), MIT (code) | Yes, with attribution |
| Microsoft vsmarketplace RemovedPackages.md | VS Code extension blocklist | See extensions module | MIT | Yes |
| OSV.dev API | DevGuard package vulnerability lookups | Off (`dev.osv_lookup`) | Per advisory source, mostly CC BY 4.0 | Yes, with attribution |
| Pwned Passwords range API (Have I Been Pwned) | Leaked password check | Off until the user agrees | No licence or attribution required for this API | Yes |

Pwned Passwords is a lookup, not a download. For each check the user starts, Dwarpal sends the first 5 characters of the password's SHA-1 fingerprint and compares the answer on the PC. The password, the full fingerprint and the result are not sent or saved.

## MalwareBazaar

- Publisher: abuse.ch, https://bazaar.abuse.ch/
- License: CC0 1.0. abuse.ch data may be used without restriction, including commercially.
- URLs, set in `detection.hash_full_url` and `detection.hash_recent_url`:
  - `https://mb-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip`: full dump, downloaded on the first update and then every `detection.full_refresh_days` (default 30).
  - `https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv`: recent additions, downloaded every `detection.update_hours` (default 24).
- **Auth-Key required.** Since 21 October 2026, abuse.ch serves exports only with a free Auth-Key from https://auth.abuse.ch/. The old keyless URLs (`https://bazaar.abuse.ch/export/...`) now return `410 Gone`. Dwarpal reads the key from `detection.abuse_ch_auth_key` (set it with `dwarpal db auth-key <KEY>`). Without a key, the hash feed is skipped and everything else still works.
- Owner action: abuse.ch issues Auth-Keys to people, not products. Shipping one shared key inside Dwarpal could break their terms and would let every install be rate-limited together. There are two options:
  1. Each user enters their own free key. This is what is built now.
  2. The company downloads the export with its own key and republishes the hash list on its own server (CC0 allows this). It then adds that URL to `detection.extra_hash_feeds`, which needs no key. This is the better long-term route.
- The Auth-Key is sent only to abuse.ch, as part of the download URL. It is never written to logs or status output.
- Before the full dump is first downloaded, the exact export file names (`full.csv.zip`, `recent.csv`) should be checked with a real key. They follow the pattern abuse.ch documents for ThreatFox. If they differ, only the two config strings need to change.

## ThreatFox and URLhaus

- `https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip` (`detection.threatfox_url`). SHA-256 entries with a confidence of 75 or more count as malware; the rest only warn.
- `https://urlhaus-api.abuse.ch/v1/payloads/recent/` (`detection.urlhaus_url`). Up to 1000 files from the past 3 days. The key is sent in the `Auth-Key` header, and redirects are not followed. URLhaus lists files that are not always malicious, so a match only warns.
- Set either URL to an empty string to switch that source off.

## VirusShare

- Publisher: VirusShare, https://virusshare.com/hashes
- Its rules don't allow bots or scripts to download from the site, so Dwarpal must never fetch these lists itself. The user saves them in a browser and imports them.
- The lists are not shipped with Dwarpal or shared further. The collection also contains harmless files, so a match only warns.
- MantaRay Forensics, https://sourceforge.net/projects/mantarayforensics/, republishes the lists as zip files without duplicates and without many known harmless files. Its release log gives no license. The user downloads these zips too; Dwarpal only reads them.

## YARA Forge core pack

- Publisher: YARA Forge (YARAHQ), https://github.com/YARAHQ/yara-forge
- URL: `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip` (`detection.yara_url`)
- The YARA Forge tool is GPL-3.0. The rule package is a collection of rules from many repositories, and each rule keeps its original license. YARA Forge writes that license into the package for every repository. Dwarpal reads that license block and keeps a rule only if:
  - the repository license is MIT, BSD, Apache 2.0, the ESET BSD-style license, or the Detection Rule License (DRL) 1.1;
  - the license text contains none of: "no license set", non-commercial or NC terms, GPL, AGPL, LGPL, Commons Clause, Elastic License or Business Source License;
  - the rule's own `license_url` is not `N/A`.

  Everything else is dropped before compiling. Rules are not modified.
- Owner action: confirm with counsel that pulling individually licensed rules out of a package built by a GPL-3.0 tool is fine. This is the general view, since GPL covers the tool and not the rules it collects. If in doubt, Dwarpal can download the same rules directly from the source repositories below.

### Repositories in release 20261220

| Repository | License | Rules | Kept |
|---|---|---|---|
| Neo23x0/signature-base | DRL 1.1 | 1050 | Yes |
| SEKOIA-IO/Community | DRL 1.1 | 700 | Yes |
| ditekshen/detection | BSD 2-Clause | 602 | Yes |
| volexity/threat-intel | BSD 2-Clause | 144 | Yes |
| mandiant/red_team_tool_countermeasures | BSD 2-Clause | 143 | Yes |
| chronicle/GCTI | Apache 2.0 | 89 | Yes |
| eset/malware-ioc | BSD 2-Clause style (ESET) | 56 | Yes |
| advanced-threat-research/Yara-Rules (Trellix ARC) | Apache 2.0 | 50 | Yes |
| WithSecureLabs/iocs | BSD 2-Clause | 24 | Yes |
| elceef/yara-rulz | MIT | 16 | Yes |
| cod3nym/detection-rules | DRL 1.1 | 7 | Yes |
| telekom-security/malware_analysis | MIT | 6 | Yes |
| dr4k0nia/yara-rules | DRL 1.1 | 4 | Yes |
| synacktiv/synacktiv-rules | DRL 1.1 | 3 | Yes |
| malpedia/signator-rules | No license in repo (Malpedia publishes its own content under non-commercial terms) | 1621 | **No** |
| kevoreilly/CAPEv2 | GPL-3.0 | 122 | **No** |
| craiu/yararules | GPL-3.0 | 7 | **No** |
| StrangerealIntel/DailyIOC (Arkbird SOLG) | No license | 123 | **No** |
| RussianPanda95/Yara-Rules | No license | 102 | **No** |
| HarfangLab/iocs | No license | 38 | **No** |
| embee-research/Yara-detection-rules | No license | 34 | **No** |
| SIFalcon/Detection (SecuInfra) | No license | 33 | **No** |
| avast/ioc | No license | 30 | **No** |
| sbousseaden/YaraHunts | No license | 17 | **No** |
| fboldewin/YARA-rules (R3c0nst) | No license | 15 | **No** |
| mikesxrs/Open-Source-YARA-rules (BlackBerry, Cluster25, NCSC, CadoSecurity, Check Point, Microsoft) | No license | 49 | **No** |
| delivr-to/detections | No license | 2 | **No** |
| matthieugras/artifact-drop | No license | 1 | **No** |

In total, 2,894 of 5,088 rules are kept, from 14 of 33 repositories. The list is rebuilt from the license blocks at every update, and `dwarpal db status --json` shows the current list (`yara_repos`).

### DRL 1.1 attribution

The Detection Rule License requires that "messages based on matches with the Rules must retain ... identification of the author(s)". When a YARA rule fires, Dwarpal names the threat `YARA.<rule name> (rule by <author>)`, taking the author from the rule's `author` field. This name appears in alerts, quarantine records and notifications. Keep the author in any UI that shows the threat name.

### Rules disabled after false-positive testing

None so far. On 2026-12-23 the 2,894 kept rules (release 2026-12-20) were run read-only over every file of 32 MB or less in `C:\Windows\System32` and `C:\Program Files` on a Windows 11 developer and gaming PC with common office, developer and gaming software installed. The scan covered 118,063 files (23.4 GB) and no rule fired. A full `dwarpal scan C:\Windows\System32` with the database loaded also found 0 malicious files.

Disabled rule names go in `yara::DISABLED` in `src/detection/yara.rs` for everyone, or in `detection.yara_disabled_rules` for one user. Either way they take effect the next time the rules are loaded; no new download is needed.

## Web Shield feeds

### urlhaus-filter

- URL: `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt`
- License: CC0 1.0 and MIT (https://gitlab.com/malware-filter/urlhaus-filter#license). It is built from URLhaus (abuse.ch, CC0). Tranco (MIT), Umbrella and Cloudflare Radar popularity lists are used only to remove popular domains.
- Commercial use: yes. The maintainer still downloads URLhaus with their own key, so this feed works without an Auth-Key.

### phishing-filter

- URL: `https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt`
- License: the filter lists are CC BY-SA 4.0. Sources are OpenPhish, IPThreat (CC BY-SA 4.0) and PhishTank. PhishTank's FAQ says commercial use is OK.
- **Owner attention needed.** OpenPhish's terms (https://openphish.com/terms.html) say the free data may not be used "for any commercial purposes, including ... detection, ... customer protection" without written consent. This list includes OpenPhish data, so shipping it as a default in a commercial product is a risk. CC BY-SA 4.0 also requires attribution and share-alike for redistributed copies. Options:
  1. Get written consent from OpenPhish.
  2. Replace this feed with a phishing list that has no OpenPhish data.
  3. Make it opt-in for personal use.

  The default has not been changed. That decision is for the owner.

### ThreatFox host file (not added)

- abuse.ch's ThreatFox host file is CC0. The keyless URL `https://threatfox.abuse.ch/downloads/hostfile/` now returns `410 Gone`, and the new export needs an Auth-Key: `https://threatfox-api.abuse.ch/v2/files/exports/<KEY>/...`. Web Shield's downloader cannot fill in a key, so the feed was not added to the defaults. Once a company-hosted mirror or key handling exists, it can be added to `web.feeds`.

## Other downloads

- **malicious_extension_sentry** (`https://raw.githubusercontent.com/toborrm9/malicious_extension_sentry/main/malicious_extensions_detailed.csv`): data is CC BY 4.0 from 17 October 2026, and MIT before that. Commercial use is allowed. Credit "toborrm9 / malicious_extension_sentry, CC BY 4.0" in the app's About screen.
- **Microsoft vsmarketplace RemovedPackages.md** (`https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md`): MIT.
- **OSV.dev** (`https://api.osv.dev/v1/querybatch`): off by default. When switched on, DevGuard sends package names and versions, but no file contents or user data, to Google's OSV service. Advisory data is mostly CC BY 4.0, with attribution to each advisory database.
- **DNS providers** (AdGuard, Cloudflare, Google, Quad9, OpenDNS): these are services the user chooses, not downloaded data.

## Built-in seed lists

These lists ship inside `dwarpal.exe`. `scripts/build-seed-lists.py` regenerates them.

| File | Source | License | Notes |
|---|---|---|---|
| `src/protection/extensions/chrome-seed.tsv.gz` | malicious_extension_sentry (toborrm9) | CC BY 4.0 | Modified: filtered to the 2,000 newest malware, spyware, adware, search-hijacking and bundling entries, and reformatted as TSV. |
| `src/protection/extensions/vscode-seed.tsv.gz` | Microsoft vsmarketplace RemovedPackages.md | MIT | Modified: only the Malware, Untrustworthy, Impersonation and typo-squatting categories are kept. |
| `src/devguard/typosquat/npm.txt.gz` | `npm-high-impact` by wooorm, v1.14.0, `top-download` | MIT | Top 10,000 names. |
| `src/devguard/typosquat/pypi.txt.gz` | hugovk/top-pypi-packages, from public PyPI download statistics | **No license file in the repo** | Only package names and their ranking are used. If this becomes a concern, rebuild the list from the public PyPI download dataset. |
| `src/devguard/typosquat/crates.txt.gz` | crates.io public API, top 1,000 crates by downloads | crates.io data, public | Fetched at one request per second. |

## Current use

Dwarpal is currently a personal, non-commercial project. The commercial-use warnings above, for OpenPhish data, the PyPI list and the MalwareBazaar key, matter only if that changes.
