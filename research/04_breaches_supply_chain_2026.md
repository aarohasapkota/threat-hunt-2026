# 2026 Breaches and Supply-Chain Incidents (research as of 2026-12-04)

Method: web search plus page fetches of vendor, news and SEC-tracker pages. Facts come from secondary reporting unless the row says "primary". Anything marked **[UNVERIFIED]** is single-source, conflicting, or a figure I could not confirm. Gaps are deliberate: this is not exhaustive. Several search snippets were not opened in full, and some aggregator pages carry inconsistent dates. Before operational use, check IOCs against the original vendor reports (Wiz, StepSecurity, Socket, Aikido, JFrog, Microsoft, CERT-EU).

## 1. Company breach disclosures

### 1a. SEC 8-K Item 1.05 filings (2026)
Source: guptadeepak.com Item 1.05 tracker (25 rows for 2026 in the part read) plus SEC EDGAR links from search. A separate census cited 85 filings from 58 companies through 2026-11-18; I could not verify that figure. Several filers used Item 8.01 or 7.01 instead (Analog Devices, Popular, McKesson, Five Below); I have not listed those.

| Company | Filed / date | What happened | Root cause / access | Attacker | Impact |
|---|---|---|---|---|---|
| UFP Technologies | 2026-02-24 (detected ~Feb 14) | Suspicious activity on IT systems | Not stated | Not stated | No material impact reported |
| Trio-Tech International | 2026-03-20 (identified Mar 11) | Ransomware at Singapore subsidiary | Not stated | Not stated | Some files encrypted; initially judged not material |
| CareCloud | 2026-03-27 (Mar 16) | Network disruption hit 1 of 6 EHR environments, ~8h. TechCrunch later (Aug 19) put patient data theft at 3.7M+ | Not stated | Not stated | 8h outage, then data theft |
| Bitcoin Depot | 2026-04-08 (discovered Mar 23) | Unauthorized access to IT systems | Not stated | Not stated | Full impact undetermined |
| Stryker | 8-K/A 2026-04-09 (identified Mar 11) | Tens of thousands of devices remotely wiped; multi-day disruption | Reported (not confirmed by Stryker): compromised Intune/Global Admin account, Intune remote-wipe issued, no malware | Handala (Iran-linked, per US govt per TechCrunch) | Material to Q1 2026 results |
| West Pharmaceutical Services | 2026-05-11 (determined May 7); 8-K/A May 20 | Data exfiltrated and systems encrypted | Not stated | Not stated | Not expected to change guidance |
| CB Financial Services | 2026-05-11 | Employee processed customer NPI through an unauthorized AI app ("shadow AI") | Insider use of unsanctioned AI tool | None | First reported shadow-AI Item 1.05 |
| Starling Oncology / The Oncology Institute | 2026-05-22 | Vendor admin reported unauthorized third-party access to systems with patient data | Vendor/third-party | Not stated | Not material so far |
| iRhythm | 2026-06-15 (material Jun 10) | Unauthorized activity on data in third-party-hosted business apps | Third-party SaaS | Not stated | Not material |
| 8x8 | 2026-06-23 (informed Jun 13) | Exfil from Salesforce via Klue Labs integration | Third-party OAuth integration (see 3) | Icarus (claimed Klue breach) | Contracts/opportunity/contact data; no material impact expected |
| River Financial Corp | 2026-06-25 (~Jun 16-19); 8-K/As Jul 6, 10, 17, 30 | Ransomware deployed across parts of the server environment | Not stated | Not stated | Operations affected; class actions filed |
| AdaptHealth | 2026-07-02 (material Jun 27) | Incident, cause not stated | Not stated | Not stated | No material operational impact |
| Navient | 2026-07-02 (aware Jun 8; material Jun 29) | Ransomware at a third-party law firm holding borrower data | Third-party law firm | Not stated | Navient's own systems not accessed |
| Amgen | 2026-07-31 (material Jul 29) | Unauthorized access to data in third-party-hosted cloud environments; proprietary data and patient PHI exfiltrated | Not disclosed. BleepingComputer raised a possible ShinyHunters link (**[UNVERIFIED]**) | Unknown | Not expected to be financially material |
| Nutex Health | 2026-08-31 | Unauthorized activity on data in its network | Not stated | Not stated | Not stated |
| Park Dental Partners | 2026-09-01 (Aug 28); update 2026-10-13 | Unauthorized access to its network | Not stated | Not stated | Not stated |
| Boston Scientific | 2026-09-08 (identified Aug 25) | Incident caused a global disruption to operations; shipping and orders halted ~2 weeks | Not stated | Not stated | Likely material to Q3 and FY2026 |
| Astrana Health | 2026-09-23 (material Sep 22) | Investigation ongoing | Not stated | Not stated | Not expected to be material |
| Wytec International | 8-K/A 2026-02-03 | Website defacement (2025 incident) | Not stated | Not stated | Minor |

Primary EDGAR links found: Navient, River Financial, 8x8 (see Sources).

### 1b. Other major 2026 company disclosures
Mostly from TechCrunch's "worst hacks of 2026 so far" (2026-09-15) and the follow-ups noted.

| Org | Date | What happened | Root cause | Attacker | Impact |
|---|---|---|---|---|---|
| Instructure (Canvas) | Disclosed through May 7, 2026 | Mass student/staff data theft, then defacement of ~330 Canvas login portals during finals | Reported: Salesforce tenant compromise, then abuse of a "Free-For-Teacher" vulnerability. TechCrunch attributes to vishing. Sources conflict on the initial vector | ShinyHunters | 30M+ per TechCrunch; Push Security cites ~275M individuals (**[UNVERIFIED]**); ransom reportedly paid |
| Klue (vendor) | Detected Jun 12, disclosed ~Jun 23 | Attacker pushed code that harvested customers' OAuth tokens; 195 customer orgs exposed | Per TechCrunch, a 2022 pilot credential never decommissioned. Microsoft names Storm-3138 | Icarus (claimed) | See Section 3 |
| European Commission (Europa.eu hosting) | Intrusion from Mar 19; CERT-EU report Apr 2026 | AWS account compromised; data of 42 Commission clients and 29+ other EU entities | Backdoored Trivy installed via normal update, AWS secret stolen | TeamPCP per CERT-EU; some outlets say ShinyHunters leaked it | 90 GB to 340 GB (outlets disagree) |
| GitHub | May 18-20, 2026 | ~3,800 internal repos stolen (actor claims ~4,000) | Employee installed a poisoned VS Code extension; BleepingComputer links it to the TanStack attack | Not named | GitHub says customer data and code were not affected |
| OpenAI | May 2026 (blog ~May 14) | Two employee devices infected; credential material taken from internal repos incl. code-signing certs | TanStack / Mini Shai-Hulud malware | Mini Shai-Hulud actors (Wiz says TeamPCP) | Certs revoked, macOS apps re-signed; OpenAI says no user data affected. Earlier (Apr 2026) it was also hit via the Axios compromise in its macOS signing process |
| Vercel | Bulletin ~Apr 19, 2026 | Vercel env vars not marked "sensitive" accessed | Third-party AI tool Context.ai compromised, its Google Workspace OAuth app abused, employee Workspace account taken over. Lumma infostealer at Context.ai, ~Feb 2026 (**[UNVERIFIED]**, Trend Micro revised its timeline) | Unattributed; a seller claim is unverified | Closed Oct 16, 2026 |
| Hasbro | Late Mar 2026 | Weeks of downtime, delayed SEC quarterly filing | Not stated | Not stated | A few hundred employees' data |
| Charter, Carnival, Harvard, UPenn, Figure | Early 2026 | Data theft: Charter ~40M records, Carnival 6M+ | Vishing / SSO takeover per TechCrunch's description of the group's methods | ShinyHunters | Data leaked |
| DentaQuest | 2026 | Health data theft, 15M people | Not stated | Not stated | Largest healthcare breach of 2026 per TechCrunch |
| Aesto Health | Late 2025, confirmed 2026 | Breach affecting providers using its software | Not stated | Not stated | 9.5M+ patients |
| IDScan | Sept 2026 (Krebs) | Driver's-license photos of ~150M people offered via a dark-web search engine | Not stated | Not stated | Company confirmed breach |
| Meta / Instagram | Early 2026 (404 Media) | Attackers got Meta's AI chatbot to send reset codes to attacker-chosen emails | Account-recovery logic abuse (social engineering of an AI agent) | Telegram-group actors | Tens of thousands of accounts |
| AT&T | Feb 2026 | 176M-record dataset resurfaced with SSNs decrypted | Old (2024) data, re-leak | Not stated | **[UNVERIFIED]** as a new breach |
| US agencies | Apr and Aug 2026 | FBI surveillance system "major cyber incident" (Apr); ATF "major incident" (Aug) | Not stated | FBI: suspected China; ATF: a ransomware gang claimed it | Targets' data |
| Iran-linked ops on utilities | Summer 2026 | 100+ US water systems targeted | Weak basic security at small utilities | Iran-linked | Local disruption |

## 2. Software supply chain

| Name | Date | Ecosystem | Root cause | Attacker | Key artifacts |
|---|---|---|---|---|---|
| Open VSX / GlassWorm waves | Jan 30, then Mar 17-18, Apr 2026 | Open VSX / VS Code | Hijacked publisher account; later `extensionPack` / `extensionDependencies` abuse, sleeper clones (72+ extensions in Mar, 73 in Apr), GitHub-hosted VSIX payloads | GlassWorm operators | Extensions with no code that pull malicious dependents; VSIX downloaded from GitHub; Socket's GlassWorm v2 IOC page |
| Trivy / TeamPCP | Mar 19, 2026 | GitHub Actions, Docker Hub, npm, PyPI | Aqua GitHub service-account credentials taken in late Feb; 76 of 77 `trivy-action` tags and all 7 `setup-trivy` tags force-pushed. CVE-2026-33634 (CVSS 9.4) | TeamPCP | Typosquat domains `scan.aquasecurtiy[.]org`, `checkmarx[.]zone`, `models.litellm[.]cloud`; "TeamPCP Cloud stealer" string |
| Checkmarx KICS and VS Code plugins | Mar 23 | GitHub Actions, Open VSX | Same campaign | TeamPCP | Malicious `checkmarx.cx-dev-assist` and `ast-results` extensions |
| LiteLLM | Mar 24 | PyPI | CI used Trivy, so publish token was stolen. v1.82.7 and 1.82.8 | TeamPCP | `.pth` payload runs on any Python start. PyPI incident report (Apr 2) covers LiteLLM and Telnyx |
| Axios | Mar 31, 2026 | npm | Maintainer social-engineered with a fake Teams error fix that installed a RAT, then npm credentials taken. v1.14.1 and 0.30.4 added dependency `plain-crypto-js`; live ~3h | UNC1069 (DPRK-nexus, per Google GTIG) | Elastic ties the macOS binary to WaveShaper. ~100M weekly downloads |
| Bitwarden CLI | Apr 22 | npm | Compromised GitHub Action in Bitwarden CI/CD, linked to the Checkmarx incident | TeamPCP | `@bitwarden/cli` 2026.4.0 (~90 min); `bw_setup.js`, `bw1.js`, downloaded Bun runtime |
| CanisterWorm / CanisterSprawl | Late Mar to Apr 22 | npm, PyPI | Stolen npm tokens, postinstall hook | Unattributed; linked to TeamPCP by ICP-canister C2 | `telemetry.api-monitor[.]com`; ICP canister `cjn37-uyaaa-aaaac-qgnva-cai`; `.pth` and Twine for PyPI spread. xinference 2.6.0-2.6.2 carried "hacked by teampcp" (TeamPCP disputes it) |
| PyTorch Lightning | Apr 30 | PyPI | Not stated in sources read | Not stated | v2.6.2 and 2.6.3 |
| Mini Shai-Hulud / TanStack | May 11, 19:20-19:26 UTC | npm | `pull_request_target` "Pwn Request", GitHub Actions cache poisoning, OIDC token extracted from runner memory, then trusted publishing. 84 versions across 42 `@tanstack` packages; 373 versions / 169 packages overall that day | TeamPCP (Wiz) | Valid provenance on malicious releases (Zenn claims valid SLSA; **[UNVERIFIED]**). Downstream victims: OpenAI, GitHub. A Claude Code SessionStart-hook persistence write-up exists (dev.to, **[UNVERIFIED]**) |
| `atool` npm account burst | May 19 | npm | Account compromise | Not stated | 637 versions across 323 packages in ~39 min (dev.to, **[UNVERIFIED]**) |
| durabletask (Microsoft) | May 19 | PyPI | Maintainer account takeover; Trusted Publishing not used | Not stated | v1.4.1-1.4.3 |
| actions-cool/issues-helper (and maintain-one-comment) | May 18 | GitHub Actions | Version tags repointed to a malicious commit | Not stated | Only SHA-pinned users were safe |
| Miasma / @redhat-cloud-services | Jun 1 | npm | Disputed: employee GitHub account (THN) vs trusted-publishing bypass (Microsoft). Red Hat advisory RHSB-2026-006 | Mini Shai-Hulud clone | 32 packages, 96 versions; exfil repos "Miasma: The Spreading Blight"; preinstall persistence |
| Hades | Jun 2026 | PyPI | Account takeover followed by a burst of patch releases across one maintainer's packages | Not stated | 26 packages; `*-setup.pth` in site-packages (TuxCare/Orca, single secondary source) |
| IronWorm | Jun 2026 | npm | Poisoned 50+ legitimate packages | Not stated | Rust stealer plus worm (THN label page only) |
| AsyncAPI repos | Jul 14 | GitHub / npm | Release pipelines of 4 repos compromised | Payload resembles Miasma (**[UNVERIFIED]**) | Single source |
| ChainDrop | ~Aug 4 | npm | Keyv maintainer's GitHub account taken, malicious commits to main, built through legitimate Actions so provenance is valid | Not named | 868 packages / 1,381 versions (Aikido) vs 1,300+ (BleepingComputer). `preinstall` runs `node setup.mjs`, fetches Bun, runs `Math_Symbol.js`; `npm-cache[.]com`; repo "Shai-Hulud: Here We Go Again" |
| Namastex npm packages | Oct 2026 | npm | Not stated | Not stated | **[UNVERIFIED]**, headline only |
| GhostAction / Gheist | Oct 2026 (earlier wave Sep) | GitHub Actions | ~1,900 GitHub accounts hijacked, malicious workflows added to 30,000+ repos; Gheist plants workflows in private repos and pulls secrets via API | Not named | 3,174 secrets targeted (GitGuardian). Sources conflict on whether the earlier wave was 2025 or 2026 |
| SANDWORM_MODE | 2026 | npm | 19 typosquats | Not named | Secondary sources only |
| Chrome extension campaigns | 2026 | Browser | Ownership transfer (QuickLens, Feb: ClickFix plus stealer); employee phishing led to a malicious update (35+ extensions, a possibly older campaign, **[UNVERIFIED]**); fake AI extensions (30 found, 260k-300k users); DarkSpectre (8.8M users) | Various | User counts disagree between outlets |
| Arrests | Aug 2026 | n/a | Two people reportedly tied to TeamPCP arrested in Australia | | TechCrunch |

Gaps: no 2026 Docker Hub registry compromise found beyond secrets stolen and the Trivy tie-in; no confirmed 2026 malicious-MCP-server incident found (only the 2025 postmark-mcp case); NuGet and crates.io 2026 incidents not found (not searched deeply).

## 3. SaaS / third-party platform breaches

| Incident | Date | Mechanism | Actor | Notes |
|---|---|---|---|---|
| ShinyHunters Salesforce OAuth and vishing (Microsoft, 2026-07-13) | Mid-2025 to mid-2026 | Vishing walks users through OAuth consent for a fake "Data Loader" connected app; credential stuffing; AiTM; device-code phishing; guest-user Aura abuse | ShinyHunters | Gainsight (Nov 2025) and Salesloft Drift (Aug 2025) were upstream. Claimed ~1,000 orgs is unconfirmed |
| Klue | Jun 11-12, 2026 | Malicious code update harvested customers' Salesforce, HubSpot, SharePoint, Zoom, Gong, Chorus, Clari, Drive and Slack OAuth tokens | Icarus; Microsoft tracks Storm-3138 | 195 orgs per CSA. Confirmed: 8x8, Huntress, Gong, others. LastPass headline seen (not read). Salesforce disabled the app. IP `138.226.246.94` used Jun 11 |
| Context.ai to Vercel (Google Workspace OAuth) | Feb to Apr 2026 | Infostealer, then OAuth app abuse | n/a | See 1b. Chrome extension pulled Mar 27 |
| Instructure | See 1b | Salesforce tenant | ShinyHunters | |
| Amgen, iRhythm, Starling | Jun to Jul 2026 | Data in third-party-hosted cloud / business apps | Unnamed | See 1a |
| GitHub internal repos | May 2026 | Poisoned VS Code extension on an employee device | n/a | See 1b |
| Anodot connector to Rockstar Snowflake | 2026 | Stolen connector tokens | ShinyHunters | **[UNVERIFIED]**, secondary blog only |
| Okta / Atlassian / Snowflake as vendors | 2026 | No confirmed vendor breach found | n/a | Okta appears only as an SSO target of vishing |

## 4. Insider and DPRK IT-worker incidents (2026)

| Item | Date | Detail | Source |
|---|---|---|---|
| CB Financial shadow AI | May 2026 | Insider mishandling via an unapproved AI app (see 1a) | SEC 8-K |
| Australian healthcare firm | Feb 2026 | 3 staff identified as DPRK workers using VPN/proxy, forged IDs, near-identical passports | Huntress via THN |
| Financial services firm | Early to mid 2026 | PiKVM plus Guermok USB capture card used as a webcam source | Huntress via THN |
| Sales/marketing hire | Aug 2026 | Stolen identity with face swap; flagged 13 days after start | Huntress |
| Federal agency contractor | Aug 2026 | FBI investigating a DPRK IT worker | THN |
| Joint government alert | Late Jul 2026 | About a dozen governments | THN |
| Sentencings | Feb to May 2026 | Didenko, Phagnasay, Salazar, Travis; Wang and Wang (108 and 92 months, 100+ companies); Knoot and Prince (18 months each, ~70 companies) | THN, Skadden |
| Researcher honeypot | Aug 2026 | A fake crypto startup hired 3 suspected operatives (not government-confirmed) | THN |
| Microsoft / Jasper Sleet | 2026 | Abuse of Workday Recruiting endpoints and payroll changes | THN |
| Axios maintainer (UNC1069) | Mar 2026 | DPRK social engineering, not an employment scheme, but the same nexus | Google GTIG |

KnowBe4's disclosure is from 2024, not 2026, despite index dates.

## 5. Hunt-worthy artifacts and ATT&CK mapping

| Behavior | ATT&CK | What to look for |
|---|---|---|
| Vishing for SSO / OAuth consent | T1566.004, T1528, T1671 | New connected apps (Data Loader lookalikes); consent events right after help-desk calls; Salesforce API/ReportExport spikes; connected-app use from new IPs (e.g. 138.226.246.94 on Jun 11); bulk SOQL; guest-user Aura calls; SSO sign-ins by users at risk score 90+ (Microsoft's Advanced Hunting queries on CloudAppEvents) |
| Stolen tokens / OAuth integrations | T1528, T1550.001, T1213.004, T1567 | Vendor-integration IPs outside normal ranges; third-party apps with long-lived tokens; Workspace OAuth grants to AI tools |
| CI/CD action tag hijack | T1195.002, T1554 | Tag moves on pinned-by-tag actions (trivy-action, KICS, issues-helper); workflows not SHA-pinned; runs of `pull_request_target` on forks; cache writes by fork PR jobs; unexpected new workflows in private repos; secrets-listing API calls |
| Trusted publishing / provenance abuse | T1195.001, T1199 | npm versions published in minutes across many packages; publish from main without a matching merged PR; OIDC token minting at odd times |
| npm / PyPI install-time stealers | T1059.007, T1059.006, T1552.001, T1005, T1041 | `preinstall`/`postinstall` scripts that run `node setup.mjs`; downloads of the Bun runtime; `.pth` files in site-packages (`*-setup.pth`); reads of `.npmrc`, `.git-credentials`, cloud creds; `npm whoami` calls; new public GitHub repos with Shai-Hulud/Miasma names; DNS to `npm-cache[.]com`, `telemetry.api-monitor[.]com`, `*.icp0.io` |
| Worm propagation | T1195.002, T1098 | Unplanned publishes from developer accounts, Twine uploads from dev hosts |
| Extension supply chain | T1195.002, T1176 | VS Code / Open VSX `extensionPack` pulling unknown dependents; extensions fetching a VSIX from GitHub; browser extension ownership changes |
| Intune/MDM weaponization (Stryker) | T1485, T1561, T1078.004, T1098 | New Global Admin creation; mass wipe or retire actions in Intune; admin sign-ins from new geos; require multi-admin approval |
| Cloud key theft from CI | T1552.001, T1078.004 | AWS keys from pipeline use; new AWS access outside normal ranges (Commission case) |
| DPRK remote worker | T1078, T1219, T1021 | PiKVM/capture-card device installs; travel-router subnets; Astrill/IPRoyal egress; shared-ID anomalies; unusual hours centered on midnight UTC; AnyDesk or P2P transfer (Toffeeshare, VDO.Ninja); lookalike personal emails; payroll or direct-deposit changes |
| AI-agent account recovery abuse | T1566, T1078 | Reset codes sent to a non-registered email after chatbot conversations |

## Recurring root causes
1. Stolen CI/CD and publisher credentials, then republishing (TeamPCP chain: Trivy to Checkmarx to LiteLLM to Bitwarden to TanStack).
2. Mutable GitHub Action tags, `pull_request_target` and cache poisoning, and trusted publishing that did not stop malicious releases because they came from the real pipeline.
3. Third-party OAuth/integration trust (Klue, Context.ai, Drift, Gainsight).
4. Vishing and SSO takeover by ShinyHunters.
5. Over-privileged admin planes (Intune, AWS secrets).
6. Developer-tool poisoning (VS Code extensions) and unmanaged AI tools.

## Sources
- https://www.sec.gov/Archives/edgar/data/0001593538/000114036126027441/ef20077249_8k.htm (Navient)
- https://www.sec.gov/Archives/edgar/data/0001641601/000119312526282946/ck0001641601-20260619.htm (River Financial)
- https://www.sec.gov/Archives/edgar/data/0001023731/000102373126000084/eght-20260617.htm (8x8)
- https://guptadeepak.com/ciso/data/cyber-incident-8-k/
- https://www.thecorporatecounsel.net/blog/2026/06/cybersecurity-8-k-filed-for-shadow-ai.html
- https://techcrunch.com/2026/09/15/the-worst-hacks-and-breaches-of-2026-so-far/
- https://www.privacyrights.org/resources-tools/reports/2026-midyear-data-breach-report
- https://thehackernews.com/2026/04/self-propagating-supply-chain-worm.html
- https://bleepingcomputer.com/news/security/massive-chaindrop-npm-supply-chain-attack-infects-hundreds-of-packages
- https://www.kaspersky.com/blog/critical-supply-chain-attack-trivy-litellm-checkmarx/55510/
- https://socket.dev/blog/teampcp-targeting-security-tools-across-oss-ecosystem
- https://www.securityweek.com/from-trivy-to-broad-oss-compromise-teampcp-hits-docker-hub-vs-code-pypi/
- https://www.helpnetsecurity.com/2026/03/25/teampcp-supply-chain-attacks/
- https://blog.pypi.org/posts/2026-04-02-incident-report-litellm-telnyx-supply-chain-attack/
- https://stepsecurity.io/blog/microsofts-durabletask-pypi-package-compromised-in-supply-chain-attack
- https://www.sonatype.com/blog/malicious-pytorch-lightning-packages-found-on-pypi
- https://tuxcare.com/?p=35098 (Hades)
- https://thehackernews.com/2026/02/open-vsx-supply-chain-attack-used.html
- https://socket.dev/supply-chain-attacks/glassworm-v2
- https://socket.dev/blog/open-vsx-transitive-glassworm-campaign
- https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package/
- https://www.bleepingcomputer.com/news/security/axios-npm-hack-used-fake-teams-error-fix-to-hijack-maintainer-account/
- https://www.axios.com/2026/03/31/north-korean-hackers-implicated-in-major-supply-chain-attack
- https://socket.dev/blog/bitwarden-cli-compromised
- https://www.paloaltonetworks.com/blog/cloud-security/bitwardencli-supply-chain-attack/
- https://snyk.io/blog/tanstack-npm-packages-compromised
- https://www.infosecurity-magazine.com/news/mini-shai-hulud-tanstack-npm/
- https://venturebeat.com/security/shai-hulud-worm-172-npm-pypi-packages-valid-provenance-ci-cd-audit
- https://openai.com/index/our-response-to-the-tanstack-npm-supply-chain-attack/
- https://techcrunch.com/2026/05/14/openai-says-hackers-stole-some-data-after-latest-code-security-issue/
- https://siliconangle.com/2026/05/20/github-confirms-breach-3800-internal-repos-employee-installs-poisoned-vs-code-extension/
- https://bleepingcomputer.com/news/security/github-links-repo-breach-to-tanstack-npm-supply-chain-attack
- https://access.redhat.com/security/vulnerabilities/rhsb-2026-006
- https://microsoft.com/en-us/security/blog/2026/06/02/preinstall-persistence-inside-red-hat-npm-miasma-credential-stealing-campaign
- https://thehackernews.com/2026/06/miasma-supply-chain-attack-compromises.html
- https://thehackernews.com/2026/05/github-actions-supply-chain-attack.html
- https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/
- https://cert.europa.eu/blog/european-commission-cloud-breach-trivy-supply-chain
- https://techcrunch.com/2026/04/03/europes-cyber-agency-blames-hacking-gangs-for-massive-data-breach-and-leak/
- https://vercel.com/kb/bulletin/vercel-april-2026-security-incident.md
- https://helpnetsecurity.com/2026/04/20/vercel-breached
- https://www.trendmicro.com/en_us/research/26/d/vercel-breach-oauth-supply-chain.html
- https://microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse
- https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/
- https://bleepingcomputer.com/news/security/klue-oauth-breach-linked-to-icarus-salesforce-data-theft-attacks
- https://thehackernews.com/2026/06/salesforce-disables-klue-app.html
- https://pushsecurity.com/blog/analyzing-the-instructure-breach
- https://bleepingcomputer.com/news/security/amgen-says-cloud-data-breach-exposed-patient-health-proprietary-info
- https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware
- https://www.vectra.ai/blog/what-the-stryker-incident-reveals-about-handalas-attack-playbook
- https://thehackernews.com/2026/08/north-korean-job-fraud-expands-beyond.html
- https://securityaffairs.com/198227/apt/north-korea-linked-it-workers-are-getting-hired-inside-western-companies.html
- https://skadden.com/insights/publications/2026/06/north-korean-remote-it
- https://www.bleepingcomputer.com/news/security/quicklens-chrome-extension-steals-crypto-shows-clickfix-attack/
- https://www.eweek.com/news/fake-ai-chrome-extensions-iframe-data-theft/
