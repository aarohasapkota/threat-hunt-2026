# 2026 Threat Catalog: attacks, exploited vulnerabilities, campaigns and disclosures

Compiled 2026-12-04. Every item maps to the hunt hypothesis that covers it (`Hunt` column → `hunts/HNN_*.md`).
The full detail and source URLs for each row are in `research/01`–`05`.

**Confidence.** CVE IDs and KEV dates for non-Microsoft products come from CISA's KEV JSON feed (catalogVersion 2026.12.03), which is authoritative. Actor attributions and post-exploitation detail come mostly from secondary reporting. Rows marked *(unverified)* rest on a single or weak source, so confirm them with the vendor before acting on them.

---

## A. Microsoft Patch Tuesday 2026: exploited zero-days and must-know criticals

| Month | CVE | Component | Type | Status | Actor / note | Hunt |
|---|---|---|---|---|---|---|
| Jan | CVE-2026-20805 | Desktop Window Manager | Info disclosure (ASLR defeat) | Exploited | Used in exploit chains | H16 |
| Jan (OOB 01-27) | CVE-2026-21509 | Office OLE | Security feature bypass | Exploited, KEV | APT28 / Fancy Bear → COVENANT (CERT-UA, Zscaler) | H14 |
| Jan | CVE-2026-20854 | LSASS | RCE (critical) | — | | H24 |
| Jan | CVE-2026-20929 | Kerberos (via DNS CNAME) | Relay to AD CS | Patched | Works with NTLM disabled (CrowdStrike) | H24 |
| Feb | CVE-2026-21510 | Windows Shell | SFB | Exploited + public, KEV | Likely the same chain as the two below *(unverified)* | H14 |
| Feb | CVE-2026-21513 | MSHTML | SFB | Exploited + public, KEV | | H14 |
| Feb | CVE-2026-21514 | Word | SFB | Exploited + public, KEV | | H14 |
| Feb | CVE-2026-21519 | DWM | EoP | Exploited, KEV | | H16 |
| Feb | CVE-2026-21525 | RasMan | DoS | Exploited, KEV | Sample found in public repo | H16 |
| Feb | CVE-2026-21533 | Remote Desktop Services | EoP | Exploited, KEV | Exploit adds a user to Administrators (CrowdStrike) | H16 |
| Mar | CVE-2026-21262 | SQL Server | EoP to sysadmin | Public | | H11 |
| Mar | CVE-2026-26144 | Excel | Info disclosure via Copilot Agent (zero-click) | Critical | | H35 |
| Apr | CVE-2026-32201 | SharePoint Server | Spoofing (unauth) | Exploited | Possibly linked to "BlueHammer" *(unverified)* | H08 |
| Apr | CVE-2026-33825 | Defender | EoP | Public | | H16 |
| Apr | CVE-2026-33826 / 33827 / 33824 | AD / TCP/IP / IKE | RCE (critical) | — | | H24 |
| May | CVE-2026-41089 | Netlogon | Unauth RCE on DCs | Critical; exploitation reported by Canadian Cyber Centre *(unverified)* | | H24 |
| May | CVE-2026-41103 | Entra-related EoP | Forged credentials | "More likely" | | H25 |
| May (OOB 05-21) | CVE-2026-45659 | SharePoint Server | RCE (auth, Site Member) | Exploited by ransomware, KEV 07-01 | | H08 |
| Jun | CVE-2026-42897 | Exchange OWA | XSS / spoofing | Exploited | | H09 |
| Jun | CVE-2026-45586 "GreenPlasma", CVE-2026-45585 "YellowKey", CVE-2026-50507 | CTFMON EoP / BitLocker SFB | | Public | Researcher "Nightmare-Eclipse" | H16 |
| Jun | CVE-2026-47288 / 45648 | Kerberos KDC / AD DS | RCE (critical) | — | | H24 |
| Jul | CVE-2026-56155 | ADFS | EoP | Exploited, KEV | | H25 |
| Jul | CVE-2026-56164 | SharePoint Server | EoP (missing auth) | Exploited, KEV | | H08 |
| Aug | CVE-2026-68820 | AFD.sys (WinSock) | EoP to SYSTEM | Exploited | Lazarus → FudModule rootkit, Operation Dream Job (Check Point) | H16 |
| Aug | CVE-2026-62832 "LegacyHive" | User Profile Service | EoP | Public | | H16 |
| Aug | CVE-2026-62878 et al. | DNS Server | Unauth RCE (wormable per Outpost24) | Critical | | H24 |
| Aug | CVE-2026-62818 | AD CS | RCE | Critical | | H24 |
| Aug | CVE-2026-62911 | Exchange | Auth bypass *(unverified)* | Critical | | H09 |
| Sep | CVE-2026-81963 | Windows Update Stack | EoP to SYSTEM | Exploited | | H16 |
| Sep | CVE-2026-85880 | ALPC | EoP to SYSTEM | Exploited | Reported by Proofpoint | H16 |
| Sep | CVE-2026-69730 | DNS | Wormable RCE ("SigRed successor") | Critical | | H24 |
| Sep | CVE-2026-69676 | Kerberos | Auth bypass leading to DC RCE | More likely | | H24 |
| Sep | CVE-2026-55007 | Exchange | RCE via Visio attachment | Critical | | H09 |
| Sep | CVE-2026-69414 "ShieldBreak" | Defender | EoP (PoC reportedly bypasses the patch) | Public | | H16 |
| Oct | CVE-2026-96951 | Windows Shell | SFB | Exploited, KEV 10-13 | | H14 |
| Oct (OOB 10-02) | CVE-2026-96940 | Exchange | EoP / mailbox read | *(unverified)* | | H09 |
| Nov | CVE-2026-124194 | Outlook | NTLMv2 hash disclosure | Exploited, KEV | | H15 |
| Nov | CVE-2026-119958 | LDAP | Unauth RCE (9.8) | Critical | | H24 |
| Nov | CVE-2026-118207 | Exchange | RCE by email (9.8) | Critical | | H09 |
| Dec | — | Release due 2026-12-08 | | Not yet released | Re-run this catalog after release | — |

Volume trend: 112 CVEs in January, then above 1,000 per month by Oct–Nov. A KEV-driven hunting approach scales better than chasing every CVE.

---

## B. Non-Microsoft vendors: exploited in 2026 (CISA KEV plus reporting)

KEV 2026 total: **327** additions (286 non-Microsoft); **28** are flagged as known ransomware use. Monthly additions roughly doubled from H1 (~24/month) to Sep–Nov (~41/month).

### B1. Edge, VPN and network appliances
| Vendor / product | CVE(s) | Added | What happened | Actor | Hunt |
|---|---|---|---|---|---|
| Ivanti Connect Secure | CVE-2026-104935, -111357, -118527 | Oct | Pre-auth chain on fully patched VPN; in-memory; Integrity Checker logs tampered; LDAP/AD credential harvesting | UTA0576 (Volexity) | H01 |
| Ivanti EPMM | CVE-2026-1281, -1340, -6973 | Jan–May | Pre-auth RCE zero-days | — | H01 |
| Ivanti EPM / Sentry | CVE-2026-1603, -10520 | Mar, Jun | Auth bypass, command injection | — | H01 |
| Fortinet (FortiOS/Manager/Analyzer) | CVE-2026-24858 | Jan | FortiCloud SSO bypass; rogue local admins on fully patched devices | Two malicious FortiCloud accounts | H02 |
| FortiClient EMS | CVE-2026-35616, -21643 | Apr | Pre-auth access control bypass + SQLi | — | H02 |
| FortiGate (older bug) | CVE-2024-55591 | (2025) | About 14,700 pre-exploited devices feeding ransomware | The Gentlemen, Gunra, Nightspire | H02, H38 |
| FortiSandbox / FortiMail / others | CVE-2026-25089, -39808, -104286, CVE-2025-61624, -68686, -25249 | Jul–Oct | Command injection, path traversal | — | H02 |
| Palo Alto PAN-OS | CVE-2026-0300 | May | Unauth root RCE in Captive Portal; EarthWorm/ReverseSocks5; log destruction | CL-STA-1132 (state) | H03 |
| Palo Alto GlobalProtect | CVE-2026-0257 | May | Auth bypass via forged cookies; pivot to virtualization | Qilin, Inc ransomware | H03 |
| Cisco Catalyst SD-WAN | CVE-2026-20127, -20182 (+CVE-2022-20775) | Feb, May | Rogue peer added to control plane; root | UAT-8616 (since ~2023), Five Eyes advisory | H04 |
| Cisco SD-WAN Manager | CVE-2026-20122/20133/20128, -20245, -20262, -76504 | Apr–Sep | Behinder web shell `conf.jsp` | — | H04 |
| Cisco Secure FMC | CVE-2026-20131 (CVSS 10), -20316, -20079 | Mar–Sep | Deserialization root RCE; zero-day for 5 weeks | Interlock ransomware | H04 |
| Cisco ISE | CVE-2026-76460 (CVSS 10) | Sep | API auth bypass, no workaround | — | H04 |
| Cisco ASA/FTD, UCM, Expressway, Email GW, BroadWorks | CVE-2026-20349, -76418, -20045, -20230, -76466, -76461, -76519, -20320 | Jan–Nov | DoS crash/reboot, code injection, hard-coded creds | — | H04 |
| Citrix NetScaler | CVE-2026-3055 "CitrixBleed 3" | Mar | SAML IdP memory over-read (session theft pattern) | — | H05 |
| Citrix NetScaler | CVE-2026-8452, -19490, -88771/88772, -88779 | Aug–Oct | Web shells ("pray and spray"), auth bypass | — | H05 |
| F5 BIG-IP APM | CVE-2025-53521, CVE-2026-94127 | Mar, Sep | Reclassified to unauth RCE; web shells; 14k exposed | — | H05 |
| SonicWall SMA1000 | CVE-2026-15409, -15410 | Jul | SSRF + root code injection chain | INC ransomware | H06 |
| SonicWall SMA1000 | CVE-2026-83548, -83549 | Sep | Zero-day chain → custom malware | — | H06 |
| SonicOS SSLVPN | CVE-2026-19868 + credential abuse | Nov | Single-factor auth; Akira's main entry point | Akira | H06 |
| Check Point | CVE-2026-50751 (ransomware), -16232, -93616, -85102, -123039 | Jun–Nov | Improper auth / path traversal | — | H07 |
| Juniper, Arista, MikroTik, Ubiquiti, Versa, Zyxel, D-Link, Hikvision | many (see research/02 §9) | | Edge/IoT exploitation; covert-network building | China-nexus covert networks | H07 |

### B2. Servers and business applications
| Vendor / product | CVE(s) | What happened | Actor | Hunt |
|---|---|---|---|---|
| VMware vCenter | CVE-2026-59310 (9.8), -123890; ESX CVE-2026-41709 | reverse_ssh persistence; Babuk-derived ESXi ransomware | Ransomware | H10 |
| BeyondTrust RS/PRA | CVE-2026-1731, -102764 | Unauth RCE → ScreenConnect added, admin group adds | Ransomware | H11 |
| ConnectWise ScreenConnect / SimpleHelp / N-able N-central | CVE-2024-1708, CVE-2026-84869, CVE-2026-48558, CVE-2026-18577/18556/86218 | RMM and MSP-tool exploitation | DragonForce (SimpleHelp, older) | H11 |
| SmarterMail | CVE-2026-23760, CVE-2025-52691, CVE-2026-24423 | Admin password reset bypass; SmarterTools itself breached | Storm-2603 / Warlock | H11 |
| SolarWinds WHD, PaperCut, Quest KACE, JetBrains TeamCity, Splunk, Barracuda ESG, Acronis | multiple | Deserialization, auth bypass | Ransomware flags on several | H11 |
| Oracle PeopleSoft | CVE-2026-35273 | Zero-day data theft, education sector | ShinyHunters (most linked) | H12 |
| Oracle EBS | CVE-2026-46817; CVE-2025-61882 | Mass exploitation / extortion | Cl0p (2025 bug) | H12 |
| SAP NetWeaver / ICM | CVE-2025-42884; CVE-2026-76964/-89126 "ICM2Shell" (CVSS 10) | RCE | — | H12 |
| cPanel/WHM | CVE-2026-41940 | Zero-day since ~Feb 23; ~15k compromised in 24h | Ransomware flag | H12 |
| REDCap | (legacy versions) | InfiniteRed implant; email compliance-rule exfil | UNC6508 (China) | H12 |
| Drupal, WordPress core, ColdFusion, Apache (ActiveMQ, Tomcat, Struts, Axis, Roller) | multiple | Web app RCE/SQLi | — | H12 |
| OpenSSH "SSHole" | CVE-2026-123158 | Password auth bypass on musl (Alpine) | GreyNoise saw first exploitation Nov 7 | H13 |
| Linux kernel "Copy Fail" | CVE-2026-31431 | Local root; crosses containers | — | H13, H30 |
| GNU InetUtils telnetd | CVE-2026-24061 | Argument injection | — | H13 |
| Langflow | CVE-2026-33017, -0768, -9198, others (~12 in 2026) | Exploited within 20h of disclosure; AI/cloud credential theft | Botnets | H34 |
| LiteLLM, n8n, Marimo, Ray, MLflow, GPUStack, Kestra, Gitea, Metabase, JFrog Artifactory | multiple KEVs | AI and dev-tool exploitation | — | H34 |
| Trivy | CVE-2026-33634 | Malicious release v0.69.4 (supply chain) | TeamPCP | H31 |
| Nx Console, TanStack | CVE-2026-48027, -45321 | Embedded malicious code (ransomware flag) | TeamPCP / Shai-Hulud | H32, H33 |
| Notepad++, Daemon Tools Lite | CVE-2025-15556, CVE-2026-8398 | Update integrity compromise | — | H32 |

### B3. Browsers, mobile, OS
| Product | CVE(s) | Note | Hunt |
|---|---|---|---|
| Chrome / Chromium | CVE-2026-2441, -3909, -3910, -5281, -11645, -85046, -87491, -125350 | 8+ exploited zero-days | H19 (patch-level check) |
| Apple iOS/macOS | CVE-2026-20700 (DarkSword), Coruna kit CVEs, CVE-2026-65400, -86950 | DarkSword: UNC6353 + spyware vendors; Coruna: 23 exploits | H21 |
| Android / Pixel / Qualcomm | CVE-2025-48595, CVE-2026-58704, CVE-2026-21385 | | — (MDM patch check) |

---

## C. Threat actors and campaigns disclosed in 2026

### C1. Ransomware and extortion
| Group | 2026 notes | Initial access | Hunt |
|---|---|---|---|
| Qilin | #1 by volume (338 Q1 victims; 901 claimed by mid-year) | Edge vulns, VPN creds, PAN-OS 0257; Linux encryptor via WSL; NSecKrnl BYOVD | H03, H17, H20, H38 |
| The Gentlemen (Storm-2697) | Fastest-growing (+315% Q1); self-propagating Go encryptor; full artifact list from Microsoft 2026-05-28 | FortiGate stockpile, brute-forced VPN | H02, H17, H38 |
| Akira | 299 victims in 1H; exfil in ~2h | SonicWall SSL-VPN (every 1H host breach per Cynet) | H06, H38 |
| LockBit 5.0 | Relaunched; Windows, Linux and ESXi | SharePoint (UNC6357 → LOCKBIT.WARLOCK) | H08, H38 |
| DragonForce, Play, Nightspire, Sinobi, 0APT, Obscura | Top-10 groups | Edge, RMM | H38 |
| INC | SMA1000 zero-days; PAN-OS 0257 | Edge | H03, H06 |
| Interlock | Cisco FMC zero-day; WinRM movement | Edge | H04, H38 |
| Warlock / Storm-2603 | SmarterMail; NSecKrnl EDR killer | Mail server | H11, H17 |
| Gunra | CISA AA26-222A (2026-08-10); healthcare | FortiOS CVE-2024-55591 / CVE-2025-24472, default creds | H02, H38 |
| SafePay | CISA AA26-293A (2026-10-20); 600+ victims | Credentials, brute force, VPN CVEs | H07, H38 |
| Medusa | Advisory updated 2026-08-18 | LOTL | H38 |
| Cl0p | Oracle EBS mass exploitation | App zero-days | H12 |
| ShinyHunters / Scattered LAPSUS$ Hunters | SSO vishing (100+ orgs), Salesforce OAuth, Instructure, Charter, Carnival, PeopleSoft | Vishing, MFA enrollment, OAuth apps | H23, H26 |
| JADEPUFFER / Storm-3168 | First "agentic" cloud ransomware: Azure storage + Site Recovery deleted | Compromised service principals | H28 |
| Storm-0501 | Cloud-native exfil + deletion + Teams extortion | Hybrid identity | H28 |
| Handala (Iran-linked) | Stryker: tens of thousands of devices wiped via Intune | Compromised Global Admin | H29, H40 |

**Mandiant 2025 IR stats (published 2026-03-16):**
- Exfiltration in 77% of intrusions.
- Virtualization targeted in 43%.
- Cobalt Strike in only ~2%; AdaptixC2 in ~8%.
- RMM tools in 24%.
- Rclone in ~25%.
- RDP used for lateral movement in 85%.

→ H38.

### C2. Nation-state
| Country | Actor / campaign | 2026 activity | Hunt |
|---|---|---|---|
| China | UNC2814 / GRIDTIDE | Google Sheets C2 Linux backdoor; 53 orgs in 42 countries (disrupted 02-26) | H13, H39 |
| China | UNC6508 / InfiniteRed | REDCap research servers; email compliance-rule exfil | H12, H39 |
| China | Covert networks (Volt Typhoon KV, Flax Typhoon) | Five Eyes advisory 04-23; NCSC 10-08: SOHO/IoT botnets as infrastructure | H07, H39 |
| China | Salt Typhoon, Silver Dragon (GearDoor), Twill Typhoon, Mustang Panda, CL-STA-1062, Dragon Weave (AdaptixC2), Antino | Cloud-service C2, DLL sideloading, signed rootkits | H39 |
| China (likely) | CL-STA-1132, UAT-8616, UTA0576 | PAN-OS, Cisco SD-WAN and Ivanti zero-days | H01, H03, H04 |
| Russia | APT28 | CVE-2026-21509 → COVENANT; HOOKEDGE vs NATO naval/defense; SOGo zero-click; Roundcube XSS | H14, H15 |
| Russia | APT29-linked (UNC6293, UNC5976, UNC7005) | OAuth, app-password, device-code and WhatsApp device-link phishing; HEADRUSH Excel add-in | H22, H14 |
| Russia | CaptiveCrunch | Hotel/airport captive-portal compromise → CornFlake RAT, ChocoShell cookie/token theft | H19, H22 |
| Russia | Sandworm | DynoWiper vs ~30 Polish energy sites after FortiGate misconfig | H02, H40 |
| North Korea | Lazarus | AFD.sys zero-day → FudModule rootkit | H16 |
| North Korea | Sapphire Sleet / UNC1069 | Axios npm compromise; macOS fake Zoom SDK AppleScript | H21, H32 |
| North Korea | Contagious Interview / Famous Chollima | 30,000+ devices; joint advisory 09-18 | H37 |
| North Korea | Jasper Sleet / IT workers | Laptop farms, PiKVM, payroll changes | H37 |
| Iran | MuddyWater | Signed-binary DLL sideloading, ChromElevator, Dindoor etc. | H40 |
| Iran | MOIS "Ababil of Minab", Handala | Destructive attacks on US victims; Intune wipe | H29, H40 |
| Iran-linked | — | 100+ US water systems targeted | H40 |

### C3. Initial-access trends
| Technique | 2026 evidence | Hunt |
|---|---|---|
| Device-code phishing | EvilTokens PhaaS (37.5× rise); QR "Salary Review" wave | H22 |
| SSO vishing + MFA enrollment | ShinyHunters/SLSH from Jan 2026; M-Trends: vishing ~23% of cloud incidents | H23 |
| Teams help-desk impersonation + Quick Assist | Microsoft 03-16 and 09-02; ~141,000 malicious Teams calls in Q3 | H18 |
| ClickFix / InstallFix / FileFix | Top delivery technique Mar–May; DNS, WebDAV and macOS variants; fake Claude Code installers | H19, H21 |
| Infostealers | Lumma rebuilt; Vidar 2.0; 7.4M infected devices in H1 | H19 |
| AiTM kits | Tycoon2FA taken down 2026-03-04 (-99.8%); successors unknown | H36 |
| Direct Send spoofing / BEC | 29,785 Direct Send phish Jul–Aug; automated BEC hit 42k orgs in <3h | H36 |
| Exposed secrets + agentic AI | ARTEX scrapes GitHub secrets and abuses Entra service principals | H25 |
| Edge-device exploitation | Dominant ransomware vector | H01–H07 |

---

## D. Breaches and incidents disclosed by companies in 2026

### D1. SEC 8-K Item 1.05 filings (partial; 25 seen)
UFP Technologies, Trio-Tech, CareCloud, Bitcoin Depot, **Stryker** (Intune wipe), West Pharmaceutical, **CB Financial** (shadow AI), The Oncology Institute, iRhythm, **8x8** (Klue OAuth), River Financial, AdaptHealth, Navient (third-party law firm), **Amgen** (third-party cloud), Nutex Health, Park Dental, **Boston Scientific** (2-week global disruption), Astrana Health. → H23, H26, H29, H35, H38

### D2. Other major disclosures
| Org | What | Root cause | Hunt |
|---|---|---|---|
| Instructure / Canvas | Mass data theft, ~330 portals defaced | Salesforce tenant compromise / vishing | H23, H26 |
| European Commission | AWS breach affecting 29+ EU entities | Backdoored Trivy stole an AWS secret | H27, H31 |
| GitHub | ~3,800 internal repos stolen | Employee installed a poisoned VS Code extension | H33 |
| OpenAI | Code-signing material taken | TanStack / Mini Shai-Hulud; Axios | H32 |
| Vercel | Environment variables accessed | Context.ai Google Workspace OAuth app abuse | H26 |
| Klue (→ 8x8, Huntress, Gong…) | OAuth tokens of 195 orgs harvested | Old pilot credential never decommissioned | H26 |
| Charter, Carnival, Harvard, UPenn, Figure | Data theft | ShinyHunters vishing / SSO | H23 |
| Meta / Instagram | Account takeovers | AI chatbot tricked into sending reset codes | H35 |
| Hasbro, DentaQuest (15M), Aesto Health, IDScan (150M ID photos) | Disruption / data theft | Not stated | H38 |
| FBI, ATF | "Major incidents" | Suspected China; ransomware | — |

### D3. Software supply chain
| Incident | When | Ecosystem | Hunt |
|---|---|---|---|
| GlassWorm waves | Jan–Apr | Open VSX / VS Code | H33 |
| Clinejection (cline@2.3.0) | Feb | npm via prompt injection in GitHub issue | H31, H35 |
| TeamPCP: Trivy → KICS → LiteLLM → Telnyx → Bitwarden CLI | Mar–Apr | GitHub Actions, PyPI, npm, Docker Hub, Open VSX | H31, H32 |
| CanisterWorm / CanisterSprawl | Mar–Apr | npm, PyPI | H32 |
| Axios 1.14.1 / 0.30.4 | 03-31 | npm (DPRK) | H32 |
| PyTorch Lightning 2.6.2/2.6.3 | 04-30 | PyPI | H32 |
| Mini Shai-Hulud / TanStack (373 versions) | 05-11 | npm (valid provenance) | H31, H32 |
| actions-cool/issues-helper tag repoint; durabletask | 05-18/19 | GitHub Actions, PyPI | H31, H32 |
| Miasma (@redhat-cloud-services) | 06-01 | npm | H32 |
| Hades (26 PyPI pkgs), IronWorm (50+ npm) | Jun | PyPI, npm | H32 |
| ChainDrop (868–1,300+ pkgs) | ~08-04 | npm via legitimate pipelines | H31, H32 |
| GhostAction / Gheist (30,000+ repos) | Sep–Oct | GitHub Actions | H31 |
| Arch AUR (400+ hijacked packages; eBPF rootkit) | from 06-11 | Linux | H13 |
| Chrome extensions (QuickLens, fake AI extensions, DarkSpectre 8.8M users) | 2026 | Browser | H33 |
| OpenClaw / ClawHub malicious skills (341+) | Feb–May | AI agent skills | H35 |

### D4. Insider / DPRK IT workers
Huntress cases (Australian healthcare firm, financial services firm using PiKVM, face-swapped hire flagged on day 13); FBI investigation of a federal contractor; multiple sentencings (Wang & Wang: 100+ companies); joint advisory from about a dozen governments (late Jul). → H37

---

## E. Cloud, identity, AI and endpoint techniques trending in 2026
| Area | Technique | Hunt |
|---|---|---|
| Identity | Kerberos relay via DNS CNAME to AD CS; RC4 deprecation; dMSA abuse; SyncJacking | H24, H25 |
| Cloud | CI-stolen keys used within hours; cryptomining in <10 min; SSE-C / blob encryption-scope ransomware; agentic service-principal destruction | H27, H28 |
| Kubernetes | ingress-nginx annotation injection (CVE-2026-1580/24512/24513/24514/4342) | H30 |
| AI | MCP CVE wave, agentjacking via Sentry MCP, exposed Ollama/ComfyUI hijacking, NadMesh botnet, LLM-querying malware | H34, H35 |
| Endpoint | ~90 EDR killers (54 BYOVD); RMM abuse up 277%; WSL for Linux encryptors; LOLBin chains | H17, H18, H20 |
| Email | Direct Send; Teams vishing; CAPTCHA-gated SVG phish | H18, H36 |

---

## F. Gaps in this catalog (do a follow-up pull)
- **December 2026 Patch Tuesday (12-08).** Add it when released.
- **Primary vendor reports not read.** Talos, Unit 42, Volexity, CrowdStrike, Sophos, Huntress, DFIR Report. Pull their IOCs before hunting H01, H03, H04, H06 and H38.
- **CISA STIX IOCs:** AA26-222A (Gunra), AA26-293A (SafePay), the Medusa update, and ic3.gov CSA/2026/260423 and 260918.
- **No 2026 findings:** new AD CS ESC variants, Windows Sandbox/App-V abuse, NetBird abuse, Slack abuse.
