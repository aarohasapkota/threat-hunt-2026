# Threat Actors and Campaigns Disclosed in 2026 (Jan-Dec 2026)

Compiled 2026-12-04 from web research. Confidence key: [V] = read from a fetched page that cites the primary report; [S] = search-result summary only, primary not opened (verify before use); [U] = unverified or conflicting.
Caveat: many pages are secondary coverage (The Hacker News, SecurityWeek, Register). No ATT&CK IDs are given where the source did not give them; "(mapped)" means mapped by this compiler, not the vendor.

---------------------------------------------------------------------

## 1. Ransomware and extortion

### 1.1 Landscape (Check Point Q1 2026, published 2026-05-11) [V]
- 2,122 leak-site victims in Q1 2026; top-10 groups = 71.1%. 21 new brands appeared, 14 Q4-2025 brands vanished.
- Leaders: Qilin (338 victims, #1 third quarter running), The Gentlemen (166, +315%), LockBit 5.0 (163, +106%), Play (121), DragonForce (101), Akira (top 10), Nightspire (82), Sinobi (80, -42%), SafePay (97 to 22, leak site dark mid-March to early April), Devman (collapsed; operator "Tramp" added to Interpol wanted list Jan 2026; leak sites offline early Feb 2026).
- Other: Cl0p mass-exploited Oracle E-Business Suite (CVE-2025-61882) in Q1; Obscura (encryptor bug corrupts files >1 GB); Coinbase Cartel (DragonForce sub-brand per one source, linked to ShinyHunters by Bitdefender - conflicting).
- Flashpoint midyear [S]: Qilin 901 claimed victims, Akira 565, 0APT 550, The Gentlemen 476, DragonForce 252. Black Kite [S]: 146 active groups as of June 2026. Counts differ by method.

### 1.2 GTIG/Mandiant "Ransomware Under Pressure: TTPs in a Shifting Threat Landscape" (2026-03-16) [V]
Scope: Mandiant IR in 2025.
- Initial access: exploitation ~1/3 (VPNs, firewalls); web compromise; stolen creds ~21% (VPN/RDP, infostealer logs); VPN brute force; malvertising/SEO (fake PuTTY/RVTools installers; UNC6016 -> NITROGEN/RHYSIDA, UNC2465 -> SMOKEDHAM/AGENDA); intermediary/vendor VPN; helpdesk impersonation to Quick Assist (UNC5833 -> CLOP). Vishing not seen in ransomware cases.
- Frequently exploited CVEs: CVE-2024-55591, CVE-2024-21762, CVE-2019-6693 (Fortinet); CVE-2024-40766 (SonicWall); CVE-2024-3400 (PAN GlobalProtect); CVE-2023-4966 (Citrix); CVE-2025-53770/53771 (SharePoint); CVE-2025-31324 (SAP); CVE-2025-31161 (CrushFTP); CVE-2024-37085 (ESXi auth bypass).
- Stats: exfil in ~77% of intrusions (up from 57%); virtualization targeted in ~43% (up from 29%); REDBIKE most common family (~30%), then AGENDA, INC; Cobalt Strike ~2% (down from 11%); AdaptixC2 ~8%; other C2: Mythic, Metasploit, Havoc.
- Tools: tunnelers cloudflared (8%), SystemBC (~6%), chisel, rpivot, revsocks; RMM in ~24% (AnyDesk 10%, ScreenConnect, Splashtop, MeshAgent, RustDesk, Teramind, Time Doctor); Mimikatz ~18%, Veeam-Get-Creds.ps1 ~10%; Advanced IP Scanner/SoftPerfect/Angry IP (~50%); Rclone ~23-28%, MEGAsync, restic, WinSCP, AzCopy; BYOVD EDR killers TERMINATOR, WATCHDOGKILLER, WARCLAW; BitLocker abuse for encryption.
- Named clusters: UNC6357 (SharePoint -> LOCKBIT.WARLOCK), UNC2165 (CVE-2025-8088 -> MYTHICAGENT), UNC5774 (INTERLOCK via WinRM), UNC5471 (AGENDA, Run keys), UNC6276 (ESXi firewall disabled, SYSTEMBC.LINUX), UNC5495 (BABUK.MARIO on ESXi), UNC6098 (SQL Import/Export Wizard exfil), TridentLocker (CrushFTP preview hijack).
- Hunt-worthy artifacts (verbatim from source):
  - `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`
  - `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f` and `...\Real-Time Protection /v DisableRealtimeMonitoring ...`
  - Tunneler persistence: `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system`
  - AD exports to `C:\Users\Public\Music\users.csv` / `AllWindows.csv`; scheduled tasks mimicking `\Microsoft\Update`; renamed binaries ("rsync", "filerw").
  - RDP used in ~85% of intrusions for lateral movement; PsExec/WinRM/WMIC/SMBExec; SSH enabled on ESXi via vCenter/Prism; Cisco CIMC virtual media abused to overwrite a Cohesity cluster (RansomHub).
  - Anti-recovery: VM shutdown, snapshot/VSS deletion, backup volume deletion, wevtutil log clearing.

### 1.3 The Gentlemen (Storm-2697 / GOLD SHERWOOD / Phantom Mantis; admin "hastalamuerte"/LARVA-368 per secondary sources)
- Sources: Microsoft Threat Intelligence 2026-05-28 [V]; Check Point Q1 [V]; Unit 42, Sophos, Barracuda (2026-08-17), Acronis [S].
- Launched Sept 2025; RaaS; affiliates recruited via BreachForums partnership (Microsoft). Founder reportedly ex-Qilin (Check Point; payout dispute ~$48k - single-source detail).
- Initial access (Check Point): stockpile of ~14,700 pre-exploited FortiGate devices (CVE-2024-55591) plus ~969 brute-forced FortiGate VPN creds. Microsoft's post did not describe initial access.
- Targeting: only 13.3% US; Thailand, Brazil, India heavy; peak 82 victims Feb 2026. Sectors per Unit 42 title: hospitality/retail.
- Windows encryptor: Go, Garble-obfuscated; per-file ephemeral Curve25519 + XChaCha20; self-propagating; separate C encryptor for ESXi. Extension `.umc16h`; note `README-GENTLEMEN.txt`; footer markers `--eph`, `GENTLEMEN`.
- Execution needs `--password <build-specific>` (sample: `9VoAvR7G`); flags `--spread --full --system --shares --fast/--superfast/--ultrafast --wipe --keep --silent`.
- Hunt artifacts [V]: scheduled task `gentlemen_system` (SYSTEM), persistence tasks `UpdateSystem`/`UpdateUser`, Run values `GupdateS` (HKLM)/`GupdateU` (HKCU); spread tasks `DefU`, `UpdateGU`, `UpdateGU2`; services `DefSvc`, `UpdateSvc`, `UpdateSvc2`; hidden SMB share `share$` with anonymous access; `C:\Temp\psexec.exe` (`-h -c -f`); copies to `C$\Temp`; Defender exclusion of `C:\` via PowerShell; `vssadmin`/`wmic` shadow delete; `wevtutil` clears; `takeown`/`icacls` Everyone full control; remote SMB1 enablement; enabling `fdrespub`, `fdPHost`, `SSDPSRV`, `upnphost`; `%TEMP%\gentlemen.bmp` wallpaper; self-delete .bat; `wipefile.tmp`. SHA-256 encryptor `22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67`.
- ATT&CK (mapped by Microsoft-article compiler): T1486, T1490, T1562.001, T1562.004, T1070.001/.003/.004, T1053.005, T1543.003, T1547.001, T1489, T1222.001, T1021.002/.006, T1047, T1569.002, T1027.
- A custom Go backdoor, "GentleKiller" EDR killer and a suspected zero-day are reported by secondary sources only [S/U].

### 1.4 Qilin
- #1 by volume 2026 (Check Point, Flashpoint). Q3-2025 South Korea financial campaign (30 orgs). Initial access per NCC Group via CSO: edge-device vulns and VPN credentials [S]. No 2026 primary TTP report fetched; see GTIG report above for family-level TTPs (Qilin listed among RaaS brands).

### 1.5 Akira
- 2026: heavy SonicWall SSL-VPN usage (CVE-2024-40766, credential reuse, OTP-MFA accounts targeted) - Arctic Wolf/Rapid7 (2025 origin), Cynet 1H-2026 report claims every Akira host breach it root-caused in 1H 2026 entered via SonicWall SSL-VPN, 299 claimed victims in 1H 2026 [S]. Exfil in ~2 hours in some incidents; new admin accounts; Datto RMM on a DC (joint advisory update, Nov 2025). $244M proceeds per CISA/Coveware cited by Check Point. Sector focus consumer goods (23.9%) and industrial mfg (17.8%).

### 1.6 Gunra - CISA/FBI #StopRansomware AA26-222A (2026-08-10) [S]
- Co-sealed by FBI, CISA, DC3, NSA, USSS, Korea National Police. Conti-source-derived; RaaS in 2026; double extortion; healthcare heavy.
- Initial access: edge infra (VPN, firewall, RDP); FortiOS/FortiProxy CVE-2024-55591 and CVE-2025-24472; SSL-VPN admin account with default creds and no lockout.
- Post-exploit: credential dumping, OpenSSH tunnels, 7-Zip, Rclone, FileZilla, RATs; collects SharePoint/OneDrive/DB/email; deletes logs/history, VSS. IOCs published as STIX (ic3.gov CSA/2026/260810.pdf).

### 1.7 SafePay - CISA/FBI AA26-293A (2026-10-20) [S]
- Private (no affiliates) group since Aug 2024; 600+ victims; NA, SA, EU, AU.
- Initial access: stolen/guessed creds, brute force, phished accounts, VPN/firewall CVEs via automated scripts; RDP lateral movement; credential hunting for admin. Check advisory for IOCs.

### 1.8 Medusa advisory update (AA25-071A, updated 2026-08-18; CISA/FBI/HHS) [S]
- Added STIX files and updated access/LOTL TTPs (details not retrieved).

### 1.9 LockBit 5.0, DragonForce, Play, Nightspire, Cl0p [V via Check Point]
- LockBit 5.0: relaunched Sept 2025 on RAMP; Windows/Linux/ESXi; randomized 16-char extensions; ~$500 BTC affiliate deposit. Links: GTIG UNC6357 -> LOCKBIT.WARLOCK via SharePoint CVE-2025-53770.
- DragonForce: "cartel" branding, data-audit service for >300 GB datasets.
- Play: closed group, 85% US. Nightspire: OneDrive cloud encryption, same FortiGate CVE.
- Cl0p: Oracle EBS CVE-2025-61882 mass exploitation (Q1 2026 leak postings).

### 1.10 ShinyHunters / Scattered LAPSUS$ Hunters (SLSH) SSO vishing wave (from late Jan 2026)
- Sources: Mandiant/GTIG blog (reported 2026-01-31) [V via THN]; ZeroFox, Silent Push, Okta warnings, Nopal Cyber (May 2026) [S].
- Clusters (Mandiant): UNC6661 (IT-impersonation calls -> victim-branded credential harvest -> attacker registers own MFA device -> lateral -> SaaS exfil -> phishing from compromised mailboxes, deletes sent items; domains via NICENIC), UNC6671 (Tucows domains; Okta customer accounts; PowerShell bulk pull from SharePoint/OneDrive), UNC6240 (ShinyHunters, extortion/harassment). UNC6040 = separate June 2025 Salesforce vishing actor.
- Scale: 100+ organizations (Silent Push); targets Okta, Google, Microsoft SSO. Separate ShinyHunters campaign abusing misconfigured Salesforce Experience Cloud guest permissions [S].
- Hunt: MFA device enrollment/lifecycle events shortly after helpdesk contact; new OAuth app consent (e.g., ToogleBox Email Recall); off-hours IdP sign-ins; bulk SaaS exports; lookalike SSO domains. Mitigation: FIDO2, live-video helpdesk verification.

### 1.11 Other
- Zscaler: C2Looper (Rust backdoor, likely used by ransomware-linked actor/IAB, ClickFix delivery low-medium confidence; v2 uses GitHub C2; 2026-08-17) [S]. IOCs: 45.158.196[.]184:8888, 45.158.196[.]23:8888.
- Microsoft: "Storm-0940" tied to ARTEX agentic-AI-driven attacks (see 2.8). Initial-access-broker price fell 69% ($1,427 to $439) per Flashpoint [S].

---------------------------------------------------------------------

## 2. Nation-state APTs (2026)

### 2.1 China
- **UNC2814 / GRIDTIDE** - GTIG disruption, 2026-02-26 [V]. PRC-nexus, active since 2017; 53 orgs in 42 countries (telecom, government; Africa, Asia, Americas). GRIDTIDE: C backdoor using Google Sheets as C2 (A1 = status, A2+ = data; `batchClear` clears first 1,000 rows A-Z; URL-safe Base64; needs 16-byte key on host). Lateral via SSH, LOTL recon, systemd persistence + `nohup`, SoftEther VPN Bridge, binary `/var/tmp/xapt` (root shell on CentOS), disguised as legacy Debian tool. Targeted PII endpoints. Initial access not stated. Hunt: Google Sheets API traffic from servers, `/var/tmp/xapt`, SoftEther.
- **UNC6508 / InfiniteRed** - GTIG, SecurityWeek 2026-06-15 [V]. Targets N. American medical, academic, military research; exploits REDCap servers (likely legacy versions); InfiniteRed (dropper, upgrade interception, cred harvesting, backdoor, C2) deployed ~3 months post-intrusion; abuses email "content compliance rules" to exfiltrate mail; obfuscation networks.
- **Covert networks advisory** - NCSC UK + Five Eyes + others (10 countries), 2026-04-23 [S]; follow-up NCSC advisory 2026-10-08 [S]. China-nexus actors (Volt Typhoon KV botnet, Flax Typhoon/Integrity Tech) use compromised SOHO routers/IoT as covert infrastructure. Hunt: baseline edge-device traffic; logins from residential/SOHO IPs. (ic3.gov CSA/2026/260423.pdf)
- **Salt Typhoon (Earth Estries/GhostEmperor/UNC2286)** - Bitdefender: Azerbaijani oil & gas, Dec 2025-Feb 2026, re-deployed Deed RAT [S]. Aug 2025 joint advisory (not 2026) remains the main government reference.
- **Silver Dragon (APT41 umbrella) / GearDoor** - Check Point 2026; Google Drive C2 backdoor; SE Asia and Europe [S].
- **Twill Typhoon / FDMTP RAT** - Darktrace; APAC Sept 2025-Apr 2026; DLL sideloading [S].
- **CL-STA-1062 / TinyRCT** - Unit 42, June 2026; SE Asian government/energy [S].
- **Mustang Panda / CoolClient variant with signed rootkit** - Kaspersky, Aug 2026 [S].
- **Operation Dragon Weave** - Seqrite, June 2026; AdaptixC2 agent against Czech Republic and Taiwan [S].
- **Antino backdoor** (Outlook-abusing; Asian gov/policy orgs; Oct 2026) [S]. UNC3886/UNC5221 DIB targeting (GTIG, ~Feb 2026) [U - podcast summary only].
- NCSC UK Oct 2026 PDF "China-linked malicious actors called out by UK and international partners" [S; not read].

### 2.2 Russia
- **APT28 (Forest Blizzard/BlueDelta) - "Swallowtail" / HOOKEDGE** - Symantec via THN 2026-10-20 [V]; Recorded Future Insikt documented HOOKEDGE late Aug 2026 (Romania, Spain, Turkey targets Sep 2025-Apr 2026) [S]. Victims: law enforcement, naval shipbuilder, aircraft-engine maker in two NATO states (July-Sept 2026). Spear-phish with macro Word docs; HOOKEDGE = batch-script backdoor overlapping HEADLACE; reflective loader `ld.exe`; C2 tasking via hidden off-screen Microsoft Edge instance (T1071); early variants used webhook[.]site, later 185.82.218[.]119:443. Credential theft: pushing SSH key and SSH tunnel; PowerShell loopback listener to coerce NTLM auth; `ld.exe` dropped via curl over SSH.
- **APT28 Ukraine** (CERT-UA H1 2026): CVE-2026-21509 (Office bypass) -> COVENANT; CVE-2026-8496 (SOGo zero-click); Roundcube XSS; DarkSword/Coruna iOS exploit kits on compromised sites; CAMELSPY, BTMOB, LegionRelay (GREYVIBE) C2 91.149.221[.]118/.123:8000, 166.88.239[.]54:8000, 194.87.108[.]12/.217:8000 [V via THN].
- **APT29 / Midnight Blizzard-linked clusters** - GTIG et al., 2026-08-20 [V via THN]:
  - UNC6293 (Ice Relic sub-cluster): app-password and OAuth phishing, State Dept impersonation; small target sets.
  - UNC5976: OAuth phishing with per-domain cloud projects (>=12 domains disrupted since March 2026); HEADRUSH (rogue Excel plugin -> HTA, April 2026); Ukraine/Armenia, DIB, NGOs.
  - UNC7005 (Storm-2945): app-password phishing; device-code phishing of Microsoft and WhatsApp (WhatsApp device-link QR flow May-June 2026); Vidar and Atomic infostealers (fake "resolution in support of Ukraine" app, ~May 2026); wine/conference lures; Aug 2026 OAuth phishing with domains spoofing Finnish Operations Center.
  - CaptiveCrunch (Microsoft 2026-07-31; ReliaQuest; Lumen): captive Wi-Fi portals at hotels/airports compromised (since early May 2026), DNS poisoning, fake update prompts -> CornFlake RAT (Go) and ChocoShell/CHERRYPIE (PowerShell stealer via ClickFix, steals Chrome app-bound-encrypted cookies, M365 SSO tokens); AiTM + device-code abuse in Entra; C2 panel "FruitStone / CloudSync Console". Possible MSP compromise (Lumen). ~70 victim IPs.
  - Hunt: device-code sign-ins, app-password creation, OAuth consent to unverified cloud projects, new WhatsApp linked devices.
- **Sandworm** - ESET: destructive wipers vs Ukraine gov/energy/logistics/grain; ASEC Jan 2026: DynoWiper after FortiGate misconfig vs ~30 Polish energy sites (wind/solar) [S, secondary]. LRQA mentions "PRISMEX" campaign [U].

### 2.3 North Korea
- **Contagious Interview / Famous Chollima / WaterPlum (UNC5342, DEV#POPPER, CL-STA-0240...)** - Joint advisory Japan/US/Australia/Germany 2026-09-18 (ic3.gov CSA/2026/260918), THN 2026-09-21 [V]. 30,000+ devices, 100+ countries, 7,000+ wallets, >=$10.71M stolen. Families: BeaverTail, InvisibleFerret, FlexibleFerret, GolangGhost, PylangGhost, OtterCookie, OtterCandy, RATatouille, StoatWaffle. Lure: LinkedIn/Discord recruiter -> coding test. Laptop farms, proxy hiring (35/65 split), Astrill/Mullvad VPN exits. Hunt: Node/Python/Go spawned from "assessment" repos, remote-desktop during interviews, shared IPs among contractors. 197 malicious npm packages (OtterCookie) per secondary summary [U]. Git-hook concealment (.git/hooks) Q2 2026 [U - wiki].
- **Sapphire Sleet** - Microsoft 2026-04-16 "Dissecting Sapphire Sleet's macOS intrusion" [V via Register]. Fake Zoom support meeting -> "Zoom SDK Update.scpt" (thousands of blank lines hide code in Script Editor); runs `softwareupdate` with invalid param; cascade of `curl` fetching AppleScript stages with distinct user-agents; `osascript` credential stealer; `systemupdate.app` fake password dialog; `com.apple.cli` (Mach-O), `icloudz` backdoor (`NSCreateObjectFileImageFromMemory`); Telegram Bot API exfil; steals wallets, keychains, Notes, Telegram.
- **Axios npm supply chain compromise** - 2026-03-31; Microsoft 2026-04-01 attributes to Sapphire Sleet [V]. Axios 1.14.1 and 0.30.4 added `plain-crypto-js@4.2.1` with postinstall `node setup.js`; C2 sfrclak[.]com:8000 (142.11.206[.]73); macOS `/Library/Caches/com.apple.act.mond`; Windows `%TEMP%\6202033.vbs/.ps1`, `%PROGRAMDATA%\wt.exe` (renamed PowerShell), `system.bat`, Run key `MicrosoftUpdate`; Linux `/tmp/ld.py`; POST ids `packages.npm.org/product0|1|2`.
- CrowdStrike split Labyrinth Chollima into three groups (Jan 2026) and Google began NEPTUNE-scheme renaming (July 2026) [U - single secondary source].

### 2.4 Iran (note: Trellix says capabilities degraded after US/Israel strikes late Feb 2026 [S])
- **MuddyWater / Seedworm** - Symantec/Carbon Black (Mar 2026): US intrusions from early Feb 2026 with Dindoor, Fakeset, Stagecomp, Darkcomp [S]. Group-IB "Operation Olalampo" (late Jan 2026, MENA; CHAR, GhostFetch, HTTP_VIP, GhostBackDoor; Telegram C2) [S].
- **MuddyWater DLL sideloading** - THN 2026-05-26 [V] (Symantec, Huntress, Group-IB, Gambit): signed `fmapp.exe` loads `fmapp.dll`; signed `sentinelmemoryscanner.exe` loads `sentinelagentcore.dll`; embedded ChromElevator (Chromium App-Bound Encryption bypass); Node.js (`node.exe`) -> PowerShell recon, SAM theft, SOCKS5 reverse proxy; C2 157.20.182[.]49; staging at sendit[.]sh; at least 9 orgs in 9 countries (S. Korean electronics maker Feb 2026, Middle East airport). Separate MOIS-linked "Ababil of Minab" campaign (Mar-Apr 2026): FileFiend, RAR to web root, proxychains, destructive actions (partition/backup deletion) at >=2 US victims.
- KELA (July 2026) names MuddyWater, APT42, Prince of Persia, APT34 as most active [S].

---------------------------------------------------------------------

## 3. Initial access trends 2026

- **Tycoon2FA takedown (2026-03-04)** - Microsoft + Europol + partners; 330 domains seized; ~96,000 victims since 2023 [S]. Microsoft Q3 report [V]: related phishing fell from 8.9M (Feb) to ~21,000 (Jul), -99.8%. Microsoft names Storm-1747 (Tycoon2FA actor) and YAM Store / Storm-3119 (phishing kit marketplace, Oct 2026 post) [S]. Successor kits not confirmed.
- **Microsoft email landscape Q3 2026 (2026-11-05)** [V]:
  - Device-code phishing: "Salary Review" lure Aug 19-20, 10,000+ users/4,800 orgs (law firms); DOCX with QR code `Your-Q3-Compensation-Summary.docx`; sender smtp@wekash[.]net via SES; host splace[.]co[.]za; user enters code at microsoft.com/devicelogin.
  - Agent Tesla Spanish-language PO/payroll campaign (Sept 21): RAR `.pdf.uu` -> JS -> `Lincoln.ps1` from Firebase Storage; sender carloxmextos[.]org (SPF/DKIM/DMARC pass).
  - QR phishing 12.1M (-67% QoQ); CAPTCHA-gated phishing rebounding via SVG attachments (65% of attacks in Aug); ~94-96% of payload attacks aim at credential theft; ~141,000 malicious Teams call attempts; Teams vishing displays ordinary personal names (88%) rather than "help desk".
- **ClickFix / InstallFix evolution**:
  - THN 2026-03-16 [V]: MacSync (macOS, Feb 2026 variant, in-memory AppleScript), Atomic, SHub, Amatera; Windows: Alien, ModeloRAT, Remcos, CastleRAT (CastleLoader; MSI installs Deno), StealC, Vidar. InstallFix lures (fake Claude Code install command -> PowerShell -> HTA/Chrome extension); KongTuke (404 TDS/TAG-124) PowerShell staged via DNS TXT; CrashFix malicious extensions; 250+ compromised WordPress sites with fake Cloudflare check; hosting on ChatGPT shared chats, Google Sites, Cloudflare Pages.
  - Microsoft nslookup-DNS payload variant; Atos `net use` WebDAV variant [S]. Menlo: server-side polymorphic ClickFix delivering Vidar/DeerStealer from ~Mar 25 2026 [S]. RHISAC: ClickFix top delivery technique Mar-May 2026; TELEPUZ modular malware [S]. DeepLoad (July), ClickLock Stealer (Oct, macOS) [S]. Chrome hardened against ClickFix late 2026 [S/U].
  - Hunt: Run dialog / `explorer`-parent PowerShell with clipboard pastes; `nslookup` piped to `iex`; `net use \\...\webdav`; Terminal `curl | sh` with password prompt.
- **Infostealers**: Lumma rebuilt C2 by Feb 2026 (Bitdefender); Rhadamanthys successor; Vidar 2.0 (Oct 2025) dominant; Operation Endgame hit Amadey/StealC infra June 15-19, 2026; Flashpoint: 7.4M infected devices H1 2026 (+27%) [S].
- **Help-desk/SSO vishing**: see 1.10 (SLSH). Teams vishing: Microsoft Q2/Q3 reports.
- **OAuth/device-code/app-password abuse by Russian clusters**: see 2.2.
- **AI-enabled access**: Microsoft 2026-11-05 [V]: ARTEX agentic framework scrapes public GitHub for secrets (from Aug 2026), service-principal sign-ins to Entra from 2026-10-28; IPs 199.19.77[.]84, 199.19.77[.]18 (Tor), 65.87.223[.]26, 157.22.126[.]128; Key Vault exfil in 5 minutes; failed-then-retried ARM calls with correct API versions. GTIG: AI-developed zero-day (2026-05-11), agentic pentest tool abuse (2026-11-16) [S].
- **Supply chain**: Axios npm (2.3); Contagious Interview npm packages.
- **Edge devices**: dominant ransomware vector (1.2, 1.3, 1.5, 1.6).

---------------------------------------------------------------------

## 4. Notable new malware / frameworks in 2026
| Name | Source/date | Notes |
|---|---|---|
| GRIDTIDE | GTIG 2026-02-26 [V] | Google Sheets C2 backdoor (Linux) |
| InfiniteRed | GTIG 2026-06 [V] | UNC6508 REDCap implant |
| HOOKEDGE | Recorded Future/Symantec Aug-Oct 2026 [V/S] | APT28 batch backdoor, hidden-Edge C2 |
| CornFlake RAT, ChocoShell/CHERRYPIE | Microsoft 2026-07-31 [V via THN] | CaptiveCrunch; LLM-generated PowerShell stealer suspected |
| HEADRUSH | GTIG 2026-04 [V via THN] | Rogue Excel plugin -> HTA |
| C2Looper | Zscaler 2026-08-17 [S] | Rust backdoor, GitHub C2 v2 |
| GearDoor | Check Point [S] | Google Drive C2 (Silver Dragon) |
| TinyRCT, FDMTP, CoolClient (rootkit variant), Antino | Unit 42/Darktrace/Kaspersky [S] | China-nexus |
| Dindoor, Fakeset, Stagecomp, Darkcomp, GhostFetch, FileFiend | Symantec/Group-IB 2026 [S/V] | MuddyWater/MOIS |
| The Gentlemen encryptor (Go, self-propagating) | Microsoft 2026-05-28 [V] | see 1.3 |
| LockBit 5.0, Gunra, Obscura | 2025-26 [V/S] | ransomware |
| MacSync (Feb 2026 variant), ClickLock, DeepLoad, TELEPUZ, CrashFix | Sophos/THN/RHISAC [S] | ClickFix payloads |
| AdaptixC2 | GTIG (8% of IR) [V]; Seqrite Dragon Weave [S] | Cobalt Strike alternative |
| ARTEX | Microsoft 2026-11-05 [V] | agentic offensive AI framework |
| DarkSword / Coruna iOS exploit kits | THN 2026-10 [V via THN] | watering holes on Ukrainian sites |

---------------------------------------------------------------------

## Coverage gaps (not researched or not retrievable)
No primary pages were retrieved for CrowdStrike, Unit 42, Talos, SentinelOne, Sophos, Proofpoint, ESET, Kaspersky, Huntress, Red Canary, DFIR Report, ASD, or most CISA advisory texts; their 2026 output is represented only through secondary mentions. Recommended next pulls: ic3.gov CSA/2026/260810.pdf, 260918, 260423; CISA AA26-293A; Mandiant ShinyHunters blog; Microsoft Sapphire Sleet post; DFIR Report and Huntress 2026 intrusion write-ups.

## Sources
- https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://thehackernews.com/2026/08/suspected-russian-hackers-abuse-google.html
- https://cloud.google.com/blog/topics/threat-intelligence/distinct-clusters-target-individuals-of-interest-to-russia
- https://securityaffairs.com/188521/apt/google-gtig-disrupted-china-linked-apt-unc2814-halting-attacks-on-53-orgs-in-42-countries.html
- https://www.securityweek.com/chinese-hackers-target-medical-military-and-ai-research-in-north-america/
- https://thehackernews.com/2026/01/mandiant-finds-shinyhunters-using.html
- https://thehackernews.com/2026/05/muddywater-uses-dll-side-loading-in.html
- https://www.helpnetsecurity.com/2026/03/06/seedworm-muddywater-backdoors-victims/
- https://group-ib.com/blog/muddywater-operation-olalampo
- https://trellix.com/blogs/research/the-iranian-cyber-capability-2026
- https://thehackernews.com/2026/09/contagious-interview-campaign.html
- https://thehackernews.com/2026/10/russian-apt28-breaches-nato-naval.html
- https://thehackernews.com/2026/03/clickfix-campaigns-spread-macsync-macos.html
- https://microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
- https://microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor
- https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios
- https://www.theregister.com/2026/04/16/north_korea_social_engineering_macos/
- https://blogs.microsoft.com/on-the-issues/2026/03/04/how-a-global-coalition-disrupted-tycoon/
- https://www.ic3.gov/CSA/2026/260810.pdf (Gunra AA26-222A)
- https://www.ic3.gov/CSA/2026/260423.pdf (China-nexus covert networks)
- https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/defending-against-china-nexus-covert-networks-of-compromised-devices
- https://www.ncsc.gov.uk/news/ncsc-and-partners-issue-advice-to-counter-china-linked-campaign-targeting-thousands-of-devices
- https://www.cybersecuritydive.com/news/fbi-cisa-warn-safepay-ransomware-threat-critical-infrastructure/833589/ (SafePay AA26-293A)
- https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4258863 (Medusa update)
- https://www.cynet.com/blog/2026-1h-echo-insights-the-anatomy-of-an-akira-intrusion/
- https://www.zscaler.com/blogs/security-research/c2looper-new-backdoor-likely-tied-ransomware-github-c2
- https://research.checkpoint.com/2026/silver-dragon-targets-organizations-in-southeast-asia-and-europe/
- https://thehackernews.com/2026/06/amadey-and-stealc-malware-network.html
- https://helpnetsecurity.com/2026/07/24/ransomware-attack-trends-2026-report
- https://www.kelacyber.com/blog/irans-apts-us-enterprise-2026/
