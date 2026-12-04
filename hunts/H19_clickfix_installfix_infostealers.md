# H19 — ClickFix, FileFix and InstallFix delivery of infostealers on Windows

| Field | Value |
|---|---|
| Hunt ID | H19 |
| Category | Endpoint |
| Priority | **P1** |
| Intel basis | ClickFix as top delivery technique Mar–May 2026 (RHISAC); THN 2026-03-16 roundup (InstallFix with fake Claude Code install command, CastleLoader with MSI installing Deno, KongTuke nslookup DNS-TXT staging, CrashFix extensions, 250+ compromised WordPress sites with fake Cloudflare check, lures hosted on ChatGPT shared chats, Google Sites, Cloudflare Pages); Microsoft nslookup DNS payload variant and Atos `net use` WebDAV variant; Menlo server-side polymorphic ClickFix delivering Vidar/DeerStealer (from ~2026-03-25); Zscaler C2Looper (2026-08-17); CaptiveCrunch / ChocoShell (Microsoft 2026-07-31). Refs: `research/03 §1.11, §2.2, §3`; `research/04` (QuickLens extension) |
| Intel confidence | Medium. The THN 2026-03-16 article is marked verified in the research; the Microsoft nslookup variant, Atos WebDAV variant, Menlo, RHISAC, TELEPUZ, DeepLoad and C2Looper details are secondary [S]. "Chrome hardened against ClickFix late 2026" is [S/U]. |
| Preconditions | Windows endpoints with browsers and users who can open the Run dialog (Win+R) or paste into PowerShell/Terminal; Defender XDR or Sysmon with command lines and registry events; Entra ID sign-in logs for the stolen-session follow-on. |
| Time window | 2026-02-01 → today (ClickFix top technique from March 2026; Lumma rebuilt C2 by Feb 2026). RunMRU look-back: whole profile history. |

## 1. Hypothesis
One or more of our users has been lured by a fake CAPTCHA, a fake "fix", a fake CrashFix browser prompt or a fake developer install page (InstallFix) into pasting a command into the Run dialog, PowerShell or Terminal. The command ran a loader (PowerShell, `mshta`, `nslookup` DNS-TXT, `net use` WebDAV, MSI installing Deno) that deployed an infostealer (Lumma, Vidar, StealC, DeerStealer, Amatera, CastleLoader family, ChocoShell) or a backdoor (C2Looper), which then stole browser credentials and cookies. This would be visible as `explorer.exe`-parented PowerShell with an encoded or download command, a RunMRU entry containing a command, browser credential-store access by a non-browser process, and later a stolen-session sign-in to Entra or SaaS from a new IP.

## 2. Threat intel summary
- **Prevalence:** ClickFix was the top delivery technique Mar–May 2026 (RHISAC) [S]. Flashpoint counts 7.4M infected devices in H1 2026 (+27%) [S]. Operation Endgame hit Amadey/StealC infrastructure 2026-06-15 to 06-19, so expect rebuilt infrastructure rather than absence [S]. Lumma rebuilt C2 by Feb 2026 (Bitdefender).
- **Windows payloads (THN 2026-03-16):** Alien, ModeloRAT, Remcos, CastleRAT via CastleLoader (an MSI installs Deno), StealC, Vidar, Amatera. KongTuke (404 TDS/TAG-124) stages PowerShell through DNS TXT records.
- **InstallFix:** fake install pages for developer tools (a fake Claude Code install command) lead to PowerShell, then an HTA or Chrome extension. CrashFix uses malicious browser extensions that fake a crash and tell the user to run a "fix".
- **Variants [S]:** Microsoft's nslookup variant (the pasted command queries an attacker DNS server and pipes the TXT answer to `iex`); Atos' `net use` WebDAV variant (mounts an attacker WebDAV share and runs a file from it). Menlo: server-side polymorphic ClickFix delivering Vidar and DeerStealer from ~2026-03-25. Also seen: TELEPUZ modular malware, DeepLoad (July) [S].
- **Hosting of lures:** 250+ compromised WordPress sites with a fake Cloudflare check, ChatGPT shared chats, Google Sites, Cloudflare Pages.
- **C2Looper** (Zscaler, 2026-08-17): Rust backdoor, likely used by a ransomware-linked actor or access broker; ClickFix delivery at low to medium confidence; v2 uses GitHub for C2. IOCs: `45.158.196[.]184:8888`, `45.158.196[.]23:8888` [S].
- **CaptiveCrunch** (Microsoft 2026-07-31, ReliaQuest, Lumen): compromised captive Wi-Fi portals, fake update prompts, CornFlake RAT (Go) and ChocoShell/CHERRYPIE (PowerShell stealer delivered via ClickFix) that steals Chrome app-bound-encrypted cookies and M365 SSO tokens; AiTM and device-code abuse in Entra afterwards.
- **After the stealer:** access brokers sell logs; Mandiant counts stolen credentials in ~21% of ransomware initial access (VPN/RDP, infostealer logs).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1189 Drive-by Compromise | User lands on a compromised WordPress site, fake CAPTCHA, fake developer install page or malicious extension prompt |
| 2 | Execution | T1204.004 Malicious Copy and Paste | Page copies a command to the clipboard; user pastes it in Win+R, PowerShell or Terminal (`explorer.exe` → `powershell.exe`) |
| 3 | Execution | T1059.001 PowerShell | `powershell -w hidden -c iex (irm ...)` or an `nslookup`-fed `iex` |
| 4 | Execution / Defense Evasion | T1218.005 Mshta | `mshta https://...` loads an HTA (InstallFix chain) |
| 5 | Command and Control | T1071.004 DNS, T1105 Ingress Tool Transfer | `nslookup -q=TXT` response used as payload; or `net use`/WebDAV and `curl` to fetch an EXE/MSI/Deno |
| 6 | Persistence | T1176.001 Browser Extensions | CrashFix extension or malicious extension installed; Run key for the loader |
| 7 | Credential Access | T1555.003 Credentials from Web Browsers, T1539 Steal Web Session Cookie | Stealer reads Chrome/Edge `Login Data`, `Cookies`, `Local State`; app-bound-encryption bypass (ChocoShell) |
| 8 | Command and Control | T1102 Web Service | Backdoor uses GitHub (C2Looper v2) or other public service for C2; direct IP:8888 in v1 |
| 9 | Initial Access (cloud) | T1078.004 Cloud Accounts | Replay stolen cookie/tokens to Entra/M365/SaaS from a new IP, bypassing MFA |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Process telemetry | `DeviceProcessEvents`, Sysmon 1, Security 4688 with command line | 2–5 |
| Registry | `DeviceRegistryEvents`, Sysmon 12/13 (RunMRU, Run keys, TypedURLs) | 2, 6 |
| File events | `DeviceFileEvents`, Sysmon 11, 15 | 5, 7 |
| Browser store access | `DeviceFileEvents`/`DeviceEvents` file read events on `Login Data`, `Cookies`, `Local State`; Sysmon 10 | 7 |
| Network / DNS | `DeviceNetworkEvents`, Sysmon 3/22, DNS server logs, proxy logs | 3, 5, 8 |
| Browser extensions | Defender for Endpoint browser-extension inventory (`DeviceTvmBrowserExtensions`), Intune | 6 |
| Entra | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | 9 |
| Email/URL | `EmailUrlInfo`, `UrlClickEvents` (lures by mail) | 1 |

## 5. What to look for (detailed)
**Step 2 — paste-and-run**
- Run dialog: the command appears in `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` (values `a`, `b`, ..., `MRUList`). Legitimate entries look like `cmd`, `notepad`, `\\server\share`. Hits contain `powershell`, `mshta`, `cmd /c`, `curl`, `http`, `iex`, `irm`, `-enc`, `net use`, `nslookup`, or a very long string. Sysmon 13 or `DeviceRegistryEvents` shows it being written live.
- Process tree: `explorer.exe` → `powershell.exe`/`cmd.exe`/`mshta.exe`/`wscript.exe`/`curl.exe` with a command line holding `http`/`iex`/`Invoke-Expression`/`-w hidden`/`-WindowStyle Hidden`/`-ep bypass`/`-enc`. When pasted in the Run dialog the parent is `explorer.exe`; when pasted into Terminal it is `WindowsTerminal.exe`/`OpenConsole.exe`; FileFix variants use the browser file-upload address bar and a command in a path-like string.
- Command-line text often starts with a fake human-verification comment, for example `# I am not a robot - reCAPTCHA Verification ID: ...` (generic ClickFix tradecraft, not from the research). Search `ProcessCommandLine` for `captcha`, `verification`, `human`, `robot`, `Cloudflare`.
- Browser as the parent: `chrome.exe`/`msedge.exe` → `powershell.exe`/`mshta.exe`/`cmd.exe` (CrashFix extension or protocol-handler launch).

**Step 3–5 — payload retrieval variants**
- nslookup DNS-TXT: `nslookup` with `-type=TXT`/`-q=TXT`/`-querytype=txt` and a custom DNS server argument, output piped or captured into `iex`/`Invoke-Expression`. Sysmon 22 or DNS logs: TXT queries (type 16) for a recently registered domain from a workstation that normally never queries TXT. DNS server logs: unusually long TXT responses.
- `net use \\<host>@SSL\DavWWWRoot\...` or `net use * http://...` followed by running a file from `\\<host>@SSL\`; `WebClient` service start on a workstation. `DeviceNetworkEvents` to port 80/443 from `svchost.exe` (WebClient/WebDAV) to non-corporate hosts.
- `mshta.exe` with a URL argument (InstallFix HTA), `mshta` parent of `powershell.exe`.
- MSI that installs Deno (CastleLoader chain): `msiexec /i ... /qn` followed by `deno.exe` (or `deno` in `%LOCALAPPDATA%`/`%APPDATA%`) running a `.js`/`.ts` with `run -A` or `--allow-all`; `deno.exe` spawning PowerShell or making outbound connections on a user endpoint where Deno is not used by developers.
- Download-and-run: `curl.exe`/`bitsadmin`/`certutil -urlcache`/`Invoke-WebRequest`/`irm` writing an EXE/DLL/MSI/ZIP to `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `C:\ProgramData`, `C:\Users\Public`, followed by execution within 60 s.
- InstallFix specifically: a developer/engineer host where the first command line containing the product name (for example a fake `claude` install one-liner) has a non-vendor domain. Compare the domain to the vendor's documented install host.

**Step 6 — persistence and extensions**
- New Run keys (`HKCU\...\Run`, `HKLM\...\Run`), scheduled tasks and startup-folder shortcuts created by the loader within minutes.
- Extension IDs not on the enterprise allow-list, installed outside the managed store; the extension is force-installed via `ExtensionInstallForcelist` policy changes in `HKCU`/`HKLM\SOFTWARE\Policies\Google\Chrome` or `Microsoft\Edge`; QuickLens (a Chrome extension whose ownership transfer led to a ClickFix plus stealer, per `research/04`).

**Step 7 — stealer behaviour**
- Non-browser processes reading `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data`, `...\Network\Cookies`, `...\Local State`, and the Edge, Brave, Firefox equivalents (`logins.json`, `key4.db`, `cookies.sqlite`), plus crypto-wallet extension folders. Typical stealers copy `Login Data` to `%TEMP%` first.
- App-bound-encryption bypass attempts (ChocoShell steals Chrome ABE cookies): processes injecting into or launching `chrome.exe` with `--remote-debugging-port`, `--disable-features=...`, `--headless`, or running `elevation_service` COM calls from unexpected processes. MuddyWater's ChromElevator in the research is the same class (not related to this campaign).
- Archive creation (`.zip`, `.7z`) of browser data, then POST to a remote host; Telegram API or Discord webhook traffic from an unsigned process.

**Step 8 — C2**
- C2Looper v1: outbound TCP to `45.158.196[.]184:8888` or `45.158.196[.]23:8888` (research IOCs). v2: repeated requests to `api.github.com`/`raw.githubusercontent.com`/gist endpoints from an unsigned binary that is not git or a developer tool. Beaconing at fixed intervals.
- Rust binaries in `%APPDATA%` or `%LOCALAPPDATA%` with random names; a new process in a user path making periodic outbound connections.

**Step 9 — stolen-session follow-on (Entra)**
- Sign-ins for the victim user from a new ASN/country within hours to days after the endpoint event, without an MFA prompt (token replay), `AuthenticationRequirement` single-factor with a `Token issuer` or `ClientAppUsed` of "Browser"; non-interactive sign-ins from the same IP; `UserAgent` that differs from the endpoint's browser; `AADUserRiskEvents` `anomalousToken`, `unfamiliarFeatures`, `tokenIssuerAnomaly`; sign-in `DeviceDetail` not managed/compliant for a user who normally uses a managed device.
- Then inbox rules, MailItemsAccessed bursts, new MFA methods and device registrations (see H22 for those queries).

## 6. Hunt queries
**Q1 — RunMRU entries that contain commands (KQL / Defender XDR)**
```kql
DeviceRegistryEvents
| where Timestamp > ago(90d)
| where RegistryKey has @"\Explorer\RunMRU" and ActionType in ("RegistryValueSet","RegistryKeyCreated")
| where RegistryValueName != "MRUList"
| where RegistryValueData has_any ("powershell","pwsh","mshta","cmd /c","cmd.exe /c","curl","http","iex","irm","Invoke-","-enc","-w hidden","net use","nslookup","wscript","cscript","rundll32","bitsadmin","certutil")
| project Timestamp, DeviceName, InitiatingProcessAccountName, RegistryValueData, InitiatingProcessFileName
| order by Timestamp asc
```
How to read: every row is a command typed or pasted into the Run box. Real use is short (`cmd`, `services.msc`). A long PowerShell or `mshta` string is almost always ClickFix. Take the DeviceName/time and run Q2 for the process chain.

**Q2 — explorer/browser/terminal → script-host with download or hidden flags (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where InitiatingProcessFileName in~ ("explorer.exe","WindowsTerminal.exe","OpenConsole.exe","chrome.exe","msedge.exe","firefox.exe")
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","mshta.exe","wscript.exe","cscript.exe","curl.exe","msiexec.exe")
| where ProcessCommandLine has_any ("http://","https://","iex","Invoke-Expression","irm ","iwr ","DownloadString","DownloadFile","-enc","-EncodedCommand","-w hidden","-WindowStyle Hidden","captcha","verification","robot","net use","nslookup","/i http")
| where not(InitiatingProcessFileName =~ "explorer.exe" and ProcessCommandLine has_any ("Program Files","Teams","OneDrive"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read: pasted commands show `explorer.exe` (Run box) or a terminal host as parent. Developers using Terminal will produce some rows; check if the URL is a known tool source. Hidden-window PowerShell with a URL from `explorer.exe` is high confidence.

**Q3 — nslookup TXT and `net use` WebDAV variants (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where (FileName =~ "nslookup.exe" and ProcessCommandLine has_any ("-type=txt","-q=txt","-querytype=txt","-type=TXT","-q=TXT"))
   or (ProcessCommandLine has "nslookup" and ProcessCommandLine has_any ("iex","Invoke-Expression","| powershell","-q=txt","-type=txt"))
   or (FileName in~ ("net.exe","net1.exe") and ProcessCommandLine has "use" and ProcessCommandLine has_any ("@SSL","DavWWWRoot","http://","https://"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
How to read: a workstation running nslookup with a TXT query against an external resolver, or mapping a WebDAV share over HTTP(S), is rare. Follow the next processes for the same `DeviceId` within 2 minutes for the payload.

**Q4 — non-browser reads of browser credential stores (KQL / Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(90d)
| where FolderPath has_any (@"\Google\Chrome\User Data",@"\Microsoft\Edge\User Data",@"\BraveSoftware",@"\Mozilla\Firefox\Profiles")
| where FileName in~ ("Login Data","Cookies","Local State","Web Data","logins.json","key4.db","cookies.sqlite")
| where InitiatingProcessFileName !in~ ("chrome.exe","msedge.exe","firefox.exe","brave.exe","elevation_service.exe","GoogleUpdate.exe","MicrosoftEdgeUpdate.exe","MsMpEng.exe")
| where InitiatingProcessFolderPath !startswith @"c:\program files"
| summarize Files=dcount(FileName), Names=make_set(FileName), First=min(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256
| where Files >= 2
| order by First asc
```
How to read: an unsigned process in a user-writable path that touches two or more credential store files is almost certainly a stealer. Backup and EDR tools may show up; allow-list by hash after review. `DeviceFileEvents` may not log reads on all tenants; if empty, use Sysmon 10/11 or the EDR's "sensitive file access" alerts.

**Q5 — C2Looper IOCs, Deno and GitHub-style C2 from unusual processes (KQL / Defender XDR)**
```kql
let iocIps = dynamic(["45.158.196.184","45.158.196.23"]);
let ioc = DeviceNetworkEvents | where Timestamp > ago(180d) | where RemoteIP in (iocIps) or (RemotePort == 8888 and RemoteIP startswith "45.158.196.")
  | project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, Why="C2Looper IOC";
let deno = DeviceProcessEvents | where Timestamp > ago(90d) | where FileName =~ "deno.exe" and ProcessCommandLine has_any ("run","-A","--allow-all","eval")
  | project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath=FolderPath, RemoteIP="", RemotePort=0, Why=strcat("Deno: ", ProcessCommandLine);
let gh = DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteUrl has_any ("api.github.com","raw.githubusercontent.com","gist.githubusercontent.com")
  | where InitiatingProcessFolderPath matches regex @"(?i)\\(appdata|temp|programdata|users\\public)\\"
  | project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort, Why="GitHub from user-path binary";
union ioc, deno, gh | order by Timestamp asc
```
How to read: any IOC hit means the host is likely compromised. Deno on a non-developer host and GitHub fetches from unsigned user-path binaries are leads, not proof.

**Q6 — Entra: stolen-session follow-on after an endpoint hit (Sentinel)**
```kql
let victims = DeviceProcessEvents | where Timestamp > ago(90d)
 | where InitiatingProcessFileName =~ "explorer.exe" and FileName in~ ("powershell.exe","mshta.exe") and ProcessCommandLine has_any ("http","iex","-enc")
 | summarize InfectTime=min(Timestamp) by AccountUpn = tolower(AccountName), DeviceName; // map AccountName to UPN in your tenant
let sess = union SigninLogs, AADNonInteractiveUserSignInLogs
 | where TimeGenerated > ago(90d) and ResultType == 0
 | project SignTime=TimeGenerated, AccountUpn=tolower(UserPrincipalName), IPAddress, ASN=tostring(AutonomousSystemNumber), AppDisplayName, UserAgent, DeviceDetail;
victims | join kind=inner sess on AccountUpn
| where SignTime between (InfectTime .. (InfectTime + 14d))
| summarize IPs=make_set(IPAddress,10), ASNs=make_set(ASN,10), Apps=make_set(AppDisplayName,10) by AccountUpn, InfectTime, DeviceName
```
How to read: users with an endpoint ClickFix execution and then sign-ins from new ASNs or hosting providers. Compare the IPs with the user's usual egress. Run H22's device registration and inbox-rule queries for the same users.

**Q7 — Splunk: paste-run and stealer indicators (Sysmon)**
```spl
index=sysmon EventCode=1 (ParentImage="*\\explorer.exe" OR ParentImage="*\\WindowsTerminal.exe") (Image="*\\powershell.exe" OR Image="*\\mshta.exe" OR Image="*\\cmd.exe")
  (CommandLine="*http*" OR CommandLine="*iex*" OR CommandLine="*-enc*" OR CommandLine="*nslookup*" OR CommandLine="*net use*")
| stats count min(_time) as first values(CommandLine) as cmd by host User ParentImage Image
| convert ctime(first)
```
```spl
index=sysmon EventCode=13 TargetObject="*\\Explorer\\RunMRU\\*" (Details="*powershell*" OR Details="*mshta*" OR Details="*http*" OR Details="*iex*")
| table _time host User Details
```
How to read: first search finds paste-run process chains; second finds the RunMRU write. Both should be near zero in a managed estate.

## 7. Checklist
**Scoping**
- [ ] Confirm we collect registry (RunMRU), process command line and file events for all Windows endpoints; note gaps (servers, VDI).
- [ ] Determine whether users can open the Run dialog (Group Policy `NoRun`), and whether PowerShell is in Constrained Language mode for standard users.
- [ ] Build an allow-list: developer groups using Terminal, Deno, `curl | iex` for approved tools, and the vendor install domains we use.
- [ ] Confirm browser extension inventory and enterprise extension allow-list exist (Chrome/Edge policies).
- [ ] Confirm Entra sign-in and non-interactive logs are retained at least 90 days.

**Execution**
- [ ] Run Q1 across the fleet; export all RunMRU entries with command patterns.
- [ ] Run Q2 and Q3; triage every `explorer.exe` or browser-parented PowerShell/mshta with a URL or encoded argument.
- [ ] Run Q4 to find non-browser reads of credential stores; hash and enrich every initiator.
- [ ] Run Q5 for the C2Looper IPs (45.158.196[.]184:8888, 45.158.196[.]23:8888), Deno on non-developer hosts and GitHub fetches from user-path binaries.
- [ ] Review installed browser extensions not on the allow-list; check for CrashFix-style extensions and for ownership-change extensions.
- [ ] Search proxy/DNS logs for TXT-query anomalies and for lure hosting (`sites.google.com`, `pages.dev`, ChatGPT shared-chat URLs) clicked just before a Q2 hit.
- [ ] For each endpoint hit, run Q6 to find stolen-session sign-ins in the next 14 days; then H22 queries for rules/devices.
- [ ] For developer endpoints, check for fake install commands (InstallFix) in shell history and Terminal/PowerShell transcripts.
- [ ] Check email/URL click telemetry for the originating lure when email-delivered.

**Close-out**
- [ ] Record per victim: lure URL, command, payload, stealer family (if identified), data stolen, follow-on sign-ins.
- [ ] Rotate credentials and revoke sessions for every victim (see section 9); log completion.
- [ ] Log hunt outcome: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| RunMRU entry | Short admin command (`cmd`, `services.msc`, UNC path) | Contains `powershell`/`mshta`/`http`/`iex`/`-enc`, or longer than ~80 characters |
| `explorer.exe` → `powershell.exe` | Opened from Start menu with no arguments, or an IT script from a known path | Hidden window, URL, `iex`, encoded command, or a fake-CAPTCHA text in the command line |
| `nslookup` TXT query | Admin troubleshooting SPF/DKIM from an IT host | Workstation user, external DNS server, output fed to PowerShell |
| `deno.exe` | Developer team using Deno from a known path | Non-developer host, installed by MSI from a user path, spawns PowerShell |
| Non-browser reading `Login Data`/`Cookies` | Backup, migration or EDR tool signed by a known vendor | Unsigned user-path EXE, copies stores to `%TEMP%`, outbound POST afterwards |
| Sign-in after endpoint event | Same device and egress | New ASN, no MFA prompt, non-interactive sessions, new device registration or inbox rule |

## 9. If confirmed (first response)
- Isolate the endpoint; keep it powered on for memory capture; collect the pasted command, payload files, browser profile data and RunMRU.
- Treat every credential and cookie in the browsers on that device as stolen: reset passwords, revoke all Entra and SaaS sessions (`Revoke-MgUserSignInSession`), remove registered MFA methods and devices added after infection, and re-issue API keys, SSH keys and tokens present on the host (especially for developers and cloud admins).
- Disable the account for at least an hour (access tokens outlive revocation) when a stolen-session sign-in is confirmed.
- Block the lure domains, payload URLs, TXT-query domains and the C2Looper IP:port pair; add DNS sinkholes.
- Search the estate for the same command line, payload hash, extension ID or Deno artefacts.
- Review crypto/finance/developer users on the same lure (look at proxy logs for the lure site) and notify them.
- Check whether the stealer logs fed an access broker: watch VPN/RDP logins by the victim account from new IPs for 30+ days.

## 10. Detection engineering follow-up
- Analytic rule: Q1 (RunMRU command patterns) and Q2 (`explorer.exe`/terminal → PowerShell/mshta with URL/encoded argument), high severity.
- Analytic rule: Q3 variants (nslookup TXT, `net use` WebDAV); Q4 (non-browser credential-store reads).
- Analytic rule: C2Looper IP:port and `deno.exe` on hosts not in the developer group.
- **Hardening:**
  - Block the Run dialog for standard users (`NoRun` policy) where business allows, or enable PowerShell Constrained Language Mode and AppLocker/App Control for scripts and MSI from user paths.
  - Attack Surface Reduction rules: block execution of potentially obfuscated scripts; block JavaScript/VBScript from launching downloaded content.
  - Enforce Chrome/Edge extension allow-lists, block sideloading and force-install policy tampering; enable browser "device-bound session credentials" or token protection where available.
  - Block WebDAV (WebClient service) outbound where not needed; restrict outbound DNS to approved resolvers and alert on TXT anomalies.
  - Train users: no instructions that ask to paste commands into Run/PowerShell/Terminal; developers install tools only from vendor-documented hosts.
  - Conditional Access: require compliant devices for M365; shorten session lifetimes for high-risk groups.

## 11. References
- https://thehackernews.com/2026/03/clickfix-campaigns-spread-macsync-macos.html
- https://www.zscaler.com/blogs/security-research/c2looper-new-backdoor-likely-tied-ransomware-github-c2
- https://thehackernews.com/2026/06/amadey-and-stealc-malware-network.html
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
- https://www.bleepingcomputer.com/news/security/quicklens-chrome-extension-steals-crypto-shows-clickfix-attack/
- CaptiveCrunch (Microsoft 2026-07-31, ReliaQuest, Lumen): see `research/03 §2.2`
