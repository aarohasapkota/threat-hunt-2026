# H40 — Iran- and Russia-linked destructive operations and MuddyWater espionage

| Field | Value |
|---|---|
| Hunt ID | H40 |
| Category | Actor/APT |
| Priority | **P2** |
| Intel basis | MuddyWater DLL sideloading and ChromElevator (THN 2026-05-26 citing Symantec, Huntress, Group-IB, Gambit; 9 orgs in 9 countries) (`research/03 §2.4`); MuddyWater Dindoor/Fakeset/Stagecomp/Darkcomp US intrusions from Feb 2026 (Symantec, Mar 2026) [S]; Group-IB Operation Olalampo [S]; MOIS "Ababil of Minab" (Mar-Apr 2026); Handala wiping of Stryker via Intune (8-K/A 2026-04-09; `research/04 §1a`); Sandworm DynoWiper vs Polish energy after FortiGate misconfiguration (ASEC Jan 2026, [S]) (`research/03 §2.2`); Iran-linked targeting of 100+ US water systems (`research/04 §1b`). |
| Intel confidence | Medium for MuddyWater sideloading (secondary, [V] via THN); Low-Medium for Ababil of Minab, Sandworm, Dindoor family ([S]); Medium for Stryker/Handala (reported, not confirmed by Stryker) |
| Preconditions | Presence in sectors targeted (energy, water/utilities, healthcare/medtech, defense, electronics, airports, government) or business ties to US/Israel/Middle East geopolitics. Intune/MDM admin plane, FortiGate/edge firewalls, web servers (for RAR-to-webroot), Node.js on endpoints. |
| Time window | 2026-01-01 → today; for wiper readiness hunt (Intune) 90 days |

## 1. Hypothesis
An Iran-linked (MuddyWater, MOIS "Ababil of Minab", Handala) or Russia-linked (Sandworm) actor has a foothold in our environment and is staging either espionage (signed-binary DLL sideloading, Node.js-driven PowerShell recon, SAM theft, SOCKS5 proxying) or destructive action (mass Intune wipe, partition/backup deletion, wiper deployment after a misconfigured edge device). This is visible as `fmapp.exe`/`sentinelmemoryscanner.exe` loading a nonstandard DLL, `node.exe` spawning PowerShell, connections to 157.20.182[.]49 or `sendit[.]sh`, and Intune bulk-wipe actions or backup/partition deletion by new admin sessions.

## 2. Threat intel summary
- **MuddyWater DLL sideloading (THN 2026-05-26) [V]:** signed `fmapp.exe` loads `fmapp.dll`; signed `sentinelmemoryscanner.exe` loads `sentinelagentcore.dll`; embedded **ChromElevator** (Chromium App-Bound Encryption bypass); Node.js (`node.exe`) launches PowerShell for recon, SAM theft, SOCKS5 reverse proxy; C2 `157.20.182[.]49`; staging at `sendit[.]sh`. At least 9 orgs in 9 countries (a South Korean electronics maker in Feb 2026, a Middle East airport).
- **Other MuddyWater tooling [S]:** Symantec/Carbon Black (Mar 2026): US intrusions from early Feb 2026 using Dindoor, Fakeset, Stagecomp, Darkcomp. Group-IB "Operation Olalampo" (late Jan 2026, MENA): CHAR, GhostFetch, HTTP_VIP, GhostBackDoor, Telegram C2.
- **Ababil of Minab (MOIS-linked, Mar-Apr 2026) [V via THN]:** FileFiend, RAR archives written to a web root, proxychains, and destructive actions (partition and backup deletion) at at least two US victims.
- **Handala / Stryker (reported) [S/secondary]:** tens of thousands of devices remotely wiped via Intune with a compromised Global Admin account and no malware; material to Stryker Q1 results (`research/04 §1a`, §5). Cross-reference **H29** (Intune/MDM weaponization) for the Intune-specific controls and queries; this hunt covers the actor-level view and the other destructive routes.
- **Sandworm [S]:** DynoWiper against ~30 Polish energy sites (wind/solar) after a FortiGate misconfiguration (ASEC, Jan 2026); ESET reports wipers against Ukraine government, energy, logistics. A "PRISMEX" campaign mention is unverified.
- **Iran-linked attacks on 100+ US water systems (summer 2026):** weak basic security at small utilities (default credentials, exposed PLC/HMI) (`research/04 §1b`).
- **Context:** Trellix says Iranian capabilities were degraded after US/Israel strikes in late Feb 2026 [S]; KELA names MuddyWater, APT42, Prince of Persia, APT34 as most active [S]. Treat volume as lower than 2025 but destructive intent as unchanged.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.001 Spearphishing Attachment | Phishing with lure document or link delivering a signed vendor EXE + DLL bundle (MuddyWater) |
| 2 | Initial Access | T1190 Exploit Public-Facing Application / T1078 Valid Accounts | Misconfigured or exposed FortiGate, default or weak credentials on OT/ICS or small-site devices (Sandworm, water systems) |
| 3 | Execution | T1574.002 DLL Side-Loading | `fmapp.exe` loads `fmapp.dll`; `sentinelmemoryscanner.exe` loads `sentinelagentcore.dll` from a user-writable folder |
| 4 | Execution | T1059.007 JavaScript / T1059.001 PowerShell | `node.exe` runs scripts and spawns `powershell.exe` for recon |
| 5 | Credential Access | T1555.003 Credentials from Web Browsers / T1003.002 SAM | ChromElevator bypasses App-Bound Encryption; `reg save HKLM\SAM` or shadow copy theft |
| 6 | Command and Control | T1090 Proxy / T1071.001 Web Protocols | SOCKS5 reverse proxy; C2 157.20.182[.]49; proxychains with FileFiend |
| 7 | Command and Control | T1105 Ingress Tool Transfer | Pull tools from `sendit[.]sh` staging; RAR dropped to web root |
| 8 | Persistence | T1505.003 Web Shell | RAR extracted into the web root of an internet-facing server |
| 9 | Discovery | T1082 System Information Discovery / T1018 Remote System Discovery | PowerShell recon launched by Node |
| 10 | Impact | T1561.002 Disk Structure Wipe / T1485 Data Destruction | Wiper (DynoWiper-style) or partition deletion on servers |
| 11 | Impact | T1490 Inhibit System Recovery | Backup deletion, shadow copies, backup volume wiped |
| 12 | Impact | T1078.004 Cloud Accounts (Intune) / T1485 | Global Admin session used to issue mass Intune wipe/retire (see H29) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint process, file, image load, network | `DeviceProcessEvents`, `DeviceImageLoadEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` | 3-9 |
| Windows security | `SecurityEvent` 4688, 4698, 7045, 4720/4728/4732 | 4, 5, 10, 11 |
| Registry / SAM access | `DeviceRegistryEvents`, `DeviceEvents` | 5 |
| Web server logs | IIS/Apache/Nginx access logs, `DeviceFileEvents` in webroot | 8 |
| Proxy / DNS / firewall | `CommonSecurityLog`, DNS logs | 6, 7 |
| Edge firewall | FortiGate logs (admin logins, config changes, `logdesc`) | 2 |
| Entra / Intune | `AuditLogs`, `IntuneAuditLogs`, `IntuneOperationalLogs`, `SigninLogs`, `CloudAppEvents` | 12 |
| Backup / storage | Veeam, SAN, hypervisor logs | 11 |
| OT/ICS | Historian, firewall between IT/OT (if applicable) | 2, 10 |

## 5. What to look for (detailed)
**Step 3 — signed-binary DLL sideloading (MuddyWater)**
- Process `fmapp.exe` (loaded DLL `fmapp.dll`) and `sentinelmemoryscanner.exe` (loaded DLL `sentinelagentcore.dll`) running from **user-writable paths** (`%APPDATA%`, `%LOCALAPPDATA%`, `%PUBLIC%`, `%PROGRAMDATA%`, `C:\Users\*\Downloads`, `C:\Temp`) or from any path in which the same folder also holds the DLL. A genuine SentinelOne component (the name resembles SentinelOne agent files) would reside in `C:\Program Files\SentinelOne\...`; if you do not run SentinelOne, `sentinelagentcore.dll` or `sentinelmemoryscanner.exe` anywhere is suspicious. Verify against known-good installs.
- `DeviceImageLoadEvents` where `FileName` in (`fmapp.dll`,`sentinelagentcore.dll`) and the DLL is unsigned or the signer differs from the host EXE; Sysmon 7 `ImageLoaded` with `Signed=false`.
- File creation of these DLLs by `WinRAR`, `7z`, `explorer.exe` (extraction from ZIP/RAR), browser downloads or script engines in the preceding minutes.

**Step 4-5 — Node.js and PowerShell recon, ChromElevator, SAM**
- `node.exe` as the parent of `powershell.exe`/`cmd.exe`, particularly where `node.exe` is in a user-writable path (`%APPDATA%\*\node.exe`, `%PROGRAMDATA%`) or not installed for developers (non-dev population). `powershell.exe` command lines with `-enc`, `-nop -w hidden`, `Get-WmiObject`, `whoami /all`, `net user`, `systeminfo`, `ipconfig /all`.
- ChromElevator: browser process memory or COM interaction with Chrome's elevation service (`GoogleChromeElevationService`), new process opening `Local State` and `Login Data` of Chrome/Edge from a non-browser binary; `DeviceFileEvents` reads on `\Google\Chrome\User Data\Local State` by `fmapp.exe` or `node.exe`. Edge and Brave have equivalents.
- SAM theft: `reg save HKLM\SAM <path>`, `reg save HKLM\SYSTEM`, `reg save HKLM\SECURITY`, `esentutl /y /vss`, `vssadmin create shadow`, copying `\Windows\System32\config\SAM` from a shadow copy (`HarddiskVolumeShadowCopy`); 4688 with those command lines; Sysmon 11 file creation `sam.save`, `sam.hiv`.
- SOCKS5 reverse proxy: long-lived outbound TCP session from a workstation/server to a single external IP carrying many short inner streams; process with `--socks`/`socks5` in command line; `proxychains` on Linux hosts.

**Step 6-8 — C2, staging, web-root RAR**
- Network connections to `157.20.182[.]49` (any port), DNS for `sendit[.]sh` (and HTTP GET requests to it from `curl`, `wget`, `powershell Invoke-WebRequest`, `bitsadmin`). Telegram API (`api.telegram.org`) connections from non-browser processes (Olalampo-type C2) [S].
- Web servers: creation of `.rar`, `.zip` or unknown archives in web roots (`C:\inetpub\wwwroot`, `/var/www/html`) followed by extraction (`unrar`, `7z x`, `tar`), then new `.aspx`/`.php`/`.jsp` files; web server worker process (`w3wp.exe`, `httpd`, `nginx`, `php-fpm`) spawning `cmd.exe`/`sh`.
- FileFiend / proxychains: Linux `proxychains` or `proxychains4` in `.bash_history`/auditd execve; config `/etc/proxychains.conf` modified to point at a SOCKS endpoint.

**Step 2 — edge and OT (Sandworm, water systems)**
- FortiGate: admin logins from unusual IPs, `config system admin` additions, `config firewall policy` with `srcaddr all dstaddr all action accept service ALL`, management interface (HTTPS/SSH) exposed on WAN; log `logid` for admin login success/failure (`0100032001`, `0100032002` family — confirm in your FortiOS version); firmware not patched. Check on-box: `diagnose debug config-error-log read`, `show full-configuration system admin`, `show system interface` (allowaccess).
- Internet-exposed PLC/HMI/Unitronics-like devices or default credentials on small-site devices; any logins from outside expected IPs. Inventory only; the research does not name specific devices.

**Step 10-11 — destructive staging**
- Wipers: new service installs (7045/4697) with a driver or binary in `C:\Windows\Temp`, `C:\ProgramData`; raw disk access: `\\.\PhysicalDrive0` open handles from non-system processes (Sysmon 9 RawAccessRead); `diskpart` with `clean all`, `list disk`, `select disk`, `delete partition override`; `dd if=/dev/zero of=/dev/sda`; `shred`, `wipefs`; `cipher /w:`.
- Backup/partition deletion: `vssadmin delete shadows`, `wbadmin delete backup`, `bcdedit /set {default} recoveryenabled no`, `Remove-VMSnapshot`, `esxcli storage vmfs`, `Remove-VBRBackup`; Veeam console deletion events; backup repository folders deleted, backup job disable. Volume-level wipe of backup server.
- Group Policy or scheduled task pushing a binary to many hosts at once (4698 on many hosts with the same task name, GPO `gpt.ini` modified, `SYSVOL` file additions). GPO-based wiper distribution is a common destructive pattern.
- Timing: destructive actions often at night/weekend or at specific geopolitical events.

**Step 12 — Intune wipe (cross-ref H29)**
- `IntuneAuditLogs` `OperationName` `wipe`, `retire`, `delete`, `factoryReset`, `Bulk`; `AuditLogs` Global Admin creation or role assignment shortly before; Entra sign-in of an admin from a new country or risky IP; requests for many `managedDevices/{id}/wipe` Graph calls (`MicrosoftGraphActivityLogs`). Multi-admin approval absent. Run the H29 queries for the full set.

## 6. Hunt queries
**Q1 — MuddyWater sideloading names and paths (KQL / Defender XDR)**
```kql
let dllNames = dynamic(["fmapp.dll","sentinelagentcore.dll"]);
let exeNames = dynamic(["fmapp.exe","sentinelmemoryscanner.exe"]);
union
 (DeviceImageLoadEvents | where Timestamp > ago(120d)
   | where FileName in~ (dllNames) or InitiatingProcessFileName in~ (exeNames)
   | project Timestamp, DeviceName, Kind="imageload", Proc=InitiatingProcessFileName, ProcPath=InitiatingProcessFolderPath, Dll=FileName, DllPath=FolderPath, SHA256, Signer=""),
 (DeviceProcessEvents | where Timestamp > ago(120d)
   | where FileName in~ (exeNames)
   | project Timestamp, DeviceName, Kind="proc", Proc=FileName, ProcPath=FolderPath, Dll="", DllPath="", SHA256, Signer=ProcessVersionInfoCompanyName),
 (DeviceFileEvents | where Timestamp > ago(120d)
   | where FileName in~ (dllNames) or FileName in~ (exeNames)
   | project Timestamp, DeviceName, Kind="file", Proc=InitiatingProcessFileName, ProcPath=FolderPath, Dll=FileName, DllPath=FolderPath, SHA256, Signer="")
| order by Timestamp asc
```
How to read it: any hit outside a path you recognize (`Program Files` of a product you actually run) is an incident. Compare SHA256 with the vendor's legitimate files; the host EXEs are legitimate signed binaries, so the signal is the path and the DLL beside it.

**Q2 — Node.js spawning PowerShell/cmd, from non-developer or non-standard paths (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where InitiatingProcessFileName =~ "node.exe"
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","reg.exe","whoami.exe","net.exe","nltest.exe","systeminfo.exe","curl.exe")
| extend NodePath = InitiatingProcessFolderPath
| where NodePath !startswith @"C:\Program Files\nodejs"
   or ProcessCommandLine has_any ("-enc","-EncodedCommand","hklm\\sam","save","DownloadString","Invoke-WebRequest","sendit.sh")
| summarize Count=count(), Cmds=make_set(ProcessCommandLine, 8), Parents=make_set(InitiatingProcessParentFileName, 5)
            by DeviceName, AccountName, NodePath
| order by Count desc
```
How to read it: `node.exe` running from user-writable folders and spawning recon commands is the MuddyWater pattern. Developer machines will produce noise from build tools; exclude them by device group and focus on non-dev users and servers.

**Q3 — C2 and staging network indicators (KQL / Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(120d)
| where RemoteIP == "157.20.182.49" or RemoteUrl has "sendit.sh" or RemoteUrl has "api.telegram.org"
| where RemoteUrl !has "api.telegram.org" or InitiatingProcessFileName !in~ ("Telegram.exe","chrome.exe","msedge.exe","firefox.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort
| order by Timestamp asc
```
How to read it: hits to `157.20.182[.]49` or `sendit[.]sh` are confirmed IOCs from the research. Telegram API from non-browser/non-Telegram processes is a lower-confidence pivot (Olalampo [S]).

**Q4 — SAM/SYSTEM saves and shadow-copy theft (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where (FileName =~ "reg.exe" and ProcessCommandLine has "save" and ProcessCommandLine has_any ("hklm\\sam","hklm\\system","hklm\\security"))
   or (FileName =~ "esentutl.exe" and ProcessCommandLine has "/vss")
   or (ProcessCommandLine has "HarddiskVolumeShadowCopy" and ProcessCommandLine has_any ("\\config\\SAM","\\config\\SYSTEM"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```
How to read it: legitimate `reg save` of SAM is rare outside forensics/backup tools. Look at the initiating process (node.exe, a sideloaded EXE, cmd from a webshell parent).

**Q5 — Destructive staging: diskpart, backup deletion, mass task deployment (Sentinel / SecurityEvent)**
```kql
let cmds = SecurityEvent | where TimeGenerated > ago(60d) and EventID == 4688
  | where CommandLine has_any ("diskpart","clean all","delete partition override","vssadmin delete shadows","wbadmin delete","bcdedit /set {default} recoveryenabled no","cipher /w","wipefs","Remove-VBRBackup","Format-Volume")
  | project TimeGenerated, Computer, Account, CommandLine, ParentProcessName;
let tasks = SecurityEvent | where TimeGenerated > ago(60d) and EventID == 4698
  | extend TaskName = tostring(EventData.TaskName)
  | summarize Hosts=dcount(Computer), First=min(TimeGenerated) by TaskName
  | where Hosts >= 10;
cmds | union (tasks | project TimeGenerated=First, Computer=strcat(Hosts," hosts"), Account="", CommandLine=strcat("TASK ",TaskName), ParentProcessName="")
| order by TimeGenerated asc
```
How to read it: diskpart/wipe command lines on servers outside provisioning windows; or one scheduled task name appearing on ten or more hosts within a short span (GPO/PsExec mass deployment). Tune `Hosts` to estate size.

**Q6 — Web root RAR/archive drops and web server child processes (KQL / Defender XDR)**
```kql
let drops = DeviceFileEvents | where Timestamp > ago(90d)
  | where FolderPath has_any (@"\inetpub\wwwroot","/var/www","\htdocs\","\wwwroot\")
  | where FileName endswith ".rar" or FileName endswith ".7z" or FileName endswith ".zip"
  | project DropTime=Timestamp, DeviceId, DeviceName, FolderPath, FileName, By=InitiatingProcessFileName;
let kids = DeviceProcessEvents | where Timestamp > ago(90d)
  | where InitiatingProcessFileName in~ ("w3wp.exe","httpd.exe","nginx.exe","php-cgi.exe","tomcat9.exe","java.exe")
  | where FileName in~ ("cmd.exe","powershell.exe","sh","bash","curl.exe","unrar.exe","7z.exe","wget")
  | project ChildTime=Timestamp, DeviceId, Child=FileName, ChildCmd=ProcessCommandLine;
drops | join kind=leftouter kids on DeviceId
| where isnull(ChildTime) or ChildTime between (DropTime .. DropTime + 1h)
| project DeviceName, DropTime, FolderPath, FileName, By, ChildTime, Child, ChildCmd
```
How to read it: an archive written into a web root by a non-deployment account, especially followed by a shell child of the web server within an hour. CI/CD deployments also drop archives; filter by the deploy account.

**Q7 — Intune bulk wipe or Global Admin additions (Sentinel; see H29 for full set)**
```kql
let wipes = IntuneAuditLogs | where TimeGenerated > ago(90d)
  | where OperationName has_any ("wipe","retire","factoryReset") or Properties has_any ("wipe","retire")
  | extend Actor = tostring(parse_json(Properties).Actor.UPN)
  | summarize Devices=dcount(tostring(parse_json(Properties).TargetObjectIds)), Ops=count(), First=min(TimeGenerated) by Actor, bin(TimeGenerated, 1h)
  | where Ops >= 10;
let admins = AuditLogs | where TimeGenerated > ago(90d)
  | where OperationName in ("Add member to role","Add eligible member to role") and tostring(TargetResources) has "Global Administrator"
  | project TimeGenerated, OperationName, Actor=tostring(InitiatedBy.user.userPrincipalName), Target=tostring(TargetResources[0].userPrincipalName);
wipes | union (admins | project TimeGenerated, Actor, Ops=0, Devices=0, Target)
| order by TimeGenerated asc
```
How to read it: 10 or more wipe actions in one hour by one actor is abnormal for most organizations; a new Global Admin just before is the Stryker-type sequence. Field names inside `Properties` vary by schema; adapt.

**Q8 — Splunk: sideloading host binaries and Node-spawned shells (Sysmon)**
```spl
(index=sysmon EventCode=7 (ImageLoaded="*\\fmapp.dll" OR ImageLoaded="*\\sentinelagentcore.dll"))
OR (index=sysmon EventCode=1 ParentImage="*\\node.exe" (Image="*\\powershell.exe" OR Image="*\\cmd.exe"))
OR (index=sysmon EventCode=3 (DestinationIp="157.20.182.49"))
| eval kind=case(EventCode=7,"sideload",EventCode=1,"node-child",EventCode=3,"c2")
| stats count min(_time) as first max(_time) as last values(Image) as proc values(CommandLine) as cmd values(ImageLoaded) as dll by host User kind
```
How to read it: `sideload` and `c2` rows are strong; `node-child` rows need developer filtering. A host showing two kinds is an incident.

## 7. Checklist
**Scoping**
- [ ] Decide exposure: do we operate in energy, water, healthcare/medtech, defense, electronics, airports or government, or have partners in those sectors? Record reasoning.
- [ ] Confirm whether SentinelOne is deployed (to know whether `sentinelagentcore.dll` / `sentinelmemoryscanner.exe` are expected) and where legitimate files reside.
- [ ] Identify developer population using Node.js to build an allow-list for Q2.
- [ ] Confirm whether Intune/MDM is in use and whether multi-admin approval is configured (see H29).
- [ ] Confirm data sources: `DeviceImageLoadEvents`, Intune audit logs, FortiGate admin logs, web root file monitoring.

**Execution**
- [ ] Run Q1 and Q3 over 120 days; any hit is an incident (hashes from vendor reports are not in the research, so rely on names, path and C2).
- [ ] Run Q2 and review Node.js children outside developer devices.
- [ ] Run Q4 for SAM/SYSTEM saves and shadow-copy theft.
- [ ] Run Q6 on internet-facing web servers; inspect archives and new scripts in web roots.
- [ ] Run Q5 for diskpart/backup deletion and mass scheduled-task deployment.
- [ ] Run Q7 and the H29 Intune queries; verify each Global Admin addition and bulk wipe.
- [ ] Review FortiGate (and other edge) admin accounts, management exposure, config changes and firmware; confirm no `allowaccess` on WAN.
- [ ] For OT/water/energy: inventory internet-exposed management interfaces, default credentials, and IT/OT firewall rules.
- [ ] Search proxy/DNS for `sendit[.]sh` and 157.20.182[.]49 across all clients; search email for lure documents delivering ZIP/RAR with an EXE and DLL.
- [ ] Verify offline, immutable backups exist and cannot be deleted by domain admin credentials.

**Close-out**
- [ ] Record: hosts and accounts involved, first/last activity, whether destructive staging was present.
- [ ] Hand IOCs and rules to detection engineering (section 10); share IOCs with sector ISAC.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `sentinelagentcore.dll` / `sentinelmemoryscanner.exe` | SentinelOne deployed and files are in the vendor install path with valid signature | Not a SentinelOne shop, or files in user/temp/ProgramData path, DLL unsigned or recently created |
| `fmapp.exe` / `fmapp.dll` | Known vendor installer in a managed path | Located in Downloads/Temp/AppData with a DLL beside it, spawned after archive extraction |
| `node.exe` → PowerShell | Developer machine, known build script, standard install path | Non-dev user or server, node in user-writable path, encoded PowerShell, SAM/reg commands |
| Connection to 157.20.182[.]49 or `sendit[.]sh` | None expected | Any hit |
| `reg save HKLM\SAM` | Authorized forensics/backup tool during maintenance | Any other time, from node/sideloaded process/webshell |
| Intune bulk wipe | Approved fleet refresh with change record and approver | New or unfamiliar admin, off-hours, no ticket, preceded by new Global Admin or risky sign-in |
| Archive in web root | CI/CD deployment by known service account | Dropped by interactive/unknown account, followed by new scripts and web-server shell children |
| diskpart `clean` / backup deletion | OS provisioning in build network | On production server or backup host, outside build window |

## 9. If confirmed (first response)
- Treat as potential destructive risk: isolate affected hosts and block C2 (157.20.182[.]49, `sendit[.]sh`) immediately; take memory and disk images first where feasible.
- Protect backups: disconnect backup servers and hypervisor management networks; verify offline copies before any other remediation. Remove delete rights for the compromised accounts.
- Intune: require multi-admin approval, suspend compromised admin accounts, revoke sessions, cancel pending wipe actions, and review role assignments (see H29).
- Reset credentials of accounts used on affected hosts, including local admin hashes from SAM; browser-stored credentials and tokens must be assumed stolen (ChromElevator): force password and session resets, revoke cookies.
- Remove sideloaded binaries, persistence (scheduled tasks, Run keys, services) and web-root artifacts after evidence capture.
- Lock down edge devices: rotate admin credentials, remove WAN management, patch FortiOS, review config for rogue policies.
- Notify national CERT/CISA, sector regulator (water/energy), and cyber insurance; consider law-enforcement contact.
- Prepare for restoration from clean backups; plan out-of-band communications.

## 10. Detection engineering follow-up
- Analytic rule: `fmapp.dll` / `sentinelagentcore.dll` image loads from non-standard paths (Q1) and any connection to 157.20.182[.]49 / `sendit[.]sh` (Q3).
- Analytic rule: `node.exe` child `powershell.exe` outside dev groups (Q2).
- Analytic rule: `reg save` of SAM/SYSTEM/SECURITY (Q4).
- Analytic rule: Intune wipe volume and new Global Admin (Q7).
- Analytic rule: diskpart clean / vssadmin / wbadmin delete on servers; same scheduled task name on ≥ 10 hosts (Q5).
- **Hardening:**
  - Application control (WDAC/AppLocker) to block execution from user-writable paths; ASR rules for credential theft and process creation from WMI/PsExec.
  - Restrict Chrome/Edge App-Bound Encryption bypass impact: enforce passkeys/FIDO2, device-bound session tokens, short session lifetimes, no password storage in browsers.
  - Intune: multi-admin approval for wipe/retire, Conditional Access for admin portals, PIM for Global Admin, alerts on bulk device actions.
  - Edge: patch FortiOS, disable WAN management access, MFA, config backup and drift monitoring.
  - Immutable offline backups; separate admin credentials for backup infrastructure; test restore.
  - OT/water: remove internet exposure of control devices, change default credentials, segment IT/OT.
  - Web servers: write-protect web roots, file integrity monitoring, restrict outbound traffic from servers.

## 11. References
- https://thehackernews.com/2026/05/muddywater-uses-dll-side-loading-in.html
- https://www.helpnetsecurity.com/2026/03/06/seedworm-muddywater-backdoors-victims/
- https://group-ib.com/blog/muddywater-operation-olalampo
- https://trellix.com/blogs/research/the-iranian-cyber-capability-2026
- https://www.kelacyber.com/blog/irans-apts-us-enterprise-2026/
- https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware
- https://www.vectra.ai/blog/what-the-stryker-incident-reveals-about-handalas-attack-playbook
- https://techcrunch.com/2026/09/15/the-worst-hacks-and-breaches-of-2026-so-far/
