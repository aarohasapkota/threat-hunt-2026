# H11 — Remote-support, ITSM, management and mail servers (BeyondTrust, ScreenConnect, SimpleHelp, SmarterMail, WHD and similar)

| Field | Value |
|---|---|
| Hunt ID | H11 |
| Category | Server app |
| Priority | **P1** |
| Intel basis | BeyondTrust RS/PRA CVE-2026-1731 (KEV 2026-02-13, ransomware "Known"; Huntress: ScreenConnect clients added for persistence, accounts added to local/domain admins, repeated waves) and CVE-2026-102764 (2026-10-16); ScreenConnect CVE-2024-1708 (KEV 2026-04-28) and CVE-2026-84869 (2026-09-11); SimpleHelp CVE-2024-57728/-57726 (2026-04-24) and CVE-2026-48558 (2026-06-29); SmarterMail CVE-2026-23760, CVE-2025-52691, CVE-2026-24423 (Storm-2603 / Warlock); SolarWinds Web Help Desk, N-able N-central, PaperCut, Quest KACE, TeamCity, Barracuda ESG, Acronis/Ahsay. Refs: `research/02 §12, §13`, `research/03 §1.2` |
| Intel confidence | High that the CVEs are exploited (CISA KEV feed); Medium for BeyondTrust and SmarterMail post-exploitation (secondary reporting); Low for 6-digit-ID CVEs with "no detail found" (marked unverified) |
| Preconditions | We run at least one of: BeyondTrust Remote Support / Privileged Remote Access, ConnectWise ScreenConnect, SimpleHelp, SmarterMail, SolarWinds Web Help Desk, N-able N-central, PaperCut NG/MF, Quest KACE SMA, JetBrains TeamCity, Barracuda ESG, Acronis or Ahsay backup management. Skip products we do not run. Most matter only when the web/relay port is reachable from the internet. |
| Time window | 2026-01-01 → today (first 2026 KEV entry for this group was 2026-01-26); for BeyondTrust start 2026-01-30 (zero-day period before the 2026-02-13 KEV add is unspecified in research, start earlier if logs allow) |

## 1. Hypothesis
An adversary (ransomware affiliate such as Storm-2603/Warlock, or an initial-access broker) has exploited an internet-facing remote-support, ITSM or mail server in our estate, obtained code execution or admin access on the server, and used it to plant a webshell, add a rogue remote-access client (ScreenConnect/SimpleHelp/AnyDesk) and create privileged accounts. This would be visible as the vendor service process spawning shells, new remote-access tools or accounts appearing on or from that server, and outbound connections from the server to unfamiliar relay hosts.

## 2. Threat intel summary
- **BeyondTrust RS/PRA CVE-2026-1731** (unauthenticated RCE, KEV 2026-02-13, ransomware use "Known"). Huntress observed attackers installing **ScreenConnect clients** for persistence and adding accounts to **local and domain admin groups**, in repeated waves. A second BeyondTrust Remote Support bug, CVE-2026-102764 (auth bypass by spoofing), was added 2026-10-16 (no detail in research). Source: `research/02 §13`.
- **ScreenConnect CVE-2024-1708** (path traversal) was re-added to KEV 2026-04-28; older reports tie it to Black Basta, LockBit and Medusa. CVE-2026-84869 (privilege management, 2026-09-11) has no detail (unverified).
- **SimpleHelp** CVE-2024-57728, CVE-2024-57726 (KEV 2026-04-24) and CVE-2026-48558 (2026-06-29, unverified). DragonForce used SimpleHelp at an MSP (2025 reports on the older CVEs).
- **SmarterMail** CVE-2026-23760 (auth bypass via admin password reset), CVE-2025-52691 (file upload), CVE-2026-24423 (missing auth). ReliaQuest ties exploitation to **Storm-2603 staging Warlock ransomware**; SmarterTools itself was breached. Said to be China-linked.
- **Other KEV entries in this class:** SolarWinds Web Help Desk CVE-2025-40551, -40536, -26399 (deserialization, bypass; no actor detail), N-able N-central CVE-2026-18577, -18556, -86218, PaperCut CVE-2023-27351, -82078, -81578, Quest KACE CVE-2025-32975, TeamCity CVE-2024-27199 and CVE-2026-63077 (deserialization, 2026-08-05, "Known" ransomware), Barracuda ESG CVE-2026-111560/-116606 (2026-11-10), Ahsay CVE-2026-105133/-105134, Acronis CVE-2026-87886/-87887.
- GTIG ransomware report (`research/03 §1.2`): RMM tools appear in about 24% of ransomware intrusions (AnyDesk 10%, ScreenConnect, Splashtop, MeshAgent, RustDesk); tunnelers cloudflared, SystemBC, chisel; Akira used Datto RMM on a DC.
- Gap: primary vendor/Huntress reports were not opened; IOCs (IPs, hashes, webshell names) are not in the research and are not listed here.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Send crafted requests to the BeyondTrust, ScreenConnect, SimpleHelp, SmarterMail or WHD web service from the internet |
| 2 | Execution | T1059.001 PowerShell / T1059.003 Windows Command Shell | Vendor service process (e.g. `w3wp.exe`, `java.exe`, `ScreenConnect.Service.exe`) spawns `cmd.exe`/`powershell.exe` |
| 3 | Persistence | T1505.003 Web Shell | Drop an `.aspx`/`.jsp` file in the application web root (SmarterMail upload, ScreenConnect path traversal) |
| 4 | Persistence | T1219 Remote Access Software | Install a second RMM (ScreenConnect client, SimpleHelp, AnyDesk, MeshAgent) pointing at attacker relay |
| 5 | Persistence / Priv Esc | T1136.001 Local Account, T1136.002 Domain Account, T1098 Account Manipulation | Create accounts and add them to local Administrators and Domain Admins (Huntress BeyondTrust waves) |
| 6 | Credential Access | T1003.001 LSASS Memory, T1555 Credentials from Password Stores | Dump LSASS on the server; read stored credentials in ITSM/RMM databases (these tools hold service-account and customer credentials) |
| 7 | Discovery / Lateral Movement | T1018 Remote System Discovery, T1021.001 RDP, T1570 Lateral Tool Transfer | Use the RMM's own agents to push tools to managed endpoints |
| 8 | Defense Evasion / Impact | T1562.001 Disable or Modify Tools, T1486 Data Encrypted for Impact | Disable Defender, then deploy ransomware (Warlock for SmarterMail cases) via the management channel |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| EDR process/file/network telemetry on the servers | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` | 2–8 |
| Windows Security log (servers + DCs) | `SecurityEvent` 4720, 4728, 4732, 4756, 4688, 4697, 7045 | 4–5 |
| Web server logs | IIS `W3C` logs (`W3CIISLog`), SmarterMail `Logs\*.log`, WHD/Tomcat access logs, `CommonSecurityLog` from reverse proxy/WAF | 1, 3 |
| Vendor logs (on-box) | BeyondTrust appliance syslog, ScreenConnect `App_Data\Session.db` and `ScreenConnect.Service` logs, SimpleHelp `logs\` | 1, 4 |
| Directory | `IdentityDirectoryEvents`, `AuditLogs` | 5 |
| Sysmon (servers) | Event IDs 1, 3, 11, 13, 22 | 2–4 |
| Perimeter/proxy/DNS | Firewall and `DeviceNetworkEvents` | 4 (relay domains) |

## 5. What to look for (detailed)
**Step 0 — exposure inventory (do first)**
- List every instance of the products above, version, and whether it is reachable from the internet (external scan or firewall rule review). Compare versions with the fix level for each KEV CVE. An unpatched, exposed instance moves the hunt from "anomalies" to "assume compromise, collect forensics".
- BeyondTrust RS/PRA is an appliance or software image. Use the on-box check below, not the SIEM, if logs are not forwarded.

**Step 1–2 — exploitation and execution**
- Parent→child chains on the server:
  - `w3wp.exe` (SmarterMail, WHD behind IIS) → `cmd.exe`, `powershell.exe`, `certutil.exe`, `whoami.exe`, `net.exe`.
  - `ScreenConnect.Service.exe` / `ScreenConnect.ClientService.exe` → `cmd.exe` / `powershell.exe` outside of known helpdesk sessions; also `csc.exe` compiling in `Temp` (ScreenConnect extension/ASPX abuse).
  - `java.exe`/`tomcat*.exe` (WHD, TeamCity, PaperCut, SimpleHelp, N-central) → `cmd.exe`, `powershell.exe`, `bash`, `curl`, `wget`, `sh`.
  - BeyondTrust `bomgar-*`/`Bomgar` services on Windows: any shell child, or on Linux appliances an `sh -c` with `curl`/`wget`.
- Web log patterns: POST/GET to ScreenConnect `/SetupWizard.aspx/<random>` (CVE-2024-1708 path-traversal style), requests with `..` or encoded `%2e%2e` against `/App_Extensions/`, SmarterMail `/api/v1/auth/force-reset-password` or file upload endpoints to `/api/v1/settings/...`, then 200 to a new `.aspx`. Treat exact URL paths as hypotheses to confirm from vendor advisories; the research does not list them.
- Spike of 500/401 then a 200 from one external IP against the admin login or reset endpoint within a minute.

**Step 3 — web shell**
- New `.aspx`, `.ashx`, `.jsp`, `.jspx`, `.php` created under the app directories (`C:\Program Files (x86)\ScreenConnect\App_Extensions\`, `...\SmarterTools\SmarterMail\Web\`, WHD `webapps\ROOT`, TeamCity `webapps\ROOT`) by the web process, not by an installer or patch. Sysmon 11 and `DeviceFileEvents` with `InitiatingProcessFileName` in (`w3wp.exe`, `java.exe`, `ScreenConnect.Service.exe`).

**Step 4 — rogue remote-access tools**
- New service or install of `ScreenConnect.ClientService.exe` whose `?h=<relay>` host in its command line or in `HKLM\SYSTEM\CurrentControlSet\Services\ScreenConnect Client (<id>)\ImagePath` is not our own instance. Same for `Remote Access Service` (SimpleHelp), `AnyDesk`, `MeshAgent`, `RustDesk`, `Splashtop`, `Atera`, `Level`.
- Event 7045 / 4697 for these service names on the server or on hosts managed by it, within hours of the exploit.
- MSI installs via `msiexec /i http...` from the vendor process.

**Step 5 — accounts**
- 4720 (user created), 4728/4732/4756 (member added to Domain Admins / Administrators / Enterprise Admins) where the subject is the vendor service account or a computer account of the compromised server, or where the new account has a generic name. Time-correlate to step 2 within 60 minutes.
- Huntress waves: multiple servers show account creation + admin group add within the same minute.

**Step 6–8 — credential access, spread and impact**
- LSASS access (`DeviceEvents` ActionType `OpenProcessApiCall` against `lsass.exe`), `comsvcs.dll MiniDump`, `procdump`, `reg save hklm\sam`.
- Outbound connections from the server to tunnel infrastructure: `cloudflared`, `chisel`, `SystemBC` (named in `research/03 §1.2`), AnyDesk relays.
- Defender tampering: `Set-MpPreference -DisableRealtimeMonitoring $true`, `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1` (verbatim in research).
- For Warlock/SmarterMail cases: ransomware staged from the mail server; look for `vssadmin delete shadows`, `wevtutil cl`, mass file renames shortly after.

**On-box checks for appliances/non-SIEM logs**
- BeyondTrust: review appliance syslog and `/appliance` admin interface for unexpected API accounts, new "Jump Clients", and any scheduled jobs; confirm the patch level in `/appliance → Status`.
- ScreenConnect: Admin → Audit shows extension installs and user creation; check `App_Extensions` folder against the vendor list; check `User.xml`.
- SmarterMail: `Logs\` under the install directory (delivery, admin and `Administrator` login logs); list system admin accounts and last password-reset time.
- SimpleHelp: server logs and technician list; check for unknown technician accounts and scheduled scripts.

## 6. Hunt queries
**Q1 — vendor service/web process spawning shells (KQL / Defender XDR)**
```kql
let parents = dynamic(["w3wp.exe","java.exe","tomcat9.exe","tomcat10.exe","ScreenConnect.Service.exe","ScreenConnect.ClientService.exe","SimpleHelp.exe","SimpleService.exe","Bomgar-scx.exe"]);
let kids = dynamic(["cmd.exe","powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","whoami.exe","net.exe","net1.exe","mshta.exe","rundll32.exe","curl.exe","wmic.exe"]);
DeviceProcessEvents
| where Timestamp > ago(330d)
| where InitiatingProcessFileName in~ (parents) and FileName in~ (kids)
| where InitiatingProcessCommandLine has_any ("SmarterMail","ScreenConnect","SimpleHelp","helpdesk","teamcity","papercut","ncentral","kace") or DeviceName in~ ("<server1>","<server2>") // put server names here
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| order by Timestamp asc
```
How to read: ITSM/RMM servers rarely run `whoami`, `certutil` or `net user`. Any hit with encoded PowerShell or a download is a candidate; the first row per device approximates exploit time.

**Q2 — web shells and new executable files written by web/vendor processes (KQL)**
```kql
DeviceFileEvents
| where Timestamp > ago(330d) and ActionType in ("FileCreated","FileModified")
| where InitiatingProcessFileName in~ ("w3wp.exe","java.exe","tomcat9.exe","ScreenConnect.Service.exe")
| where FileName matches regex @"(?i)\.(aspx|ashx|asmx|jsp|jspx|php|dll|exe|ps1|bat)$"
| where FolderPath has_any ("ScreenConnect","SmarterMail","SmarterTools","webhelpdesk","TeamCity","PaperCut","SimpleHelp","inetpub")
| where FolderPath !has_any ("\\Temp\\Microsoft\\ASP.NET","Temporary ASP.NET Files","\\Installer\\")
| summarize Files=make_set(FileName,20), First=min(Timestamp), Last=max(Timestamp) by DeviceName, FolderPath, InitiatingProcessFileName
```
How to read: files inside the web root/extension folder not matching a patch day are web-shell candidates. Hash them and review contents.

**Q3 — rogue remote-access client installs, and which relay they point to (KQL)**
```kql
union
(DeviceProcessEvents | where Timestamp > ago(330d)
 | where ProcessCommandLine has_any ("ScreenConnect.ClientService","ScreenConnect Client","&h=","?h=","SimpleHelp","AnyDesk --install","meshagent","rustdesk","Splashtop","atera","msiexec") and ProcessCommandLine has_any ("http://","https://","relay","--install","-i ")
 | project Timestamp, DeviceName, Source="proc", Detail=ProcessCommandLine, Parent=InitiatingProcessFileName),
(DeviceRegistryEvents | where Timestamp > ago(330d) and ActionType == "RegistryValueSet"
 | where RegistryKey has_any ("ScreenConnect Client","SimpleHelp","AnyDesk","MeshAgent") and RegistryValueName =~ "ImagePath"
 | project Timestamp, DeviceName, Source="reg", Detail=strcat(RegistryKey," ",RegistryValueData), Parent=InitiatingProcessFileName)
| order by Timestamp asc
```
How to read: extract the relay hostname (the `h=` parameter for ScreenConnect). Any relay that is not our licensed instance or a known vendor cloud is a persistence mechanism. Compare against the IT RMM inventory.

**Q4 — privileged account creation and group add around the server (Sentinel `SecurityEvent`)**
```kql
let newAcct = SecurityEvent | where TimeGenerated > ago(330d) and EventID in (4720,4722)
 | project CreateTime=TimeGenerated, Computer, TargetUserName, Creator=SubjectUserName, Dom=TargetDomainName;
let grpAdd = SecurityEvent | where TimeGenerated > ago(330d) and EventID in (4728,4732,4756)
 | where TargetUserName in~ ("Administrators","Domain Admins","Enterprise Admins","Remote Desktop Users","Backup Operators")
 | extend Member = tostring(split(MemberName,",")[0])
 | project AddTime=TimeGenerated, Computer, Group=TargetUserName, Member, Actor=SubjectUserName;
grpAdd
| join kind=leftouter newAcct on $left.Computer==$right.Computer
| where isnull(CreateTime) or AddTime between (CreateTime .. CreateTime+30m)
| project AddTime, Computer, Group, Member, Actor, CreateTime, TargetUserName, Creator
| order by AddTime asc
```
How to read: admin-group adds by `SYSTEM`, a computer account or the RMM service identity, or an add within 30 minutes of a new account on the same host, fit the Huntress BeyondTrust pattern. Cross-check with a change ticket.

**Q5 — external IPs hitting a vendor web service with error→success pattern (KQL, IIS logs via Sentinel)**
```kql
W3CIISLog
| where TimeGenerated > ago(90d)
| where sSiteName has_any ("SmarterMail","ScreenConnect","WebHelpDesk") or csUriStem has_any ("/SetupWizard.aspx","/api/v1/auth","/App_Extensions","force-reset")
| summarize Reqs=count(), Fail=countif(scStatus in (401,403,500)), Ok=countif(scStatus==200), Uris=make_set(csUriStem,15) by cIP, bin(TimeGenerated,5m)
| where Fail >= 5 and Ok >= 1
| order by TimeGenerated asc
```
How to read: bursts of failures followed by a 200 on a setup, reset or extension path from one external IP indicate exploitation attempts. Tune names to the actual site.

**Q6 — Splunk: service creation of remote-access tools on servers**
```spl
index=wineventlog (EventCode=7045 OR EventCode=4697)
  (Service_Name="ScreenConnect Client*" OR Service_Name="Remote Access Service*" OR Service_Name="AnyDesk*" OR Service_Name="Mesh Agent*" OR Service_File_Name="*meshagent*" OR Service_File_Name="*ScreenConnect.ClientService*")
| stats min(_time) as first count values(Service_File_Name) as image by host, Service_Name
| convert ctime(first)
```
How to read: a service name from this list on a server we did not onboard in IT's RMM inventory is suspect; read the image path for the relay `h=` value.

## 7. Checklist
**Scoping**
- [ ] Build the inventory of the products listed in Preconditions with version and exposure (internet-reachable yes/no).
- [ ] Map each version to its fixed release for the relevant CVE; flag unpatched instances for forensic handling (image/snapshot before patching).
- [ ] Confirm log availability: EDR on the servers, IIS/Tomcat/app logs retained ≥ 330 days or since 2026-01, appliance syslog forwarded (BeyondTrust, Barracuda).
- [ ] Obtain the approved list of RMM/remote-access tools and their relay hosts from IT.

**Execution**
- [ ] Run Q1 for each server and review all shell children, grouped by device.
- [ ] Run Q2; hash and inspect every new script/binary in web roots.
- [ ] Run Q3; identify every ScreenConnect/SimpleHelp/AnyDesk/MeshAgent install and its relay host.
- [ ] Run Q4 on DCs and the servers; reconcile each privileged group add with a change ticket.
- [ ] Run Q5 / review reverse proxy and WAF logs for error→success sequences on admin, reset and setup endpoints.
- [ ] Run Q6 (or the KQL 7045 equivalent) across servers and workstations.
- [ ] On-box: list user/technician/API accounts and extensions in BeyondTrust, ScreenConnect, SimpleHelp, SmarterMail and compare with the admin roster.
- [ ] Check for LSASS access and Defender tampering from the servers (LSASS `OpenProcessApiCall`, `DisableRealtimeMonitoring`).
- [ ] Review outbound connections from each server for tunnelers (cloudflared, chisel) and unknown relays.
- [ ] For SmarterMail, confirm no system-admin password reset since 2026-01-01 outside of admin tickets.

**Close-out**
- [ ] For each hit record: product, CVE, first malicious time, persistence found, accounts added, hosts reached.
- [ ] Hand confirmed IOCs and the web-shell paths to detection engineering.
- [ ] Log outcome: Confirmed compromise / No evidence / Data gap (list products with no logging).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `java.exe` / `w3wp.exe` spawning `cmd.exe` on ITSM server | Known vendor update script, runs at patch window, signed child | Encoded PowerShell, `certutil -urlcache`, `whoami`, `net user`, or outside the maintenance window |
| New ScreenConnect/SimpleHelp/AnyDesk service | Relay is our licensed instance, installed by IT with a ticket | Relay host is unknown, installed from the vendor server or by a service account at night, on a DC or server that IT does not manage |
| Domain/local admin group add | Change ticket by a named admin from a PAW | Actor is `SYSTEM` or the vendor service, the account is new or generically named, adds happen on several hosts within minutes |
| New file in web root | Vendor upgrade, installer-signed, matches a release package | Written by `w3wp.exe`/`java.exe`, small `.aspx/.jsp`, hash not in vendor package |
| External IP error→200 on admin/reset path | Pen-test or scanner IP on the approved list | Unknown IP, followed by a login as admin or a file write within minutes |

## 9. If confirmed (first response)
- Isolate the server from the network but keep it powered for memory capture; take a disk and memory image before patching or rebuilding.
- Treat every credential stored in or used by the platform as stolen (service accounts, RMM tech accounts, customer secrets, mail passwords); rotate, including `krbtgt` twice if Domain Admin accounts were touched.
- Remove rogue accounts and group memberships; disable rogue RMM services on all hosts, using the relay host as the search key.
- Block attacker IPs/relays at the firewall and proxy; rebuild the product from a clean image at the patched version; do not just patch in place.
- Hunt every host the platform manages for the same RMM installs, new admin accounts, LSASS access and ransomware precursors (`vssadmin`, `wevtutil cl`).
- For SmarterMail/mail servers, assess mail confidentiality and run H15-style checks for NTLM or credential reuse; reset mailbox passwords.
- If ransomware staging is seen, engage IR and legal (data theft is typical).

## 10. Detection engineering follow-up
- Analytic: vendor service process → shell child (Q1) with an allow-list per product.
- Analytic: new RMM service/installer with a relay outside the approved list (Q3), high fidelity.
- Analytic: privileged group add by non-admin identity or within 30 min of account creation (Q4).
- Analytic: file creation of script/binary types inside web roots by the web process (Q2).
- **Hardening:**
  - Do not expose management, ITSM and mail administration interfaces to the internet; use VPN/ZTNA or IP allow-lists.
  - Subscribe to the vendor PSIRT feeds; patch these products within CISA KEV due dates (days, not weeks).
  - Enforce application control for remote-access tools; block unapproved RMM domains at the proxy.
  - Forward appliance and web-server logs to the SIEM; protect service accounts (no domain admin, gMSA, tiering).
  - Restrict outbound traffic from these servers to what they need.

## 11. References
- https://www.huntress.com/blog/uptick-bomgar-exploitation
- https://reliaquest.com/blog/threat-spotlight-storm-2603-exploits-CVE-2026-23760-to-stage-warlock-ransomware/
- https://www.helpnetsecurity.com/2026/02/09/smartertools-breach-smartermail-vulnerability/
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
