# H39 — China-nexus long-dwell espionage with cloud-service C2 and living-off-the-land

| Field | Value |
|---|---|
| Hunt ID | H39 |
| Category | Actor/APT |
| Priority | **P2** |
| Intel basis | UNC2814 / GRIDTIDE Google Sheets C2 (GTIG disruption 2026-02-26; 53 orgs, 42 countries) (`research/03 §2.1`); UNC6508 / InfiniteRed REDCap implant and email content-compliance-rule exfil (GTIG, SecurityWeek 2026-06-15); China-nexus covert networks of compromised SOHO devices (NCSC + Five Eyes advisory 2026-04-23, follow-up 2026-10-08) [S]; Salt Typhoon Deed RAT (Bitdefender, Dec 2025-Feb 2026) [S]; Silver Dragon / GearDoor Google Drive C2 (Check Point) [S]; Twill Typhoon / FDMTP (Darktrace) [S]; Mustang Panda CoolClient signed rootkit (Kaspersky, Aug 2026) [S]; Operation Dragon Weave AdaptixC2 (Seqrite, June 2026) [S]; Antino Outlook-abusing backdoor (Oct 2026) [S]; CL-STA-1062 TinyRCT (Unit 42) [S]. Volt Typhoon-style LOTL is not a 2026 report in the research; the techniques below come from general tradecraft. |
| Intel confidence | High for GRIDTIDE and UNC6508 [V]; Low-Medium for the rest (single secondary source, [S]) |
| Preconditions | Telecom, government, defense, medical/academic research or critical-infrastructure relevance (primary targets), OR internet-exposed servers (Linux SSH hosts, REDCap, edge devices) that could be implanted. Defender XDR or Sysmon/auditd on servers; proxy or DNS logging for non-browser traffic. |
| Time window | 12 months (dwell is long; InfiniteRed was deployed ~3 months after intrusion; Salt Typhoon-style dwell can exceed a year) |

## 1. Hypothesis
A China-nexus actor has a foothold on one of our servers or edge devices and is using a legitimate cloud API (Google Sheets/Drive, Microsoft Graph/Outlook, GitHub) as C2, with native tools (netsh portproxy, ntdsutil, wmic, SSH, systemd) for lateral movement and credential theft. The activity is visible as non-browser processes or servers talking to `sheets.googleapis.com`, `www.googleapis.com/drive`, `graph.microsoft.com`; signed binaries side-loading unknown DLLs; and unusual netsh/ntdsutil/wmic usage. Traffic may originate from or relay through compromised SOHO routers.

## 2. Threat intel summary
- **UNC2814 / GRIDTIDE (GTIG, 2026-02-26) [V]:** PRC-nexus, active since 2017; 53 organizations in 42 countries (telecom, government). GRIDTIDE is a C backdoor on Linux that uses Google Sheets as C2: cell A1 = status, A2+ = data, `batchClear` of the first 1,000 rows A-Z, URL-safe Base64, 16-byte key on the host. Lateral movement via SSH, LOTL recon, systemd persistence plus `nohup`, SoftEther VPN Bridge, binary `/var/tmp/xapt` (root shell on CentOS) disguised as a legacy Debian tool. Initial access not stated.
- **UNC6508 / InfiniteRed (GTIG, 2026-06-15) [V]:** targets N. American medical, academic and military research; exploits REDCap servers (likely legacy versions); InfiniteRed (dropper, upgrade interception, credential harvesting, backdoor, C2) deployed ~3 months after intrusion; abuses email **content compliance rules** to exfiltrate mail.
- **Covert networks (NCSC/Five Eyes 2026-04-23 [S]):** Volt Typhoon KV botnet and Flax Typhoon/Integrity Tech use compromised SOHO routers/IoT as covert infrastructure. Logins can arrive from residential/SOHO IPs.
- **Cloud-service C2 families [S]:** GearDoor (Silver Dragon, Google Drive C2; SE Asia and Europe); Antino (Outlook-abusing backdoor against Asian government/policy orgs, Oct 2026); AdaptixC2 agent against Czech Republic and Taiwan (Operation Dragon Weave).
- **Loader and rootkit patterns [S]:** Twill Typhoon DLL sideloading FDMTP RAT (APAC Sept 2025-Apr 2026); Mustang Panda CoolClient variant with a signed rootkit (Aug 2026); Salt Typhoon re-deployed Deed RAT against Azerbaijani oil and gas (Dec 2025-Feb 2026); CL-STA-1062 TinyRCT against SE Asian government/energy.
- Volt Typhoon-style LOTL (netsh portproxy, ntdsutil, wmic) is hunt tradecraft carried from general knowledge, not from a 2026 report in the research files. UNC3886/UNC5221 DIB targeting is unverified (podcast summary only) and not used here.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Exploit an internet-facing app or edge device (e.g. legacy REDCap, VPN/firewall); initial vector often unknown |
| 2 | Initial Access | T1133 External Remote Services / T1078 Valid Accounts | Login through VPN from SOHO/residential IP using stolen credentials |
| 3 | Execution | T1059.004 Unix Shell / T1059.001 PowerShell | Root shell on Linux server, native tool execution on Windows |
| 4 | Persistence | T1543.002 Systemd Service | systemd unit plus `nohup` to run a backdoor disguised as a legacy tool (`/var/tmp/xapt`) |
| 5 | Defense Evasion | T1574.002 DLL Side-Loading | Signed binary loads malicious DLL (FDMTP, CoolClient style) |
| 6 | Defense Evasion | T1014 Rootkit / T1036.005 Match Legitimate Name | Signed rootkit driver; file named like legacy system tool |
| 7 | Credential Access | T1003.003 NTDS | `ntdsutil "ac i ntds" "ifm" "create full"` on a DC |
| 8 | Discovery | T1047 WMI / T1087 Account Discovery | `wmic` remote queries, native `net`/`nltest` |
| 9 | Lateral Movement | T1021.004 SSH | SSH between Linux servers using stolen keys; SoftEther bridge for access |
| 10 | Command and Control | T1102.002 Bidirectional Communication (web service) | Google Sheets/Drive, Outlook/Graph as C2 channel; Base64 payloads in cells/files |
| 11 | Command and Control | T1090.001 Internal Proxy / T1572 Protocol Tunneling | `netsh interface portproxy add v4tov4` relays inside the network; SoftEther VPN Bridge; traffic via SOHO relay boxes |
| 12 | Collection / Exfiltration | T1114.003 Email Forwarding Rule / T1567 | Exchange content compliance (transport) rules BCC mail to attacker; data pushed to cloud storage |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint network, process, image load | `DeviceNetworkEvents`, `DeviceProcessEvents`, `DeviceImageLoadEvents` | 3-12 |
| Linux audit | `Syslog`, auditd (execve, `/etc/systemd/system`), Sysmon for Linux | 3, 4, 9 |
| Proxy / DNS / firewall | `CommonSecurityLog`, DNS logs (Sysmon 22) | 10, 11 |
| Domain controller | `SecurityEvent` 4688, 4697, 7045, 4662, Sysmon 1 | 7, 8 |
| Entra / Graph | `SigninLogs`, `AADServicePrincipalSignInLogs`, `MicrosoftGraphActivityLogs`, `AuditLogs` | 10 |
| Exchange admin audit | `OfficeActivity` (New-TransportRule, Set-TransportRule) | 12 |
| Google Workspace (if used) | Drive/Sheets audit, token audit | 10 |
| Edge devices | Firewall/VPN logs; SOHO router logs; on-box integrity checks | 1, 2 |
| Vulnerability inventory | REDCap, legacy web apps | 1 |

## 5. What to look for (detailed)
**Step 10 — cloud-service C2 (core of this hunt)**
- Servers (database, app, DC, file servers) making HTTPS connections to `sheets.googleapis.com`, `sheets.google.com`, `www.googleapis.com` (Drive v3 `/drive/v3/files`, `/upload/drive`), `drive.google.com`, `docs.google.com`, `graph.microsoft.com`, `outlook.office365.com`, `api.github.com`, `raw.githubusercontent.com`. A server with no browser and no sanctioned Google integration should have zero such traffic.
- Process names: non-browser, non-sanctioned processes such as `/var/tmp/xapt`, unnamed ELF in `/tmp`, `/var/tmp`, `/dev/shm`; on Windows `rundll32.exe`, `regsvr32.exe`, `svchost.exe` from non-system path, `msiexec.exe`, `dllhost.exe` making Google/Graph calls (Sysmon 3, `DeviceNetworkEvents`).
- GRIDTIDE behavior: periodic small GETs/PUTs to the Sheets API (`/v4/spreadsheets/<id>/values/A1`, `/values:batchClear`, `batchGet`), 1-60 s polling, Base64 (URL-safe) data, cell A1 polled for status. Look for fixed interval beaconing with low jitter from one host to one spreadsheet ID. Sheet ID is a 44-char string in the URL.
- Graph/Outlook abuse (Antino-style [S]): app registrations or service principals reading mail or writing drafts; `MicrosoftGraphActivityLogs` calls to `/me/messages`, `/drafts` from a server IP rather than a user; drafts used as dead drops; `AADServicePrincipalSignInLogs` from server IPs.
- Google Drive (GearDoor [S]): uploads/downloads of small files at fixed intervals using API (not browser) user agent (`Go-http-client`, `python-requests`, `curl`, empty UA).
- DNS: servers resolving `sheets.googleapis.com`, `drive.googleapis.com` more than workstation baseline; resolution followed by TLS to Google IP ranges.

**Step 3-4 — Linux persistence and artifacts (GRIDTIDE)**
- Files: `/var/tmp/xapt` (GTIG), executables in `/var/tmp`, `/usr/local/bin` with Debian-like names on CentOS/RHEL; `chmod +x` then `nohup ... &` from an interactive SSH session.
- systemd: new unit files in `/etc/systemd/system/`, `/usr/lib/systemd/system/` and `~/.config/systemd/user/`; `systemctl enable --now`; `ExecStart` pointing to `/var/tmp` or `/tmp`. auditd rules on those directories (`-w /etc/systemd/system -p wa`).
- SoftEther: `vpnbridge`, `vpnserver`, `vpncmd` binaries; `/usr/local/vpnbridge/`; `vpn_bridge.config`; TCP 443/992/5555 to external hosts; new TAP/`vpn_*` interfaces.
- SSH lateral movement: `authorized_keys` modifications, SSH from one internal Linux host to many (`auth.log`/`secure` "Accepted publickey"), root logins from unusual internal source.

**Step 5-6 — sideloading and rootkits**
- `DeviceImageLoadEvents`: signed legitimate EXE (vendor binary) in a user-writable or new folder loading a DLL from the same folder that is unsigned or signed by an unrelated publisher; same EXE copied out of `Program Files` into `%PROGRAMDATA%`, `%PUBLIC%`, `%APPDATA%`.
- Sysmon 7 `ImageLoaded` unsigned DLL next to signed host; Sysmon 6 driver loads from unusual paths; signed-but-unknown kernel drivers (CoolClient signed rootkit [S]); `sc create ... type= kernel`.
- Hidden processes or services only visible by comparing EDR with `sc query` / memory.

**Step 7-8 — Volt Typhoon-style LOTL (general tradecraft)**
- `ntdsutil.exe` with `"ac i ntds"`, `ifm`, `create full` (4688/Sysmon 1); resulting files `ntds.dit`, `SYSTEM`, `SECURITY` copied to temp folders; `vssadmin create shadow /for=C:` then copy of `ntds.dit`.
- `wmic /node:<ip> process call create`, `wmic computersystem get`, `wmic logicaldisk`, `wmic qfe list`; `net group`, `nltest /domain_trusts`, `ipconfig /all`, `systeminfo`, `tasklist /v`, `netstat -ano` sequences executed from one parent in < 2 minutes.
- `dsquery`, `csvde`, `wevtutil qe Security`, `reg save HKLM\SAM`, `reg save HKLM\SYSTEM`.
- Event logs: 4688 for `ntdsutil`/`wmic`, 4662 for replication GUIDs, 7036/4697 service installs.

**Step 11 — proxies and covert networks**
- `netsh interface portproxy add v4tov4 listenport=<p> listenaddress=<ip> connectport=<p> connectaddress=<ip>`; registry `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp` (Sysmon 13 write); `netsh advfirewall firewall add rule ... localport=` accompanying it; `netsh interface portproxy show all` outputs on any server.
- Logins to VPN/OWA/admin portals from residential or SOHO router IPs (small ISP ranges, router-brand ASNs) especially followed by admin tooling; same IP used for many unrelated accounts; baseline edge-device traffic to unknown peers.
- On SOHO/edge devices, unexpected listening ports, new port forwards, firmware not from vendor.

**Step 12 — email exfil via content compliance rules (UNC6508)**
- Exchange: `New-TransportRule`, `Set-TransportRule` with `BlindCopyTo`, `RedirectMessageTo`, `AddToRecipients`, or `Set-OrganizationConfig` changes; on-prem Exchange: `Get-TransportRule | fl Name,BlindCopyTo,SentTo,From`. Rules created outside change process; external recipients; scope to executives or research mailboxes. `Set-Mailbox` forwarding as a fallback.
- REDCap hosts: web server child processes (`php`, `apache2`, `httpd`) spawning `sh`, `curl`, `wget`; file writes under `redcap/` webroot; outbound connections from the REDCap server; legacy REDCap version (unverified that version-specific CVEs apply, research does not list them).

## 6. Hunt queries
**Q1 — Servers talking to Google Sheets/Drive APIs or Graph (KQL / Defender XDR)**
```kql
let cloudApis = dynamic(["sheets.googleapis.com","sheets.google.com","drive.googleapis.com","www.googleapis.com","docs.google.com","drive.google.com","graph.microsoft.com","api.github.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (cloudApis)
| join kind=inner (DeviceInfo | summarize arg_max(Timestamp, *) by DeviceId | where DeviceType == "Server" or OSPlatform has "Linux" or DeviceName has_any ("sql","app","dc","fs")) on DeviceId
| where InitiatingProcessFileName !in~ ("chrome.exe","msedge.exe","firefox.exe","OneDrive.exe","Teams.exe","ms-teams.exe","GoogleDriveFS.exe","outlook.exe","MsSense.exe","svchost.exe")
| summarize Conns=count(), Days=dcount(bin(Timestamp,1d)), Urls=make_set(RemoteUrl,5), First=min(Timestamp), Last=max(Timestamp)
            by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine
| order by Days desc, Conns desc
```
How to read it: each row is a non-browser process on a server talking to these APIs. Sanctioned backup, sync and monitoring agents (Google Cloud agents, Azure Monitor, Defender) will appear; allow-list them by path. A process from `/var/tmp`, `/tmp`, a user profile or `ProgramData` with multi-day activity is a priority.

**Q2 — Beacon-like cadence to a single Google API endpoint (KQL / Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(14d) and RemoteUrl has_any ("sheets.googleapis.com","drive.googleapis.com","www.googleapis.com")
| where InitiatingProcessFileName !in~ ("chrome.exe","msedge.exe","firefox.exe")
| sort by DeviceName, InitiatingProcessFileName, Timestamp asc
| serialize
| extend Prev = prev(Timestamp), PrevDev = prev(DeviceName), PrevProc = prev(InitiatingProcessFileName)
| where DeviceName == PrevDev and InitiatingProcessFileName == PrevProc
| extend Delta = datetime_diff('second', Timestamp, Prev)
| summarize N=count(), MedianDelta=percentile(Delta,50), StdDelta=stdev(Delta) by DeviceName, InitiatingProcessFileName
| where N > 500 and StdDelta < 0.3 * MedianDelta
| order by N desc
```
How to read it: low variance in inter-connection time (stdev below 30% of the median) over hundreds of connections means automated polling. GRIDTIDE polls cell A1 repeatedly. Legitimate scripts (cron jobs reading a sheet) also look like this, so confirm with the application owner.

**Q3 — Linux persistence: new systemd units and executables in /var/tmp (KQL / Sentinel Syslog or auditd)**
```kql
Syslog
| where TimeGenerated > ago(90d)
| where SyslogMessage has_any ("/var/tmp/xapt","/etc/systemd/system/","systemctl enable","nohup","vpnbridge","vpncmd","SoftEther")
| where SyslogMessage has_any ("/var/tmp","/tmp/","/dev/shm","vpnbridge","xapt")
| project TimeGenerated, Computer, ProcessName, SyslogMessage
| order by TimeGenerated asc
```
How to read it: any auditd/EXECVE or syslog line referencing `/var/tmp/xapt` is a direct IOC from GTIG. For systemd, look for unit creation by an interactive user with `ExecStart` in temp paths. If auditd is not forwarded, run on-box: `find /etc/systemd /usr/lib/systemd -newermt 2026-01-01 -type f`, `ls -la /var/tmp`, `ss -tnp | grep -E 'vpn|xapt'`.

**Q4 — netsh portproxy and ntdsutil/wmic LOTL chain (KQL / Defender XDR)**
```kql
let portproxy = DeviceProcessEvents | where Timestamp > ago(90d)
  | where FileName =~ "netsh.exe" and ProcessCommandLine has "portproxy" and ProcessCommandLine has_any ("add","set")
  | project Timestamp, DeviceName, Kind="portproxy", Cmd=ProcessCommandLine, Account=AccountName;
let ntds = DeviceProcessEvents | where Timestamp > ago(90d)
  | where (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_any ("ifm","ac i ntds","create full"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has_any ("/node:","process call create","shadowcopy"))
     or (FileName =~ "reg.exe" and ProcessCommandLine has_all ("save","HKLM\\SAM"))
  | project Timestamp, DeviceName, Kind="lotl", Cmd=ProcessCommandLine, Account=AccountName;
let reg = DeviceRegistryEvents | where Timestamp > ago(90d) and RegistryKey has @"Services\PortProxy\v4tov4"
  | project Timestamp, DeviceName, Kind="portproxy-reg", Cmd=strcat(RegistryKey," ",RegistryValueName,"=",RegistryValueData), Account=InitiatingProcessAccountName;
union portproxy, ntds, reg | order by DeviceName, Timestamp asc
```
How to read it: `portproxy` on a server without a documented migration use is a relay. `ntdsutil ifm` outside a DC backup/maintenance task, or `wmic /node:` from servers, is credential theft/lateral movement. Group the same device across the three kinds for chain evidence.

**Q5 — DLL sideloading: signed EXE copied outside Program Files with unsigned DLL (KQL / Defender XDR)**
```kql
DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where FolderPath !startswith @"C:\Windows" and FolderPath !startswith @"C:\Program Files"
| where InitiatingProcessFolderPath matches regex @"(?i)\\(users|programdata|temp|perflogs|public)\\"
| where isempty(SHA1) == false
| join kind=inner (DeviceFileEvents | where Timestamp > ago(30d) and ActionType == "FileCreated" | project DllPath=FolderPath, DllName=FileName, CreatedAt=Timestamp, DeviceId, DllCreator=InitiatingProcessFileName) on DeviceId
| where FileName =~ DllName
| summarize Loads=count(), Procs=make_set(InitiatingProcessFileName,5), Creators=make_set(DllCreator,5) by DeviceName, FolderPath, FileName
| order by Loads desc
```
How to read it: signed binaries running from user/ProgramData folders that load DLLs created in the same folder. Prioritize cases where the DLL was dropped by an archive utility, script, or the same process chain, and where the EXE is an old vendor binary. Known good: portable apps and updaters; verify signer.

**Q6 — Exchange transport rules that copy mail externally (Sentinel / OfficeActivity)**
```kql
OfficeActivity
| where TimeGenerated > ago(365d)
| where OfficeWorkload == "Exchange" and Operation in ("New-TransportRule","Set-TransportRule","Enable-TransportRule")
| extend P = tostring(Parameters)
| where P has_any ("BlindCopyTo","RedirectMessageTo","AddToRecipients","CopyTo")
| project TimeGenerated, UserId, ClientIP, Operation, P
| order by TimeGenerated desc
```
How to read it: every rule with BCC/redirect recipients should be traceable to a change record (journaling, compliance archive). External or unknown recipients, creation from non-admin IPs, or rules scoped to few senders (executives/researchers) are exfil.

**Q7 — Splunk: non-browser processes to Google API hosts (Sysmon/proxy)**
```spl
index=proxy (dest_host="sheets.googleapis.com" OR dest_host="*.googleapis.com" OR dest_host="graph.microsoft.com")
| search NOT user_agent IN ("*Chrome*","*Edg*","*Firefox*","*OneDrive*","*Teams*")
| stats count dc(_time) as samples min(_time) as first max(_time) as last values(user_agent) as ua values(uri_path) as paths by src_ip dest_host
| where count > 200
| sort - count
```
How to read it: non-browser user agents (`Go-http-client`, `python-requests`, empty) from servers. Paths containing `/v4/spreadsheets/` plus `values` and `batchClear` match GRIDTIDE behavior.

## 7. Checklist
**Scoping**
- [ ] Decide whether we match target sectors (telecom, government, defense, medical/academic research) or run exposed legacy apps such as REDCap; if not, deprioritize.
- [ ] Inventory servers with legitimate Google/Graph integrations and their process paths (allow-list).
- [ ] Confirm telemetry: Linux auditd/Sysmon for Linux, EDR on servers, proxy logs with user agent and URI path, Graph activity logs.
- [ ] Identify edge devices and SOHO routers (branch offices, home offices) and their log availability.
- [ ] Confirm retention ≥ 12 months for sign-in, Exchange audit and proxy logs (or state data gap).

**Execution**
- [ ] Run Q1 (servers to Google/Graph APIs); triage each unique process/path.
- [ ] Run Q2 for beacon-like cadence; check sheet IDs/file IDs and who owns them.
- [ ] Search Linux hosts for `/var/tmp/xapt`, new systemd units, SoftEther binaries (Q3 or on-box commands).
- [ ] Run Q4 for netsh portproxy, ntdsutil, wmic and SAM/SYSTEM saves; compare with admin change records.
- [ ] Run Q5 for sideloading; submit unknown DLL hashes for analysis.
- [ ] Run Q6; review every transport rule and journaling rule.
- [ ] Review sign-ins to VPN/OWA/admin portals from residential or SOHO IPs; list accounts and compare with expected locations.
- [ ] Check service principals and app registrations reading mail/drive with server-origin IPs; review `AADServicePrincipalSignInLogs`.
- [ ] Check REDCap or similar legacy apps for webshell/child-process evidence and patch level.
- [ ] Check for signed-but-unknown kernel drivers (Sysmon 6) and hidden services.

**Close-out**
- [ ] Record per finding: host, process, remote API object ID, first/last seen, account.
- [ ] Hand confirmed IOCs and tuned analytics to detection engineering (section 10).
- [ ] Consider reporting to national CERT/authority if confirmed (state-sponsored intrusions).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Server calls `sheets.googleapis.com` | Known script/app owned by a team, runs from an app directory, documented | ELF/EXE in `/var/tmp`, `/tmp`, user profile, ProgramData; fixed-interval polling; no owner |
| `netsh portproxy` | Documented migration or lab use, removed after | On a DC/server, listening on high port, creating firewall rule, no ticket |
| `ntdsutil ifm` | DC maintenance by named admin with change ticket | From non-admin session or remote exec, outputs copied off the DC |
| Signed EXE loads local DLL | Vendor portable app in managed location | Signed binary copied to temp/ProgramData with unrelated DLL; DLL unsigned or new |
| Transport rule BCC | Compliance journaling, internal recipient, documented | External recipient, created recently from an unusual IP, scoped to few senders |
| VPN login from SOHO IP | User works from home, ISP matches history | Admin account, new ISP/router ASN, many accounts from one residential IP, follows lateral activity |
| New systemd unit | Config management (Ansible/Puppet) created it | Created manually over SSH, ExecStart in `/var/tmp` or `/tmp` |

## 9. If confirmed (first response)
- Do not wipe: take memory and disk images from affected hosts; capture network connections and the spreadsheet/file ID or API token used for C2.
- Block the API credentials/tokens: request takedown of the attacker's sheet/Drive object via the provider; revoke OAuth apps and service-principal secrets seen in Graph logs.
- Isolate hosts; do not alert via compromised mail systems; use out-of-band communications.
- Reset credentials: domain admins and service accounts, `krbtgt` twice if NTDS theft is suspected; rotate SSH keys; remove attacker `authorized_keys`.
- Remove portproxy rules, systemd units, SoftEther components and malicious transport rules after evidence capture.
- Review mail and data accessed through transport rules; assess data exposure.
- Hunt the whole estate for the same indicators and for edge/SOHO device compromise; patch or replace.
- Notify authorities (CERT/CISA equivalent) and sector contacts; consider that dwell is long and scope broadly.

## 10. Detection engineering follow-up
- Analytic rule: server/non-browser process contacting Google Sheets/Drive/Graph APIs outside the allow-list (Q1).
- Analytic rule: beacon cadence detection (Q2) on API hosts.
- Analytic rule: `netsh portproxy add`, PortProxy registry writes, ntdsutil IFM outside DC change windows (Q4).
- Analytic rule: new transport rule with BCC/redirect (Q6).
- Analytic rule: new systemd unit with ExecStart in temp paths; file creation in `/var/tmp` executable.
- **Hardening:**
  - Egress filtering: servers should reach only required SaaS endpoints; block `sheets.googleapis.com`/`drive.googleapis.com` for servers lacking a business need; use proxy with TLS inspection and user-agent logging.
  - Application allow-listing (WDAC/AppLocker) and DLL load restrictions; block execution from `/var/tmp`, `/tmp` (noexec mounts).
  - Patch internet-facing apps (REDCap etc.), restrict admin portals, MFA on VPN; monitor and restrict logins from residential IPs for admin accounts.
  - Restrict Graph app permissions, require admin consent, monitor service-principal sign-ins from server IPs.
  - Remove or monitor SOHO routers used for VPN or remote work; apply guidance from the NCSC/Five Eyes covert-networks advisory.
  - Enable auditd/Sysmon for Linux and ship to SIEM.

## 11. References
- https://securityaffairs.com/188521/apt/google-gtig-disrupted-china-linked-apt-unc2814-halting-attacks-on-53-orgs-in-42-countries.html
- https://www.securityweek.com/chinese-hackers-target-medical-military-and-ai-research-in-north-america/
- https://www.ic3.gov/CSA/2026/260423.pdf (China-nexus covert networks)
- https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/defending-against-china-nexus-covert-networks-of-compromised-devices
- https://www.ncsc.gov.uk/news/ncsc-and-partners-issue-advice-to-counter-china-linked-campaign-targeting-thousands-of-devices
- https://research.checkpoint.com/2026/silver-dragon-targets-organizations-in-southeast-asia-and-europe/
