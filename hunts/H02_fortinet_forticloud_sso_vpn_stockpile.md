# H02 — Fortinet: FortiCloud SSO bypass, FortiClient EMS, and pre-exploited FortiGate / brute-forced VPN access

| Field | Value |
|---|---|
| Hunt ID | H02 |
| Category | Edge / perimeter |
| Priority | **P1** |
| Intel basis | FortiCloud SSO auth bypass CVE-2026-24858 (KEV 2026-01-27; FG-IR-26-060; FortiOS, FortiManager, FortiAnalyzer, also FortiProxy/FortiWeb per advisory); FortiClient EMS CVE-2026-35616 (KEV 2026-04-06, zero-day) and SQLi CVE-2026-21643 (KEV 2026-04-13); other 2026 Fortinet KEV items (FortiSandbox CVE-2026-25089/39808, FortiOS CVE-2025-68686, CVE-2025-25249, FortiMail CVE-2026-104286, CVE-2025-61624). The Gentlemen: ~14,700 pre-exploited FortiGates (CVE-2024-55591) + ~969 brute-forced VPN creds (Check Point). Gunra AA26-222A (2026-08-10): CVE-2024-55591, CVE-2025-24472, default-cred SSL-VPN admin. Nightspire: same FortiGate CVE. Sandworm DynoWiper after FortiGate misconfig vs ~30 Polish energy sites (ASEC, Jan 2026). Refs: `research/02 §3`, `research/03 §1.3, 1.6, 1.9, 2.2` |
| Intel confidence | High for KEV facts; Medium for The Gentlemen/Gunra/Nightspire access claims (Check Point verified, advisory secondary); Low for Sandworm (secondary) and for the "unverified detail" Fortinet CVEs |
| Preconditions | We run FortiGate/FortiOS (SSL-VPN or admin exposed), FortiManager/FortiAnalyzer, FortiClient EMS, or FortiCloud SSO login enabled on any device. Skip if no Fortinet products. |
| Time window | 2026-01-01 → today. CVE-2024-55591 is a 2024/25 bug: pre-exploited devices could hold persistence from 2025, so review config and admin accounts regardless of date. |

## 1. Hypothesis
An adversary has logged in to one of our FortiGate/FortiManager devices through the FortiCloud SSO bypass, through a stockpiled pre-exploitation foothold (CVE-2024-55591 and similar) or through brute-forced/default SSL-VPN credentials, created a rogue local admin or VPN user, tampered with VPN config, and is using VPN access to move into the internal network. A FortiClient EMS server may have been exploited pre-auth. This is visible as admin logins from unknown IPs, local admin/VPN user creation outside change windows, config changes with no ticket, and VPN-pool sources scanning or authenticating internally.

## 2. Threat intel summary
- **CVE-2026-24858 (FortiCloud SSO):** auth bypass via alternate path, CVSS 9.4. Two malicious FortiCloud accounts (locked out 2026-01-22) logged in to devices registered to *other* tenants and created local admin accounts, on fully patched devices. Fortinet temporarily disabled FortiCloud SSO. CISA guidance also covered VPN config tampering (Japanese press, March).
- **FortiClient EMS:** CVE-2026-35616 (improper access control, pre-auth, CVSS 9.1-9.8, FG-IR-26-099) zero-day with emergency hotfix, reported by Defused; related SQLi CVE-2026-21643 already exploited when KEV-added 2026-04-13.
- **The Gentlemen** (Check Point): stockpile of ~14,700 pre-exploited FortiGate devices (CVE-2024-55591) plus ~969 brute-forced FortiGate VPN credentials. Post-access they use PsExec, scheduled tasks, hidden SMB share `share$`, shadow-copy deletion.
- **Gunra** (CISA/FBI AA26-222A, 2026-08-10): FortiOS/FortiProxy CVE-2024-55591 and CVE-2025-24472; SSL-VPN admin account with default creds and no lockout; then credential dumping, OpenSSH tunnels, 7-Zip, Rclone, FileZilla.
- **Nightspire:** same FortiGate CVE; encrypts OneDrive cloud data.
- **Sandworm:** DynoWiper deployed after a FortiGate misconfiguration against ~30 Polish energy sites (ASEC, Jan 2026; secondary).
- Other 2026 Fortinet KEV additions have little or no post-exploitation detail (unverified): FortiSandbox command injection, FortiMail path traversal, FortiAnalyzer/FortiManager path traversal CVE-2025-61624 (MS-ISAC says Fortinet confirmed exploitation), CVE-2025-25249 (one report: Node.js RAT, unverified).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | FortiCloud SSO bypass login to the GUI/API, or use an old CVE-2024-55591 foothold; exploit FortiClient EMS pre-auth |
| 2 | Initial Access | T1078 Valid Accounts, T1110.001 Password Guessing | Brute-force or default-credential SSL-VPN / admin logins from VPS IPs |
| 3 | Persistence | T1136.001 Local Account | Create local admin on FortiOS/FortiManager and local VPN users |
| 4 | Defense Evasion | T1562.004 Disable or Modify System Firewall | Edit firewall policies, VPN portals, address objects, add permissive policy |
| 5 | Defense Evasion | T1070 Indicator Removal | Delete logs or disable logging to FortiAnalyzer/syslog |
| 6 | Credential Access | T1555 Credentials from Password Stores | Export config (contains LDAP bind creds, VPN user hashes); use LDAP bind account against AD |
| 7 | Discovery | T1018 Remote System Discovery, T1046 Network Service Discovery | Scan from VPN pool addresses; LDAP enumeration |
| 8 | Lateral Movement | T1021.001 RDP, T1021.002 SMB/Windows Admin Shares, T1570 Lateral Tool Transfer | RDP/SMB to servers from VPN pool; PsExec spread |
| 9 | Exfiltration | T1567.002 Exfiltration to Cloud Storage, T1048 Exfiltration Over Alternative Protocol | Rclone/FileZilla/7-Zip staging (Gunra) |
| 10 | Impact | T1486 Data Encrypted for Impact, T1485 Data Destruction | Ransomware (Gentlemen) or wiper (DynoWiper) |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| FortiGate event logs (admin login, config change, VPN) | `CommonSecurityLog` (CEF) / `Syslog` / Splunk Fortinet TA (`fortigate_event`, `fortigate_traffic`) | 1–5 |
| FortiManager / FortiAnalyzer logs | same; FortiAnalyzer GUI | 1, 3, 4 |
| FortiGate on-box | `show system admin`, `show user local`, `diagnose debug config-error-log read`, `execute log display`, config backups | 3–5 |
| FortiClient EMS host | Windows event logs, IIS/web logs, `DeviceProcessEvents`, SQL logs | 1 |
| AD / identity | `SecurityEvent` 4624/4625/4768/4769/4776/4720/4728/4732, `IdentityLogonEvents` | 6–8 |
| Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceRegistryEvents` | 8–10 |
| Firewall traffic from VPN pool | Traffic logs | 7, 8 |

## 5. What to look for (detailed)
**Step 1 — FortiCloud SSO bypass (CVE-2026-24858)**
- FortiOS event log `logid 0100032001` (admin login successful) or message `Administrator <user> logged in successfully from <ip>`, with `ui=sso(...)`, `method=sso` or login via "FortiCloud" for accounts you do not own. SSO admin logins from a FortiCloud account that is not on your own FortiCloud asset list are the key indicator. Cross-tenant logins show a FortiCloud user name/e-mail from an unfamiliar domain.
- If you do not use FortiCloud SSO and `admin-forticloud-sso-login` is enabled, that is a finding in itself. Fortinet's guidance includes disabling it; the intel here does not give the exact setting name for every product, so verify against FG-IR-26-060.
- Exploitation window: 2026-01-22 or earlier (the two accounts were locked out 2026-01-22); look back from early January.
- Devices were fully patched when hit, so version alone does not clear a device. Review admins and config on every device.

**Step 1 (alt) — CVE-2024-55591 pre-exploitation foothold**
- Evidence persists in config: unknown local admin users, admins with random 5-char names, unusual `trusted host` settings, local VPN users (`config user local`), SSL-VPN settings with a changed portal, new `system interface` or `system automation-stitch`, and symbolic-link persistence in the SSL-VPN filesystem (post-patch persistence is a known FortiGate technique; verify on-box with a vendor-supplied scan, because exact files are not in the research).
- Devices unpatched during 2025 should be treated as potentially pre-exploited and sold in the stockpile.

**Step 1 (EMS) — FortiClient EMS CVE-2026-35616 / 21643**
- EMS web (IIS/Apache) requests that return 200 with no authenticated session, followed by `cmd.exe`, `powershell.exe`, `certutil.exe`, or `mshta.exe` children of the web or SQL Server process (`sqlservr.exe`, `httpd.exe`, `w3wp.exe`). `sqlservr.exe` spawning `cmd.exe` indicates SQLi → `xp_cmdshell`.
- EMS host making outbound connections to the internet other than Fortinet update servers.
- New EMS admins; changes to endpoint policies, deployed software, or exclusions; EMS-managed endpoints suddenly receiving new scripts.

**Step 2 — brute force and valid creds**
- Event log: repeated `Failed login` / `ssl-login-fail` messages (`logid 0101039426` family — treat IDs as examples, verify in your FortiOS version) from one source against many users, followed by a success from the same IP.
- Successful VPN login for an account with no recent history, or for the **default / built-in** accounts (e.g. an admin or test account with default creds). Gunra specifically used SSL-VPN admin with default creds and no lockout.
- VPN logins from hosting/VPS ASNs, TOR, commercial VPN; same user from two countries.
- Lockout policy: check `config user setting` and `config system global` (admin-lockout-threshold) — no lockout enables the above.

**Step 3–5 — persistence and tampering**
- Event type "Config" / attribute-configured events (`logid` family 01000445xx, verify), `cfgpath` containing `system.admin`, `user.local`, `vpn.ssl.settings`, `vpn.ssl.web.portal`, `firewall.policy`, `log.syslogd`, `log.fortianalyzer.setting`, `system.global`, `system.automation-stitch`, `system.admin` with `cfgobj` created outside change windows. Capture fields `user`, `ui` (`GUI(ip)`, `ssh(ip)`, `jsconsole`, `sso`), `action`, `cfgpath`, `cfgattr`, `msg`.
- New local admin names (`logid 0100044547` object created), especially from `ui=sso` or from a management IP not in your list.
- New firewall policy with `srcaddr all` / `dstaddr all` / `service ALL` allowing the VPN pool to everything.
- Logging disabled or redirected: `log.syslogd.setting` status disable, FortiAnalyzer connection dropped, log disk wipe (`execute log delete`), sudden silence in the SIEM from the device.
- VPN config tampering (CISA guidance): added portal, split-tunnel routing, DNS server changes, new realms, new user groups mapped to broad portals.

**Step 6–8 — after the appliance**
- LDAP bind account configured on the FortiGate (`config user ldap`) authenticating from non-FortiGate IPs (4624/4776/4768 sources).
- VPN pool addresses (`config vpn ssl settings` → `tunnel-ip-pools`) acting as scanners: >20 distinct internal destination IPs on 445/3389/135/5985/22 within 15 min, or SMB share enumeration, `ADMIN$` writes, PsExec service creation (7045 `PSEXESVC`), sessions of type 3/10 logons to many hosts from one source.
- The Gentlemen artifacts (post-access): scheduled task `gentlemen_system`, tasks `UpdateSystem`/`UpdateUser`, `DefU`, `UpdateGU`, `UpdateGU2`, services `DefSvc`, `UpdateSvc`, `UpdateSvc2`, Run values `GupdateS`/`GupdateU`, hidden share `share$`, `C:\Temp\psexec.exe`, Defender exclusion for `C:\`, `vssadmin`/`wmic` shadow delete, `wevtutil cl`. Extension `.umc16h`, note `README-GENTLEMEN.txt`.
- Gunra artifacts: OpenSSH tunnels (`ssh.exe -R/-L/-D` from servers), 7-Zip archives staged, Rclone (`rclone.exe` with `copy`/`sync`, config file with cloud remotes), FileZilla.
- Sandworm-style: a FortiGate with permissive misconfiguration followed by wiper activity; look for mass file-overwrite events and `wevtutil` clears on OT-adjacent Windows hosts.

## 6. Hunt queries
**Q1 — FortiGate admin logins, SSO and unknown sources (KQL / Sentinel, CEF via `CommonSecurityLog`)**
```kql
let mgmtIPs = dynamic(["203.0.113.10"]); // replace with your admin/jump host IPs
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Fortinet"
| where Activity has_any ("login","Admin login") or Message has_any ("logged in successfully","Administrator","sso")
| extend LogID = extract(@"logid=""?(\d+)", 1, AdditionalExtensions),
         UI = extract(@"ui=""?([^\s""]+)", 1, AdditionalExtensions),
         AdminUser = coalesce(SourceUserName, extract(@"user=""?([^\s""]+)", 1, AdditionalExtensions))
| where Message has "success" or Activity has "success"
| where SourceIP !in (mgmtIPs)
| summarize Logins=count(), First=min(TimeGenerated), Last=max(TimeGenerated), UIs=make_set(UI), IPs=make_set(SourceIP, 20) by DeviceName, AdminUser
| order by First asc
```
How to read it: every row is an admin login from outside the known admin IPs. Any `sso` UI value for a user you do not recognise, or an admin name you cannot map to a person, is a lead for CVE-2026-24858. Field names depend on the connector; check one raw event.

**Q2 — Config changes to admins, VPN, policies, logging (KQL / Sentinel)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Fortinet"
| extend CfgPath = extract(@"cfgpath=""?([^\s""]+)", 1, AdditionalExtensions),
         Obj = extract(@"cfgobj=""?([^\s""]+)", 1, AdditionalExtensions),
         UI = extract(@"ui=""?([^\s""]+)", 1, AdditionalExtensions),
         Admin = extract(@"user=""?([^\s""]+)", 1, AdditionalExtensions)
| where CfgPath has_any ("system.admin","user.local","vpn.ssl","firewall.policy","log.syslogd","log.fortianalyzer","system.automation","system.global","user.ldap","router.static")
| summarize Changes=count(), Objects=make_set(Obj,20), First=min(TimeGenerated) by DeviceName, Admin, UI, CfgPath, bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```
How to read it: join to the change calendar. Changes by `sso`, by an unknown admin, outside business hours, or touching `system.admin`/`user.local`/`log.*` are priority. Silence after a `log.*` change means logging was cut.

**Q3 — SSL-VPN brute force then success, hosting ASN (KQL / Sentinel)**
```kql
let fails = CommonSecurityLog
| where TimeGenerated > ago(90d) and DeviceVendor =~ "Fortinet"
| where Message has_any ("login failed","ssl-login-fail","Authentication failed")
| summarize Fails=count(), Users=dcount(SourceUserName) by SourceIP, bin(TimeGenerated, 1h)
| where Fails > 10 or Users > 5;
let wins = CommonSecurityLog
| where TimeGenerated > ago(90d) and DeviceVendor =~ "Fortinet"
| where Message has_any ("tunnel-up","ssl-new-con","login successful","SSL tunnel established")
| project WinTime=TimeGenerated, SourceIP, SourceUserName;
fails | join kind=inner wins on SourceIP
| where WinTime between (TimeGenerated .. TimeGenerated + 6h)
| project SourceIP, FailWindow=TimeGenerated, Fails, Users, WinTime, SourceUserName
```
How to read it: a source that fails against many users and then succeeds is brute force that worked (The Gentlemen's ~969 brute-forced creds). Reset that user's creds and review the session's internal activity (Q4). Enrich the IP with ASN and country.

**Q4 — VPN pool address scanning or lateral movement inside the network (KQL / Defender XDR)**
```kql
let vpnPool = "10.99.0.0/24"; // SSL-VPN tunnel pool(s)
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where ipv4_is_in_range(LocalIP, vpnPool) or ipv4_is_in_range(RemoteIP, vpnPool)
| where RemotePort in (445, 3389, 135, 5985, 22, 389, 88)
| summarize Dst=dcount(RemoteIP), Ports=make_set(RemotePort), Conns=count() by LocalIP, bin(Timestamp, 15m)
| where Dst >= 15
| order by Timestamp asc
```
How to read it: normal VPN users reach a handful of hosts. More than 15 distinct internal targets in 15 minutes is scanning. Cross-reference the VPN session username (Fortinet tunnel logs map user to pool IP at that time) and the target hosts' 4624 type 3/10 events.

**Q5 — Gentlemen / Gunra post-access artifacts on Windows (KQL / Defender XDR)**
```kql
union
 (DeviceProcessEvents | where Timestamp > ago(120d)
   | where ProcessCommandLine has_any ("gentlemen_system","DefSvc","UpdateSvc","UpdateGU","GupdateS","GupdateU","share$","--spread","--password","README-GENTLEMEN")
        or (FileName =~ "psexec.exe" and ProcessCommandLine has "-h" and ProcessCommandLine has "-c" and ProcessCommandLine has "-f")
        or (FileName =~ "rclone.exe")
        or (FileName =~ "ssh.exe" and ProcessCommandLine has_any (" -R "," -D "," -L "))
   | project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, AccountName),
 (DeviceRegistryEvents | where Timestamp > ago(120d)
   | where RegistryValueName in~ ("GupdateS","GupdateU")
   | project Timestamp, DeviceName, FileName=RegistryValueName, ProcessCommandLine=RegistryValueData, InitiatingProcessFileName, AccountName=InitiatingProcessAccountName)
| order by Timestamp asc
```
How to read it: any hit is high confidence for The Gentlemen. Rclone, OpenSSH reverse tunnels and PsExec with `-h -c -f` are medium (Gunra/admin tooling); check the account and source host, and trace back to a VPN pool IP.

**Q6 — FortiClient EMS host: SQL/web process spawning shells (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(120d)
| where DeviceName has_any ("ems","forticlient") // fill in
| where InitiatingProcessFileName in~ ("sqlservr.exe","w3wp.exe","httpd.exe","java.exe","node.exe")
| where FileName in~ ("cmd.exe","powershell.exe","certutil.exe","mshta.exe","bitsadmin.exe","curl.exe","whoami.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
```
How to read it: a database or web process launching a command interpreter on the EMS host is the SQLi/RCE signature (CVE-2026-21643, CVE-2026-35616). Treat each as incident; EMS has broad control over endpoints.

**Q7 — Splunk: FortiGate admin and config events (Fortinet add-on)**
```spl
index=fortinet (sourcetype="fgt_event" OR sourcetype="fortigate_event") earliest=-120d
(logdesc="Admin login successful" OR logdesc="Object attribute configured" OR logdesc="Object configured" OR cfgpath IN ("system.admin","user.local","vpn.ssl.settings","log.syslogd.setting","log.fortianalyzer.setting"))
| stats count min(_time) as first max(_time) as last values(ui) as ui values(cfgpath) as paths values(srcip) as srcip by devname user action
| sort first
```
How to read it: `ui` containing `sso` or an `srcip` outside the admin allow-list is a lead; `paths` showing `system.admin`/`user.local` creation without a ticket is a rogue-account lead. Field names (`ui`, `cfgpath`, `logdesc`) follow the Fortinet add-on; adjust to your TA version.

## 7. Checklist
**Scoping**
- [ ] List every Fortinet asset (FortiGate, FortiManager, FortiAnalyzer, FortiProxy, FortiWeb, FortiClient EMS, FortiSandbox, FortiMail) with version and exposure (internet admin GUI, SSL-VPN).
- [ ] Check whether FortiCloud SSO login is enabled on each device and who owns the FortiCloud account(s).
- [ ] Confirm patch dates against FG-IR-26-060 and FG-IR-26-099; note devices that were unpatched in 2025 (CVE-2024-55591).
- [ ] Confirm syslog from devices to the SIEM, and retention ≥ 120 days; confirm the SSL-VPN tunnel-IP pool ranges and LDAP bind accounts.

**Execution**
- [ ] On every device export the admin list (`show system admin`) and local users (`show user local`); reconcile against HR/IT records. Investigate every unknown or recently created entry.
- [ ] Review `show full-configuration` diff against last known-good backup (firewall policy, SSL-VPN portals, tunnel-ip-pools, DNS, syslog, automation-stitch, static routes).
- [ ] Run Q1 and Q2 across all devices; investigate any SSO login or admin change outside a change window.
- [ ] Run Q3 and reset credentials of any user following a brute-force-then-success pattern.
- [ ] Confirm no default/built-in accounts accept SSL-VPN logins, and that lockout is enforced.
- [ ] Run Q4 for VPN pool scanning; trace to the VPN username and target hosts.
- [ ] Run Q5 on endpoints for Gentlemen/Gunra artifacts, including Rclone, OpenSSH tunnels and PsExec.
- [ ] Run Q6 on FortiClient EMS hosts; check EMS admin list and policy changes since 2026-03.
- [ ] For OT-adjacent sites, review FortiGate policy for any-any rules (Sandworm DynoWiper pattern).
- [ ] Check for unexplained log silence from any Fortinet device (heartbeat gap > 1 h).

**Close-out**
- [ ] Record per device: version, admins found, rogue accounts, config deltas, verdict.
- [ ] Rotate all FortiGate admin, VPN, LDAP bind, IPsec PSK and certificate secrets on any device with a finding.
- [ ] Log outcome: Confirmed / No evidence / Data gap; hand rules to detection engineering.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Admin login via SSO | Our own FortiCloud account, from a known analyst | FortiCloud identity not ours, unknown source IP, followed by `system.admin` change |
| New local admin | Ticket exists and creator is a known admin | Random-looking name, created via SSO or from external IP, no ticket |
| VPN success after many failures | User mistyped from corporate IP | Hosting/VPS ASN, many users targeted, first-seen account |
| Policy change allowing any→any | Documented migration | VPN pool → all, created outside window, by a new admin |
| Rclone/OpenSSH tunnel from a server | Backup team tooling on a known host | Run by a VPN-origin session, to unknown cloud remote, staged archives |
| EMS host spawning cmd/powershell | Vendor installer during change | Parent is `sqlservr.exe` or web process |

## 9. If confirmed (first response)
- Cut the device's management exposure; restrict admin GUI to a management network. Take a config backup and `diagnose` output for evidence before changes.
- Remove rogue admins/VPN users; disable FortiCloud SSO if not needed; restore known-good config.
- Rotate every secret on the device (admin passwords, LDAP bind, IPsec PSKs, SSL-VPN certs, API tokens) and treat VPN users' creds as exposed (force reset and re-enrol MFA).
- Block attacker IPs and review all VPN sessions from them; trace internal activity from the pool IP(s).
- If Gentlemen/Gunra artifacts are present, invoke the ransomware playbook: isolate hosts, protect backups and ESXi, snapshot memory.
- For EMS: isolate host, rotate EMS admin and certificates, review deployed policies and software pushed to endpoints.
- Upgrade to patched firmware; do not rely on the patch alone to clear a pre-existing compromise.

## 10. Detection engineering follow-up
- Rule: FortiGate admin login with `ui=sso` from unrecognised identity or IP.
- Rule: `system.admin` or `user.local` object created, joined with change calendar.
- Rule: logging config modified or device heartbeat silent > 1 h.
- Rule: VPN login success after ≥ 10 failures from the same source or user.
- Rule: VPN pool IP connecting to ≥ 15 internal hosts in 15 min.
- Rule: SQL/web process spawning a shell on EMS hosts.
- **Hardening:** disable FortiCloud SSO if unused; restrict admin interface to a management VLAN/trusted hosts; enforce MFA on SSL-VPN and admin; remove default accounts; enable lockout; send logs off-box in real time; patch Fortinet within days of a KEV addition; segment the VPN pool with least-privilege policies.

## 11. References
- https://thehackernews.com/2026/01/fortinet-patches-cve-2026-24858-after.html
- https://fortiguard.com/psirt/FG-IR-26-060
- https://tenable.com/blog/cve-2026-35616-fortinet-forticlientems-improper-access-control-vulnerability-exploited-in-the
- https://www.ic3.gov/CSA/2026/260810.pdf (Gunra AA26-222A)
- https://microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
