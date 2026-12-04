# H06 — SonicWall SMA1000 / SonicOS SSL-VPN compromise (INC chain, custom malware, Akira entry, EnCase BYOVD)

| Field | Value |
|---|---|
| Hunt ID | H06 |
| Category | Edge |
| Priority | **P1** |
| Intel basis | SMA1000 SSRF + code-injection chain CVE-2026-15409 / CVE-2026-15410 (KEV 2026-07-14, ransomware "Known", INC ransomware per Resecurity, found by Rapid7 MDR); SMA1000 zero-day chain CVE-2026-83548 / CVE-2026-83549 (KEV 2026-09-02, used to push custom malware, family not identified); SonicOS SSLVPN single-factor auth CVE-2026-19868 (KEV 2026-11-06, no detail found, unverified); Akira SonicWall SSL-VPN entry (CVE-2024-40766, credential reuse, OTP-MFA accounts targeted, exfil in ~2 h, new admin accounts, Datto RMM on a DC; Cynet 1H-2026, Arctic Wolf/Rapid7, joint advisory update Nov 2025); revoked EnCase driver BYOVD after SonicWall SSL VPN credential compromise (Huntress, early 2026). Refs: `research/02 §7`, `research/03 §1.2, §1.5`, `research/05 §4.1` |
| Intel confidence | High for KEV facts (CVE, dates, ransomware flag); Medium for INC link and Akira detail (secondary, Cynet claim is single-source); Low for CVE-2026-19868 and the custom-malware family (unverified) |
| Preconditions | We run SonicWall SMA1000 (6210/7210/8200v) and/or a SonicWall firewall with SSL-VPN (SonicOS) reachable from the internet; or a vendor/MSP connects to us through SonicWall. If none, run only the BYOVD and Akira-endpoint checks (Q4, Q5) |
| Time window | SMA1000: 2026-06-01 → today (before first KEV add 2026-07-14, with margin). SonicOS SSL-VPN credential use: 180 days. Akira-style endpoint activity: 90 days |

## 1. Hypothesis
An adversary (INC or Akira affiliate, or the actor behind the SMA1000 custom-malware chain) has gained access to our SonicWall SMA1000 through the SSRF-to-code-execution chain, or to our SonicWall SSL-VPN through reused or stolen credentials (including OTP-MFA accounts). From the VPN they enumerate, create admin accounts, install RMM tooling, kill EDR with a vulnerable driver, and exfiltrate data within hours. This would be visible as unexpected appliance requests and files, VPN sessions that do not match user behaviour, a burst of internal discovery from the VPN pool, new privileged accounts, and driver or RMM installs on a DC or file server.

## 2. Threat intel summary
- **CVE-2026-15409 / CVE-2026-15410 (SMA1000, 6210/7210/8200v):** SSRF (CVSS 10) chained to root code injection/path traversal in the `ctrl-service` `remove_hotfix` handler. KEV-added 2026-07-14; CISA later flagged ransomware use. Rapid7 MDR found the zero-day in a customer; Resecurity ties it to INC ransomware.
- **CVE-2026-83548 / CVE-2026-83549 (SMA1000):** max-severity SSRF plus OS command injection, KEV 2026-09-02, exploited as a zero-day chain to push custom malware (BleepingComputer headline; the malware family was not identified in the research).
- **CVE-2026-19868 (SonicOS SSLVPN):** "single-factor authentication", KEV 2026-11-06. No further detail found (unverified); treat as possible MFA bypass or MFA-not-enforced condition.
- **Akira (2026):** Cynet's 1H-2026 report claims every Akira host breach it root-caused entered through SonicWall SSL-VPN (single-source, secondary). Reported tradecraft: credential reuse, targeting of accounts with OTP-based MFA, exfiltration in about 2 hours in some incidents, creation of new admin accounts, Datto RMM installed on a domain controller. CVE-2024-40766 (SonicWall) is also on GTIG's most-exploited list for ransomware IR in 2025.
- **EnCase BYOVD (Huntress, early 2026):** after SonicWall SSL VPN credential compromise, attackers installed the revoked EnCase forensic driver and used it to kill security tools. Pattern: install the driver and confirm it loaded, then run the killer separately.
- **Mandiant 2025 IR (GTIG 2026-03-16):** exfiltration in ~77% of intrusions; RDP for lateral movement in ~85%; Advanced IP Scanner/SoftPerfect/Angry IP in ~50%; RMM tools in ~24%.
- IOC gap: no IPs, hashes or file names are given for these chains in the research. Do not expect IOC matching to carry this hunt; it is behavioural.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Send SSRF requests to the SMA1000 management/web interface, then trigger `remove_hotfix` code injection for root |
| 2 | Initial Access | T1078 Valid Accounts / T1133 External Remote Services | Log in to SSL-VPN with reused or stolen credentials, including accounts using OTP MFA |
| 3 | Persistence | T1505 Server Software Component (appliance implant) | Drop custom malware or modified binaries/scripts on the SMA1000 |
| 4 | Credential Access | T1555 Credentials from Password Stores / T1003 OS Credential Dumping | Extract LDAP bind and local accounts from appliance config; dump LSASS and NTDS from hosts |
| 5 | Discovery | T1046 Network Service Discovery, T1018 Remote System Discovery | Scan from the VPN pool with Advanced IP Scanner, SoftPerfect, Angry IP |
| 6 | Persistence / Privilege Escalation | T1136.002 Domain Account, T1098 Account Manipulation | Create new admin accounts and add them to Domain Admins |
| 7 | Persistence | T1219 Remote Access Software | Install Datto RMM (or AnyDesk/ScreenConnect) on a DC or file server |
| 8 | Defense Evasion | T1562.001 Disable or Modify Tools, T1068 Exploitation for Privilege Escalation | Load the revoked EnCase driver as a kernel service, then terminate EDR processes |
| 9 | Lateral Movement | T1021.001 RDP, T1021.002 SMB/Admin Shares | RDP and PsExec to servers from the VPN pool |
| 10 | Exfiltration | T1567.002 Exfiltration to Cloud Storage, T1041 Exfiltration Over C2 | Rclone/WinSCP/MEGAsync of file shares within ~2 hours of first login |
| 11 | Impact | T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery | Deploy INC or Akira encryptor, delete shadow copies |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| SonicWall SMA1000 / SonicOS logs (syslog) | `CommonSecurityLog`, `Syslog`, or Splunk `index=sonicwall` | 1, 2 |
| On-box SMA1000 | AMC audit/system logs, file integrity | 1, 3 |
| Windows Security (DCs, servers) | `SecurityEvent` 4624, 4625, 4720, 4728, 4732, 4768, 4769, 4662 | 2, 4, 6, 9 |
| Defender XDR endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceLogonEvents` | 4–10 |
| System / driver logs | Sysmon 1, 3, 6, 11; System 7045; Security 4697; CodeIntegrity Operational 3023/3033/3076 | 7, 8 |
| Identity | `IdentityDirectoryEvents`, `IdentityLogonEvents` | 4, 6 |
| Firewall/NetFlow | Egress to cloud storage; VPN pool to internal | 5, 9, 10 |

## 5. What to look for (detailed)
**Step 1 — SMA1000 exploitation (on-box and syslog)**
- Appliance web logs: requests to internal-only or loopback targets via URL parameters (SSRF indicators such as `127.0.0.1`, `localhost`, `169.254.`, internal management IPs in query strings) from external IPs, followed within seconds by requests touching hotfix/control endpoints. The research names only the `ctrl-service` and `remove_hotfix` function; confirm exact URL paths from the SonicWall/Rapid7 advisories.
- Unexpected processes, new files or modified timestamps in system paths on the SMA1000; new cron entries or startup scripts; outbound connections from the appliance to internet IPs other than SonicWall update/licensing hosts.
- Appliance reboots or hotfix install/removal events outside change windows (the `remove_hotfix` handler is the abuse target).
- Version: any SMA1000 not at the fixed build for CVE-2026-15409/15410 and CVE-2026-83548/83549 was exposed from the KEV date. Because exploitation preceded KEV (Rapid7 found it as a zero-day), look back before 2026-07-14 and before 2026-09-02.

**Step 2 — SSL-VPN credential abuse (firewall/SMA logs)**
- Multiple accounts failing from one source IP then one success (password spraying), or one account succeeding from several countries/ASNs inside 24 h.
- Successful logins for accounts that normally never use VPN, service accounts, vendor accounts, or accounts of departed staff.
- Logins from hosting/VPS ASNs or residential proxy ranges (see H07). Impossible travel across consecutive sessions.
- Where OTP MFA is used: successes with very short gap between password and OTP, repeated OTP failures then success, or a sudden change in OTP seed registration. For CVE-2026-19868, any SSL-VPN login with "single factor" in the auth method field, for users who should have MFA (field name varies by firmware).
- Session duration and bytes: short session with high inbound scan traffic to many internal IPs.

**Step 5 — discovery from the VPN pool**
- Source = VPN address pool: one IP contacting >50 distinct internal hosts on 445/3389/135/5985 in <10 min. Process names `advanced_ip_scanner.exe`, `Advanced IP Scanner`, `SoftPerfect` network scanner (`netscan.exe`), `ipscan` on hosts reached by RDP.
- `nltest /dclist`, `net group "Domain Admins" /domain`, `AdFind.exe`, AD exports written to `C:\Users\Public\Music\users.csv` / `AllWindows.csv` (GTIG artifacts).

**Step 6 — new admin accounts**
- Security 4720 (user created) then 4728/4732/4756 (added to Domain Admins, Administrators, Enterprise Admins) from a non-admin workstation or a host in the VPN-reached range, within hours of a VPN login. Account names mimicking service accounts or backup/IT staff.
- 4738/4724 (password reset), 5136 (AD object change) on privileged groups.

**Step 7 — RMM on a DC**
- Datto RMM agent (`AEMAgent`, `CagService`, Datto installer in `%ProgramFiles%\CentraStage` or `\Datto` — confirm path in your own estate) installed on a domain controller. Servers do not normally get RMM agents outside change records. Also AnyDesk, ScreenConnect, Splashtop, MeshAgent, RustDesk, Atera (GTIG RMM list).
- Sysmon 1/7045 for `msiexec` from user directories or URL; Sysmon 22 for `*.centrastage.net` / `*.dattormm.com` style domains (verify vendor domains against your approved list).

**Step 8 — EnCase revoked-driver BYOVD**
- Sysmon 6 driver load where the signature is revoked/expired or the driver name suggests EnCase (the legitimate EnCase forensic driver should not exist on servers/workstations outside the forensic team). Security 4697 / System 7045 with `ServiceType` kernel driver (type 1), image path in `C:\Windows\Temp`, `ProgramData`, `Users\Public` or user profile.
- `sc create ... type= kernel`, `sc start`, `fltmc` shortly after VPN login. CodeIntegrity 3023/3033/3076 blocklist or revoked-signature events. Then EDR service/process stop (Sysmon 5, Defender tamper alerts, sensor heartbeat gaps) within minutes.
- Registry: `HKLM\SYSTEM\CurrentControlSet\Services\<name>` with `Type=1` and unusual `ImagePath`; `HKLM\Software\Policies\Microsoft\Windows Defender` `DisableAntiVirus=1`.

**Step 9–10 — lateral movement and exfiltration**
- 4624 type 10 (RDP) and type 3 from VPN pool addresses to many servers; `PsExec.exe`/`PSEXESVC` service creation (7045). RDP in ~85% of Mandiant ransomware intrusions.
- Rclone (`rclone.exe`, `--config`, `copy ... mega:|remote:`), `MEGAsync.exe`, `WinSCP.exe`, `restic`, `AzCopy` (GTIG list). Large outbound transfers from file servers or the DC to cloud storage within ~2 h of the first VPN login. Renamed binaries ("rsync", "filerw").

**Step 11 — impact**
- `vssadmin delete shadows`, `wmic shadowcopy delete`, `wevtutil cl`, VM/backup deletion, mass file renames. Treat as incident, not hunt.

## 6. Hunt queries
**Q1 — VPN login followed by internal scanning from the VPN pool (KQL, Defender XDR)**
```kql
let vpnPool = dynamic(["10.99.0.0/24"]); // replace with SonicWall SSL-VPN / NetExtender / SMA address pools
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where ActionType in ("ConnectionSuccess","ConnectionAttempt","ConnectionFailed")
| where ipv4_is_in_any_range(LocalIP, vpnPool) or ipv4_is_in_any_range(RemoteIP, vpnPool)
| where RemotePort in (445,3389,135,5985,5986,22,389,636,88)
| summarize Hosts=dcount(DeviceName), Ports=make_set(RemotePort), First=min(Timestamp), Last=max(Timestamp) by LocalIP, bin(Timestamp, 15m)
| where Hosts > 25
| order by Timestamp desc
```
How to read it: one VPN address touching >25 internal devices on admin ports inside 15 minutes is scanning. Join the address to the VPN session log to get the user, then check if that user works in IT.

**Q2 — SonicWall VPN logins: spray, geography, single-factor (KQL, Sentinel CEF)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(180d)
| where DeviceVendor =~ "SonicWall"
| where Message has_any ("SSL-VPN","SSLVPN","NetExtender","user login","User login") 
| extend Success = Message has_any ("success","Success","authenticated"), Fail = Message has_any ("fail","Fail","denied","rejected")
| extend User = coalesce(DestinationUserName, SourceUserName, tostring(extract(@"(?i)user[ =:]+\"?([\w\.\-@\\]+)", 1, Message)))
| summarize Fails=countif(Fail), Succ=countif(Success), SrcIPs=dcount(SourceIP), IPs=make_set(SourceIP, 15), First=min(TimeGenerated), Last=max(TimeGenerated) by User
| where (Fails >= 10 and Succ >= 1) or SrcIPs >= 4
| order by Fails desc
```
How to read it: field names differ by log format; adjust the `extract`. Users with many failures then success, or many source IPs, are candidates. Enrich each IP with ASN; hosting or residential-proxy ASNs escalate. Compare against HR for leavers and against the VPN-eligible group.

**Q3 — new privileged accounts and RMM install after VPN activity (KQL, Sentinel SecurityEvent)**
```kql
let privGroups = dynamic(["Domain Admins","Enterprise Admins","Administrators","Schema Admins","Backup Operators"]);
let created = SecurityEvent | where TimeGenerated > ago(90d) | where EventID == 4720
  | project CreateTime=TimeGenerated, NewUser=TargetUserName, Creator=SubjectUserName, CreatorLogon=SubjectLogonId, Computer;
let added = SecurityEvent | where TimeGenerated > ago(90d) | where EventID in (4728,4732,4756)
  | extend Group=tostring(TargetUserName), Member=tostring(parse_xml(EventData).DataItem)  // tune: Member name field varies
  | where Group in (privGroups)
  | project AddTime=TimeGenerated, Group, MemberSid, Actor=SubjectUserName, Computer;
created
| join kind=leftouter added on Computer
| where AddTime between (CreateTime .. CreateTime + 4h)
| project CreateTime, NewUser, Creator, Group, AddTime, Computer
```
How to read it: an account created and put in a privileged group within 4 hours, not by an approved admin or a ticketed process. Cross-check the creator logon with a 4624 from a VPN-pool IP.

**Q4 — kernel driver installs and EDR tampering (KQL, Defender XDR)**
```kql
let drv = DeviceEvents
| where Timestamp > ago(90d)
| where ActionType in ("DriverLoad","ServiceInstalled")
| extend Path = coalesce(FolderPath, tostring(parse_json(AdditionalFields).ServiceImagePath))
| where Path matches regex @"(?i)(\\temp\\|\\programdata\\|\\users\\|\\appdata\\)" or SHA1 != "" and tostring(parse_json(AdditionalFields).SignatureStatus) !in ("Valid","SignedValid")
| project Timestamp, DeviceName, FileName, Path, SHA1, ActionType;
let sc = DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName =~ "sc.exe" and ProcessCommandLine has_all ("create","kernel")
| project Timestamp, DeviceName, ProcessCommandLine, InitiatingProcessFileName;
union drv, sc | order by Timestamp desc
```
How to read it: any driver load from a user-writable path or `sc create type= kernel` on a server is rare. Compare the SHA1 against the LOLDrivers list and look for "EnCase" in the signer/product name; a forensic driver on a host with no forensic tooling is the BYOVD signal. Then check for Defender sensor stops within 10 minutes.

**Q5 — RMM and exfil tooling on DCs and servers (KQL, Defender XDR)**
```kql
let dcs = DeviceInfo | where Timestamp > ago(7d) | where OSPlatform has "Server" | distinct DeviceName;
DeviceProcessEvents
| where Timestamp > ago(90d)
| where DeviceName in (dcs)
| where FileName in~ ("rclone.exe","megasync.exe","winscp.exe","restic.exe","azcopy.exe","anydesk.exe","screenconnect.clientservice.exe","splashtopstreamer.exe","aemagent.exe","cagservice.exe","atera_agent.exe","rustdesk.exe","psexec.exe","advanced_ip_scanner.exe","netscan.exe")
   or ProcessCommandLine has_any ("rclone ","--transfers","mega:","centrastage","dattormm")
| summarize First=min(Timestamp), Cnt=count(), Cmd=make_set(ProcessCommandLine, 5) by DeviceName, FileName, AccountName
| order by First asc
```
How to read it: compare with the approved RMM inventory. An unapproved RMM agent on a DC, or Rclone with a remote on a file server, is high priority. Use `First` to line up with VPN login time.

**Q6 — Splunk: SonicWall VPN login anomalies**
```spl
index=sonicwall sourcetype=sonicwall* ("SSL-VPN" OR "NetExtender" OR "SSLVPN") 
| rex field=_raw "(?i)user(name)?[=: ]+\"?(?<vpn_user>[\w\.\-@\\]+)"
| eval outcome=case(match(_raw,"(?i)success|authenticated"),"ok",match(_raw,"(?i)fail|denied|reject"),"fail",true(),"other")
| stats count(eval(outcome="fail")) as fails count(eval(outcome="ok")) as oks dc(src) as src_ips values(src) as ips earliest(_time) as first latest(_time) as last by vpn_user
| where (fails>=10 AND oks>=1) OR src_ips>=4
| convert ctime(first) ctime(last)
```
How to read it: same logic as Q2 for sites with Splunk. Tune the field extraction to the actual log format.

**On-box (SMA1000, not in a SIEM):** export AMC audit and system logs; run the vendor integrity or "Check for Compromise" guidance from the SonicWall/Rapid7 advisories for CVE-2026-15409/15410 and 83548/83549; list files modified since 2026-06-01 under system, web and hotfix directories; compare against a clean image of the same firmware; capture outbound connections from the appliance; if any doubt, take a snapshot of the VM (8200v) or full config export for the vendor before rebuilding. Do not rely on the appliance's own self-check alone, since attackers may tamper with logs.

## 7. Checklist
**Scoping**
- [ ] Inventory every SonicWall SMA1000 and SonicOS firewall with SSL-VPN; record model, firmware and exposure to the internet.
- [ ] Confirm the firmware level against fixes for CVE-2026-15409/15410, 83548/83549 and CVE-2026-19868 (from SonicWall advisories; the research does not list fixed builds).
- [ ] Identify the VPN address pools and which user groups are VPN-eligible; get the list of vendor/MSP accounts.
- [ ] Confirm appliance syslog goes to the SIEM and its retention covers the full window; if not, schedule on-box log export now.
- [ ] Obtain the approved RMM list and the EnCase/forensic-tool owner list.

**Execution**
- [ ] Review appliance logs for SSRF-style requests and hotfix/control endpoint access from external IPs since 2026-06-01.
- [ ] On-box integrity check of each SMA1000 (file modification, new processes, outbound connections).
- [ ] Run Q2/Q6; enrich every flagged source IP by ASN and geography.
- [ ] Review each VPN-eligible service/vendor account for unexpected logins; confirm with the owner.
- [ ] Run Q1 for scanning from the VPN pool; map the source IP to a VPN user.
- [ ] Run Q3 for new privileged accounts and unexplained group changes.
- [ ] Run Q4 for driver loads and `sc create type= kernel`; check for any EnCase-signed driver outside forensic hosts.
- [ ] Run Q5 on DCs and servers for RMM, Rclone and scanners.
- [ ] Check large outbound transfers from file servers within 2 hours of any suspicious VPN login.
- [ ] Check OTP-MFA accounts: review seed re-registrations and MFA reset tickets.

**Close-out**
- [ ] For each suspicious VPN session, document the user, source IP, first/last seen, hosts touched, accounts created, data moved.
- [ ] Reset credentials (VPN, AD, service accounts, appliance LDAP bind) for any confirmed user; rotate the appliance's own secrets.
- [ ] Hand queries to detection engineering (section 10).
- [ ] Log outcome: Confirmed compromise / No evidence / Data gap (list gaps, especially unlogged SMA1000 activity).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| VPN login from new country | Matches a travel record and a managed device certificate | Hosting/proxy ASN, account has not used VPN before, or followed by scanning within minutes |
| Many failed VPN logins then success | Single user mistyping from a known IP | Many accounts from one IP (spray), or success from an IP never seen for that user |
| New account in Domain Admins | Ticketed change by a known admin from an admin workstation | Created off-hours, creator logged on via VPN pool, name mimics a service account |
| RMM agent on a server | In the approved list and installed in a change window | Datto/AnyDesk/ScreenConnect on a DC without a ticket, installed from a user profile |
| Kernel driver load | Signed, vendor-known driver in `System32\drivers` | EnCase or other driver in Temp/ProgramData, revoked signature, followed by security-tool stop |
| Appliance outbound connection | To SonicWall licensing/update hosts | To an arbitrary internet IP or a new port |

## 9. If confirmed (first response)
- Do not reboot or factory-reset the SMA1000 before capturing a disk/VM snapshot and logs; then isolate it from the network and rebuild from known-good firmware.
- Disable VPN access for implicated accounts; rotate all credentials that were ever on the appliance (LDAP bind, RADIUS secrets, local users, certificates).
- Reset the affected users and every privileged account that logged on from the VPN pool; reset `krbtgt` twice if domain admin was reached.
- Remove attacker-created accounts and RMM agents; unload and delete the vulnerable driver, then rebuild the host.
- Isolate hosts reached from the VPN pool; check backups (Veeam credentials are targeted) and take offline copies.
- Scope exfiltration from file-server and cloud-storage egress logs for notification obligations.
- Engage IR; ransomware precursors (RMM + BYOVD + exfil) mean encryption may be hours away.

## 10. Detection engineering follow-up
- Analytic: VPN login for a user + internal scanning from the VPN pool within 30 min (Q1).
- Analytic: spray pattern on SSL-VPN (Q2/Q6); alert on any single-factor VPN success for MFA-required users.
- Analytic: new privileged account within 4 h of a VPN session (Q3); RMM install on DC/server outside change (Q5); kernel driver from a user-writable path (Q4).
- Hardening: patch SMA1000/SonicOS; remove management interfaces from the internet; enforce phishing-resistant or at least non-shared MFA; unique VPN passwords with breach-password screening; enable HVCI and the Microsoft vulnerable driver blocklist; WDAC to block RMM and unknown drivers on servers; restrict VPN pool to a jump segment instead of flat access; alert on appliance outbound connections.

## 11. References
- https://www.bleepingcomputer.com/news/security/cisa-sonicwall-sma1000-flaws-now-exploited-by-ransomware-gangs/
- https://www.rapid7.com/blog/post/etr-rapid7-mdr-team-discovers-new-sonicwall-sma1000-zero-days-being-actively-exploited-cve-2026-15409-cve-2026-15410
- https://www.bleepingcomputer.com/news/security/sonicwall-sma1000-flaws-exploited-as-zero-days-to-push-custom-malware/
- https://www.cynet.com/blog/2026-1h-echo-insights-the-anatomy-of-an-akira-intrusion/
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://www.huntress.com/blog/encase-byovd-edr-killer
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
