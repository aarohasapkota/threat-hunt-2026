# H01 — Ivanti Connect Secure (UTA0576 chain) and EPMM pre-auth RCE

| Field | Value |
|---|---|
| Hunt ID | H01 |
| Category | Edge / perimeter |
| Priority | **P1** |
| Intel basis | Connect Secure CVE-2026-104935 (KEV 2026-10-13), CVE-2026-111357 and CVE-2026-118527 (KEV 2026-10-30), actor UTA0576 (Volexity); exploited about 2026-10-03/07, Defused saw 2026-10-01. EPMM CVE-2026-1281 (KEV 2026-01-29, zero-day), CVE-2026-1340 (KEV 2026-04-08), CVE-2026-6973 (KEV 2026-05-07, needs admin). Refs: `research/02 §2` |
| Intel confidence | High for KEV facts; Medium for UTA0576 behaviour (secondary reporting, primary Volexity report not opened). EPMM actors are not named in the sources. |
| Preconditions | We run Ivanti Connect Secure (ICS) and/or Ivanti EPMM (MobileIron Core successor), or did at any point since Jan 2026. If neither exists, skip the hunt. Also relevant if a third party hosts one for us. |
| Time window | EPMM: 2026-01-01 → today (zero-day before 2026-01-29). ICS: 2026-09-15 → today (exploitation started about 2026-10-01; start earlier if you have logs) |

## 1. Hypothesis
UTA0576 (or a copycat using the public detail on the chain) has bypassed authentication on a fully patched Ivanti Connect Secure appliance, runs commands in memory, tampers with the logs that feed the Integrity Checker Tool (ICT), and uses the appliance to harvest VPN-user and service-account credentials and query AD over LDAP. An EPMM server has been exploited pre-auth and is used as a foothold into the internal network and mobile fleet. This is visible as request/header anomalies on the appliance, internal LDAP/SMB/RDP from the appliance's internal IP, and new or misused accounts afterward.

## 2. Threat intel summary
- **CVE-2026-104935 (ICS):** auth bypass by spoofing leading to unauthenticated command execution, CVSS 8.6. Zero-day on a fully patched appliance, found by Volexity, attributed to UTA0576. Exploited about Oct 3–7 2026 (Defused saw it Oct 1).
- **Chain:** CVE-2026-111357 (missing authentication for a critical function) and CVE-2026-118527 (predictable numbers/identifiers) are part of the same chain. A further privilege-escalation bug was reported as still unpatched at the time of reporting (unverified whether fixed since).
- **Tradecraft:** commands run in memory (little or nothing on disk); the actor tampered with logs that feed Ivanti's ICT, so ICT can report a clean device. Goals were corporate credentials, AD and LDAP data, and local admin passwords.
- **Detection hint from reporting:** mismatch between the requested URL and the `X-DSCGI-PATH` header.
- **Fixed builds named:** 25.1.1.2, 25.1.3.0/25.1.3.1, 22.8R2.5.
- **EPMM:** CVE-2026-1281 and CVE-2026-1340 are code-injection pre-auth RCE (CVSS 9.8); the first was a zero-day exploited before disclosure on 2026-01-29; watchTowr said both were exploited. CVE-2026-6973 needs admin, exploited per Ivanti, patched with 4 other EPMM flaws (2026-05-07). No actor named.
- Other Ivanti 2026 KEV items with no detail: EPM CVE-2026-1603 (auth bypass), Sentry CVE-2026-10520 (command injection).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Send crafted requests to the ICS web/DSCGI interface (or EPMM) to bypass auth and reach command execution |
| 2 | Execution | T1059.004 Unix Shell | Run commands through the appliance shell; payload stays in memory |
| 3 | Defense Evasion | T1070.002 Clear Linux or Mac System Logs, T1565.001 Stored Data Manipulation | Edit or truncate the logs that ICT reads so integrity scans pass |
| 4 | Defense Evasion | T1620 Reflective Code Loading | In-memory implants in the web-server process; no new files to find |
| 5 | Credential Access | T1056 Input Capture, T1555 Credentials from Password Stores | Capture VPN user credentials and stored service-account (LDAP bind, RADIUS) creds from the appliance |
| 6 | Discovery | T1087.002 Domain Account, T1069.002 Domain Groups | LDAP queries from the appliance IP using the bind account; enumerate admins, local admin passwords (LAPS attributes) |
| 7 | Lateral Movement | T1021.001 RDP, T1021.002 SMB/Windows Admin Shares | Use harvested creds from the appliance's internal IP or via VPN pool addresses |
| 8 | Persistence | T1136.001 Local Account, T1078 Valid Accounts | Create appliance admin or VPN accounts; later logins with stolen valid creds look normal |
| 9 | Discovery / Collection | T1213 Data from Information Repositories, T1005 Data from Local System | On EPMM: pull device and user inventory, certificates and enrolment data |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| ICS syslog (forwarded) | `Syslog` / `CommonSecurityLog` / Splunk `index=network sourcetype=ivanti:*` | 1, 5, 8 |
| ICS on-box | System/User access/Admin access logs, Integrity Checker Tool output, external ICT, snapshot | 1–4 (primary, because logs may be tampered) |
| Reverse proxy / WAF / ISP flow in front of ICS/EPMM | Proxy logs, NetFlow | 1 |
| Domain controllers | `SecurityEvent` 4624/4625/4768/4769/4776/4662; LDAP 1644 (diagnostic) | 5–7 |
| Defender for Identity / XDR | `IdentityLogonEvents`, `IdentityDirectoryEvents`, `DeviceLogonEvents`, `DeviceNetworkEvents` | 6, 7 |
| Firewall logs | `CommonSecurityLog` (internal segment from appliance IP) | 6, 7 |
| EPMM | `/var/log` web/app logs (Apache access logs, `localhost_access`), MICS admin log | 1, 9 |

## 5. What to look for (detailed)
**Step 1 — exploitation of ICS**
- Check version first: anything below 25.1.1.2 / 25.1.3.0 (25.x train) or 22.8R2.5 (22.8 train) is exposed to CVE-2026-104935. Patched builds do not guarantee cleanliness if compromise preceded the patch.
- Requests where the requested URL path does not match the `X-DSCGI-PATH` header value (primary detection from the reporting). If the front proxy logs request headers, group by (URI, X-DSCGI-PATH) and look for pairs that never occur in normal use.
- Unauthenticated requests to normally authenticated endpoints that return 200 with no preceding login event.
- Burst of requests from one external IP to many odd paths shortly before a process or config change on the box. Dates of interest: 2026-10-01 → 2026-10-13 (before KEV listing).
- Hosting-provider IPs (VPS, commercial VPN) performing the above; cross-check against Defused/Volexity IOCs if the team has them. This research file contains no IOC list, so do not assume one.

**Step 2–4 — on-box evidence (critical, because logs can lie)**
- Run the internal ICT and the **external ICT** from a trusted host; treat a clean internal result as inconclusive. Take a fresh snapshot and have Ivanti support compare.
- Gaps or truncation in the event, admin-access and user-access logs: missing time ranges, logs shorter than the configured retention, log file modified time later than last entry, sudden log-rollover. Compare with the syslog copy at the SIEM: any event present in SIEM but absent on-box means tampering.
- Unexpected child processes of the web server process (`web`, `dsmonitor`, `dsagent` families) such as `sh`, `bash`, `curl`, `wget`, `nc`, `python`, `perl`; unusual outbound connections from the appliance's own IP.
- Config diffs: new admin users, new auth server entries, changed LDAP bind server, new roles/realms, new sign-in pages, new bookmarks or ACL changes.
- Memory-resident code will not show in file hashes. If possible, take a memory capture or request Ivanti-assisted forensic capture before reboot; reboot clears in-memory implants.

**Step 5 — credential harvesting**
- Logins to AD for accounts that normally authenticate via VPN: same account authenticating (4624 type 3 / 4776 / 4768) from the ICS internal IP and from another internal host within minutes.
- VPN users with logins from two countries within a short time, or successful VPN logins that follow no failed-then-success pattern for users who never connect.
- Password-spray-like behaviour against the VPN just after the exploitation window is not expected from UTA0576 (they harvest instead); focus on valid-looking logins from unusual source IPs.

**Step 6 — LDAP/AD enumeration with appliance creds**
- Source is the ICS internal IP or the VPN client address pool, destination is a DC on TCP 389/636/3268/3269.
- The LDAP bind account (appliance service account) used from any IP other than the appliance. Interactive logon (4624 type 2/10) with this account anywhere is a red flag.
- High-volume LDAP searches: event 1644 (if enabled) with large result counts, filters on `ms-Mcs-AdmPwd`, `msLAPS-Password`, `adminCount=1`, `servicePrincipalName=*`, `(objectCategory=computer)`.
- 4662 on `ms-Mcs-AdmPwd`/`msLAPS-Password` attributes by non-admin accounts (requires auditing on those attributes).

**Step 7 — lateral movement**
- RDP (3389) or SMB (445) from the ICS internal IP or from VPN-pool addresses to servers. The appliance itself should never initiate RDP/SMB.
- Logons (4624 type 3 / 10) from VPN pool IPs to DCs, backup servers, hypervisors at night.
- Local admin password use following LAPS attribute reads.

**Step 8 — persistence**
- New VPN or appliance local accounts created in the exploit window (appliance admin audit log, config diff).
- New accounts in AD created shortly after ICS activity: 4720, 4728/4732/4756 (group adds).

**EPMM specific (CVE-2026-1281 / 1340 / 6973)**
- Web access logs: POSTs or GETs to the exploited endpoints by unauthenticated clients that return 200/500 and are followed by process spawns. The sources do not give the endpoint paths, so baseline on anomaly: `sh`, `bash`, `curl`, `wget` children of the Java/tomcat process.
- New admin users in the EPMM portal; new device policies or app distribution entries; certificate or LDAP-config changes.
- Outbound connections from the EPMM host to the internet (should only reach Ivanti, APNs, FCM, and internal AD).
- For CVE-2026-6973 (needs admin) look for admin logins from unusual IPs preceding the code-injection request.
- Exploitation before 2026-01-29 means the whole year must be examined, not only after patching.

## 6. Hunt queries
**Q1 — ICS syslog: auth events by IP and new accounts (KQL / Sentinel, assumes syslog in `Syslog` or `CommonSecurityLog`)**
```kql
let lookback = 90d;
union isfuzzy=true
 (Syslog | where TimeGenerated > ago(lookback) | where SyslogMessage has_any ("Ivanti","Pulse","Connect Secure","dsmonitor","dsagent") | project TimeGenerated, Computer, Msg=SyslogMessage),
 (CommonSecurityLog | where TimeGenerated > ago(lookback) | where DeviceVendor has_any ("Ivanti","Pulse") | project TimeGenerated, Computer=DeviceName, Msg=Message)
| where Msg has_any ("Admin login","Administrator","created","New user","password changed","Configuration changed","Login succeeded","Login failed")
| extend SrcIP = extract(@"(?:src|source IP|from)[=: ]+(\d{1,3}(?:\.\d{1,3}){3})", 1, Msg),
         User = extract(@"(?:user|username|usr)[=: ]+""?([\w\.\-@\\]+)", 1, Msg)
| summarize Events=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Samples=make_set(substring(Msg,0,200),3) by Computer, SrcIP, User
| order by First asc
```
How to read it: field names depend on the logging format, so verify extraction on a sample. Look for admin-class events from IPs outside the management range, and accounts created after 2026-09-15. Also check that the SIEM copy is continuous: gaps in `Last`/`First` per hour (use `bin(TimeGenerated,1h)` count) mean either logging failure or tampering.

**Q2 — proxy/WAF: URI vs X-DSCGI-PATH mismatch (Splunk SPL, if a reverse proxy or WAF logs request headers)**
```spl
index=proxy OR index=waf (host="*ivanti*" OR dest_host IN ("vpn.example.com")) earliest=-90d
| eval dscgi=coalesce('http_header.X-DSCGI-PATH', x_dscgi_path)
| where isnotnull(dscgi) AND dscgi!=uri_path
| stats count min(_time) as first max(_time) as last values(status) as status dc(uri_path) as paths by src_ip, uri_path, dscgi
| sort - count
```
How to read it: replace the host filter and field names with your own. Mismatches are rare in clean traffic; each src_ip with a mismatch is a lead. A mismatch on pre-2026-10-13 traffic that returned 200 and was followed by new outbound traffic from the appliance is high priority. If no header logging exists, say so in the data-gap note and rely on on-box checks.

**Q3 — appliance IP doing LDAP/SMB/RDP internally (KQL / Defender XDR or firewall logs)**
```kql
let iclIPs = dynamic(["10.0.0.5","10.0.0.6"]); // ICS internal / external-facing interface IPs and the VPN client pool prefix (fill in)
CommonSecurityLog
| where TimeGenerated > ago(90d)
| where SourceIP in (iclIPs) or ipv4_is_in_range(SourceIP, "10.99.0.0/24") // VPN pool, adjust
| where DestinationPort in (389, 636, 3268, 3269, 445, 3389, 135, 5985, 5986, 88, 22)
| summarize Conns=count(), DstCount=dcount(DestinationIP), Ports=make_set(DestinationPort), First=min(TimeGenerated), Last=max(TimeGenerated) by SourceIP, bin(TimeGenerated, 1h)
| where DstCount > 5 or Ports has "3389" or Ports has "445"
| order by TimeGenerated asc
```
How to read it: the appliance should talk only to the DCs for LDAP/RADIUS/Kerberos. Any 445/3389/5985 from the appliance IP itself is abnormal. Fan-out to more than 5 internal destinations in an hour is a scan or recon. VPN pool addresses reaching many servers is normal for admins, so compare against known users.

**Q4 — LDAP bind/service account used from unexpected hosts (KQL / Sentinel)**
```kql
let svc = dynamic(["svc_ivanti_ldap","svc_vpn"]); // fill in the appliance bind account(s)
SecurityEvent
| where TimeGenerated > ago(90d)
| where EventID in (4624, 4625, 4776, 4768, 4769)
| extend Acct = tolower(coalesce(TargetUserName, AccountName))
| where Acct in (svc)
| summarize Events=count(), Types=make_set(LogonType), Hosts=make_set(WorkstationName, 20), IPs=make_set(IpAddress, 20) by Acct, EventID, bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```
How to read it: the bind account should authenticate only from the appliance IP using a network/bind logon. Any new IP, interactive (type 2/10) logon, or 4768 TGT request for this account from a workstation indicates the password was extracted and used.

**Q5 — VPN-source impossible travel and first-time source on privileged users (KQL / Sentinel, requires VPN logs mapped into a table)**
```kql
let vpn = CommonSecurityLog
| where TimeGenerated > ago(90d) and DeviceVendor has_any ("Ivanti","Pulse")
| where Message has_any ("Login succeeded","authenticated")
| extend User = extract(@"(?:user|usr)[=: ]+""?([\w\.\-@\\]+)", 1, Message)
| where isnotempty(User)
| project TimeGenerated, User, SrcIP = SourceIP;
vpn
| extend Geo = geo_info_from_ip_address(SrcIP)
| extend Country = tostring(Geo.country)
| summarize Countries=make_set(Country), IPs=make_set(SrcIP, 10), Logins=count() by User, Day=bin(TimeGenerated,1d)
| where array_length(Countries) > 1
```
How to read it: a user logging in from two countries on the same day is a lead. Check ASN of the IPs and whether the same user then shows AD activity (Q4) or Entra sign-ins from the same IP.

**Q6 — after-appliance AD recon: LAPS attribute reads and large LDAP queries (KQL / Sentinel)**
```kql
SecurityEvent
| where TimeGenerated > ago(90d) and EventID == 4662
| where Properties has_any ("ms-Mcs-AdmPwd","msLAPS-Password","msLAPS-EncryptedPassword")
| where SubjectUserName !endswith "$"
| summarize Reads=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by SubjectUserName, SubjectLogonId, Computer
| order by Reads desc
```
How to read it: this needs "Audit Directory Service Access" and SACLs on the attributes. Reads by anyone other than the LAPS-authorised admin group or tooling are suspicious. Join `SubjectLogonId` to 4624 to find the source IP and see if it is a VPN pool/appliance address.

**Q7 — EPMM host spawning shells (KQL / Defender XDR, if the EPMM Linux host has MDE; else Splunk auditd)**
```kql
DeviceProcessEvents
| where Timestamp > ago(365d)
| where DeviceName has_any ("epmm","mobileiron","mdm") // fill in
| where InitiatingProcessFileName in~ ("java","tomcat","httpd") 
| where FileName in~ ("sh","bash","curl","wget","nc","python","python3","perl","chmod")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read it: a web-server process spawning a shell is the exploitation sign for code-injection RCE. Expect near-zero in normal operation; investigate every row. If the host has no EDR, use the on-box access logs and `auditd` execve records instead.

## 7. Checklist
**Scoping**
- [ ] Inventory every ICS and EPMM instance (including DR, test, third-party hosted) with exact build version and last-patch date.
- [ ] Confirm the date each instance was patched against the builds in section 2 (ICS) and Ivanti's EPMM advisories; compare with the exploit window.
- [ ] Confirm which logs are forwarded to the SIEM and whether the on-box logs can be compared to the SIEM copy.
- [ ] Identify the appliance's internal IP(s), VPN client pool(s), and LDAP/RADIUS bind accounts.
- [ ] Check whether a reverse proxy or WAF logs request headers (needed for the X-DSCGI-PATH check).

**Execution**
- [ ] Run the external ICT and the internal ICT on every ICS; save outputs. Treat a clean internal result as unproven.
- [ ] Compare on-box logs with the SIEM copy for 2026-09-15 → today; document any gap or missing event.
- [ ] Run Q2 for URI/X-DSCGI-PATH mismatches if headers exist.
- [ ] Review appliance config for new admin users, auth servers, realms and roles; diff against last known-good backup.
- [ ] Run Q3 and flag any 445/3389/5985 initiated by the appliance IP.
- [ ] Run Q4 for the LDAP bind accounts and review every source IP not equal to the appliance.
- [ ] Run Q5 and Q6; trace any hits to Entra sign-ins and AD logons.
- [ ] Run Q7 on EPMM hosts (or review access/auditd logs); list new EPMM admins and policy changes since 2026-01-01.
- [ ] Check AD for accounts created or added to privileged groups (4720, 4728, 4732, 4756) within 7 days after any ICS anomaly.
- [ ] If any ICS is suspected: capture memory/snapshot before reboot and engage Ivanti support.

**Close-out**
- [ ] Record per appliance: version, patch date, ICT result, log gaps, anomalies, verdict.
- [ ] If compromise is plausible: rotate all credentials that the appliance could see (VPN users, LDAP bind, RADIUS secrets, local admin passwords via LAPS), not only the appliance admin.
- [ ] Log outcome: Confirmed / No evidence / Data gap (list gaps) and hand rules to detection engineering.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| URI vs X-DSCGI-PATH mismatch | Known internal scanner or health-check in the change calendar | External source, status 200, followed by new outbound or config change |
| ICT reports clean but SIEM has events missing on-box | Documented log rotation or restore | Gap overlaps 2026-10-01 → 2026-10-13 or any suspicious event window |
| Appliance IP connecting to 445/3389 | Never benign | Always escalate |
| LDAP bind account logon from a workstation | Admin testing the bind account during a documented change | Interactive logon, new host, outside business hours |
| New VPN/appliance admin account | Matches a ticket and an owner | No ticket, created by a non-admin session or from an external IP |
| EPMM web process spawning shell | Never expected | Always escalate; preserve host |

## 9. If confirmed (first response)
- Do not reboot before capturing memory and a snapshot (in-memory implants are lost on reboot). Engage Ivanti and an incident-response vendor.
- Isolate the appliance from the internal network (cut its internal interface) while keeping evidence; fail users over to a clean, patched appliance or a factory-reset device.
- Rotate all credentials the appliance handled or stored: LDAP bind, RADIUS shared secrets, local accounts, certificates, SAML keys, and VPN users' passwords; reset LAPS passwords on systems it could reach.
- Hunt AD for kerberoasting, new accounts, privileged-group changes and DCSync-style reads from the VPN pool.
- Block attacker source IPs at the perimeter; review all VPN sessions from them.
- For EPMM: take the host offline, rotate MDM admin, certificate and LDAP creds, review pushed policies and apps, assess exposure of device data.
- Notify per breach-notification obligations if device or user data was accessed.

## 10. Detection engineering follow-up
- Rule: ICS/EPMM appliance IP initiating 445/3389/5985/22 to internal hosts (near-zero baseline).
- Rule: LDAP bind account authenticating from any IP other than the appliance.
- Rule: URI vs `X-DSCGI-PATH` mismatch at the proxy/WAF.
- Rule: web process spawning a shell on EPMM hosts.
- Alert on log-forwarding silence from edge appliances (heartbeat per device).
- **Hardening:** upgrade ICS to the fixed builds; run ICT on a schedule from outside the device; restrict the management interface to a management VLAN; place ICS in a segment with allow-listed access to DCs only; use a dedicated low-privilege LDAP bind account with no logon rights; replace shared secrets after patching; restrict EPMM admin and API exposure to required IP ranges.

## 11. References
- https://www.securityweek.com/ivanti-zero-day-chain-gave-attackers-root-access-to-fully-patched-vpn/
- https://socprime.com/blog/cve-2026-104935-analysis
- https://circl.lu/pub/tr-98/
- https://www.theregister.com/2026/01/30/ivanti_epmm_zero_days/
- https://www.bleepingcomputer.com/news/security/ivanti-warns-of-two-epmm-flaws-exploited-in-zero-day-attacks/
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
