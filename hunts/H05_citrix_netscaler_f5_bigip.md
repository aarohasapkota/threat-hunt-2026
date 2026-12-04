# H05 — Citrix NetScaler (CitrixBleed 3 session theft, webshells, auth bypass) and F5 BIG-IP APM webshells

| Field | Value |
|---|---|
| Hunt ID | H05 |
| Category | Edge / perimeter |
| Priority | **P1** |
| Intel basis | NetScaler CVE-2026-3055 (OOB read in SAML IdP path, "CitrixBleed 3" per CSA note, KEV 2026-03-30, exploited within days of patch), CVE-2026-8452 (memory overflow, "pray and spray" webshells, KEV 2026-08-26), CVE-2026-19490 (auth bypass via alternate path, exploited since about 2026-09-03, public PoC, KEV 2026-09-09), CVE-2026-88771 / CVE-2026-88772 (KEV 2026-09-27, two zero-days, details unverified), CVE-2026-88779 (KEV 2026-10-04, unverified). F5 BIG-IP APM CVE-2025-53521 (stack overflow reclassified to unauth RCE, CVSS 9.8, KEV 2026-03-27, webshells, >14,000 exposed instances per Shadowserver) and CVE-2026-94127 (heap overflow, KEV 2026-09-22, no detail). Frequently exploited by ransomware: CVE-2023-4966 (original CitrixBleed). Refs: `research/02 §6, §10`, `research/03 §1.4, 1.5` |
| Intel confidence | High for KEV dates and types; Low-Medium for CVE-2026-3055 session-token theft (CSA note labels it "CitrixBleed 3" and the sources say token theft is "the expected pattern but not confirmed"); Low (unverified) for 88771/88772/88779 and 94127. No actor is named for any of these. |
| Preconditions | We run NetScaler ADC/Gateway (VPN/ICA proxy/AAA vserver, SAML IdP) and/or F5 BIG-IP with APM (access policies) exposed to the internet. Skip the vendor we do not run. |
| Time window | NetScaler: 2026-03-01 → today (CVE-2026-3055 exploited within days of the March patch). F5: 2026-01-01 → today (reclassified to RCE in late March, so earlier probing is possible) |

## 1. Hypothesis
An adversary has abused NetScaler memory-disclosure bugs (CVE-2026-3055 and relatives) to steal authenticated session tokens or has exploited CVE-2026-8452/19490 and the 2026-09 zero-days to plant webshells, and has exploited F5 BIG-IP APM (CVE-2025-53521) for a webshell. They are using replayed sessions and stolen credentials to enter the network via VPN/Gateway and perform AD enumeration, lateral movement and data theft. This is visible as Gateway/ICA sessions reused from two IPs, oversized or malformed requests to the SAML/AAA endpoints, new files in the appliance web roots, appliance-originated internal connections, and logons that follow VPN sessions with no preceding authentication.

## 2. Threat intel summary
- **CVE-2026-3055 (NetScaler):** out-of-bounds read in the SAML IdP path leaking memory, called "CitrixBleed 3" by a CSA note; exploited within days of the patch; The Register says there were several related leaks. No actor named. Session-token theft is the expected CitrixBleed pattern but the sources do not confirm it.
- **CVE-2026-8452:** previously patched memory overflow, exploited "pray and spray" to deploy web shells (KEV 2026-08-26).
- **CVE-2026-19490:** auth bypass via alternate path, exploited since about 2026-09-03, public PoC. 
- **CVE-2026-88771, CVE-2026-88772:** reported as two zero-days after admins pulled the plug (SecurityWeek); details unverified. CVE-2026-88779 (KEV 2026-10-04): memory buffer restriction, unverified detail.
- **F5 CVE-2025-53521 (APM):** stack overflow reclassified from DoS to unauth RCE in late March 2026; press reports web shells; Shadowserver counted over 14,000 exposed APM instances. CVE-2026-94127 (heap overflow, KEV 2026-09-22): no detail found.
- Ransomware crews historically use NetScaler session theft (CVE-2023-4966 appears on the frequently-exploited list) and VPN credentials for initial access (Qilin, Akira, research/03 §1.4/1.5). Treat post-access behaviour as ransomware-style until proven otherwise.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Send malformed SAML/AAA/Gateway requests to leak memory (3055 family) or trigger overflow/auth bypass (8452, 19490, 88771/2, F5 APM) |
| 2 | Credential Access | T1539 Steal Web Session Cookie | Harvest session tokens (NSC_AAAC / NSC_TASS / Gateway session identifiers) from leaked memory (expected, not confirmed) |
| 3 | Defense Evasion | T1550.004 Web Session Cookie | Replay the token from the attacker's IP, bypassing MFA already satisfied |
| 4 | Persistence | T1505.003 Web Shell | Drop a PHP/other webshell into the NetScaler or F5 web directories |
| 5 | Credential Access | T1056 Input Capture, T1552.001 Credentials in Files | Capture VPN credentials in the login flow; read config for LDAP bind secrets |
| 6 | Discovery | T1087.002 Domain Account, T1018 Remote System Discovery | LDAP and SMB enumeration from the appliance IP or VPN client IP |
| 7 | Lateral Movement | T1021.001 RDP, T1021.002 SMB/Windows Admin Shares | RDP to servers using stolen or VPN session credentials |
| 8 | Persistence | T1136.001 Local Account, T1078.002 Domain Accounts | New VPN/local accounts; domain-account reuse |
| 9 | Exfiltration / Impact | T1567 Exfiltration Over Web Service, T1486 Data Encrypted for Impact | Rclone/cloud exfil and ransomware as seen with edge-initiated intrusions |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| NetScaler syslog / AppFlow | `Syslog` / `CommonSecurityLog` / Splunk (`citrix:netscaler:syslog`) — `SSLVPN LOGIN`, `SSLVPN TCPCONNSTAT`, `AAA LOGIN`, `ICA`, `AAATM` messages | 1–3, 5 |
| NetScaler on-box | `/var/log/ns.log`, `/var/log/httperror.log`, `/var/log/httpaccess.log`, `/var/nslog/`, `/var/tmp`, `/netscaler/portal/`, `/var/netscaler/logon/` | 1, 4 |
| F5 on-box | `/var/log/apm`, `/var/log/ltm`, `/var/log/audit`, `/var/log/httpd/`, `/usr/local/www/`, `/config/`, `tmsh` | 1, 4 |
| Reverse proxy / WAF / ISP flow | Access logs, NetFlow | 1, 2 |
| AD / identity | `SecurityEvent` 4624/4625/4768/4769/4776/4720/4728/4732, `IdentityLogonEvents`, `SigninLogs` | 5–8 |
| Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents` | 6–9 |
| Firewall | `CommonSecurityLog` internal flows from appliance and VPN pool | 6, 7 |

## 5. What to look for (detailed)
**Step 1–3 — NetScaler memory leak and session reuse (CVE-2026-3055 family)**
- Version check: devices on builds before the March 2026 fix for CVE-2026-3055 are exposed, as are builds that predate each later fix; look at `show version` and patch dates. Check if SAML IdP profile or Gateway/AAA vserver is configured (`show authentication samlIdPProfile`, `show vpn vserver`). The bug is in the SAML IdP path, so devices without SAML IdP configured are less exposed (verify with Citrix bulletin).
- Requests to `/saml/login`, `/saml/logout`, `/cgi/` and other SAML IdP paths with oversized or malformed `SAMLRequest` / `RelayState`, or repeated requests that return unusually large (several KB) responses. Many requests from one IP to one SAML path with 200 and varying response sizes is a leak-farming pattern.
- Session reuse: the same Gateway session (same `SessionId`/`session_id` in `SSLVPN LOGIN` + `SSLVPN TCPCONNSTAT` syslog) seen from two source IPs; `TCPCONNSTAT` showing connections to internal hosts from a client IP not matching the login IP; "Login" messages missing for a session that has traffic.
- `AAA LOGIN_FAILED` and `AAATM` events do not precede the tunnel-up (session came from stolen token).
- Impossible travel / hosting ASN for VPN users; VPN sessions starting at the moment another session for the same user is active on a different IP.
- After patching, existing sessions must be killed (`kill aaa session -all`/`kill icaconnection -all`). If this was not done, tokens leaked before patching remain valid.

**Step 4 — webshells (NetScaler CVE-2026-8452, 19490, 88771/88772; F5 CVE-2025-53521)**
- NetScaler: new or modified `.php`, `.jsp`, `.pl`, `.sh` under `/netscaler/portal/`, `/var/netscaler/logon/`, `/var/vpn/`, `/var/nstmp/`, `/var/tmp/` and `/tmp`; files owned by `nobody`/`root` with mtime in the exploit window and not part of the build; `find / -newer <patch marker> -name "*.php" -mtime -N`. Verify with a vendor-supplied scan (Citrix/Mandiant-style IOC scanner) because the research gives no file names.
- Access log hits (`/var/log/httpaccess.log`) to static-looking paths that execute: GET/POST to `.php` files under `/vpn/` or `/logon/` with short parameters (`?cmd=`, base64 bodies), or POSTs returning 200 with tiny response bodies.
- Unexpected process children of `nsppe`/`httpd`/`nsaaad`: `sh`, `bash`, `curl`, `wget`, `nc`, `python`; cron or `nsconf` changes; modified `rc.netscaler`, `nsbefore.sh`, `ns.conf` (new `add system user`, `bind system user`, `add authentication ldapAction` with a new server).
- F5: new files in `/usr/local/www/`, `/var/run/`, `/tmp`, `/shared/tmp`; `bash` or `curl` spawned by `httpd`/`apmd`/`tmm`/`mcpd` descendants; `tmsh list auth user`, `list sys config` diffs (new user with role admin, new `ltm rule`/iRule that proxies requests). Local logs in `/var/log/apm` showing access policy session creation without prior client auth. Because APM is a stack overflow RCE, check `/var/log/ltm` for `tmm` core dumps/crash-restart messages (signs of failed exploit attempts).
- F5 admin audit (`/var/log/audit`): configuration changes by `root`/unknown user via `scriptd`, `tmsh` from unusual hosts.

**Step 5 — credential capture**
- Modified login page JavaScript (`/vpn/index.html`, `/logon/LogonPoint/` resources) with unfamiliar script includes or a POST to an external host (NetScaler); compare with a clean build. Same for APM logon pages/customisation files on F5.
- LDAP bind accounts used outside the appliance (see below).

**Step 6–8 — after the appliance**
- Source = appliance SNIP/NSIP/self-IP or VPN client pool, destination 389/636/3268, 445, 3389, 5985, 22, 135 on many hosts within minutes.
- Kerberos 4768/4769 and NTLM 4776 for accounts that only normally log in via VPN, from the appliance IP; interactive 4624 type 10 (RDP) to servers from VPN pool addresses at night.
- LDAP bind service account (`svc_ns_ldap` style) logging in anywhere but the appliance: interactive logon, 4769 requests for many SPNs (kerberoasting).
- New local accounts on the appliance or new domain accounts (4720) and privileged-group adds (4728/4732/4756) in the 48 h after anomalous VPN sessions.
- Ransomware-style follow-on: RMM installs, Rclone/7-Zip, `vssadmin delete shadows`, `wevtutil cl` (see ransomware hunts).

## 6. Hunt queries
**Q1 — NetScaler session reuse from two IPs (KQL / Sentinel, NetScaler syslog in `Syslog` or `CommonSecurityLog`)**
```kql
let lookback = 120d;
union isfuzzy=true
 (Syslog | where TimeGenerated > ago(lookback) | where SyslogMessage has_any ("SSLVPN","AAA","ICA") | project TimeGenerated, Host=Computer, Msg=SyslogMessage),
 (CommonSecurityLog | where TimeGenerated > ago(lookback) | where DeviceVendor has_any ("Citrix","NetScaler") | project TimeGenerated, Host=DeviceName, Msg=Message)
| extend SessionId = extract(@"(?:SessionId|Session_id|session id)[=: ]+(\d+)", 1, Msg),
         ClientIP  = extract(@"(?:Source|ClientIP|Client_ip|from)[=: ]+(\d{1,3}(?:\.\d{1,3}){3})", 1, Msg),
         User      = extract(@"(?:User|username)[=: ]+""?([\w\.\-@\\]+)", 1, Msg)
| where isnotempty(SessionId) and isnotempty(ClientIP)
| summarize IPs=make_set(ClientIP), IPCount=dcount(ClientIP), Users=make_set(User), First=min(TimeGenerated), Last=max(TimeGenerated) by Host, SessionId
| where IPCount > 1
| order by First asc
```
How to read it: the same session ID seen from more than one client IP is the CitrixBleed signature (stolen token replayed). NAT changes on mobile users can produce benign cases, so check ASN/country: a hosting provider plus a normal ISP is high priority. Verify the field names against a raw event.

**Q2 — VPN logins from hosting ASNs or two countries per user (KQL / Sentinel)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor has_any ("Citrix","NetScaler","F5")
| where Message has_any ("LOGIN","Login","SSLVPN","session created","Access policy result: Allow")
| extend User = extract(@"(?:User|username)[=: ]+""?([\w\.\-@\\]+)", 1, Message)
| where isnotempty(User)
| extend Geo = geo_info_from_ip_address(SourceIP), Country = tostring(Geo.country)
| summarize Countries=make_set(Country), IPs=make_set(SourceIP, 10), N=count() by User, Day=bin(TimeGenerated, 1d)
| where array_length(Countries) > 1
| order by Day asc
```
How to read it: users with logins from two countries on the same day, or from VPS ASNs after enrichment, indicate session or credential theft. Check each IP against Q1 and Entra sign-ins for the same user.

**Q3 — appliance and VPN pool addresses doing internal reconnaissance (KQL / Defender XDR)**
```kql
let appIPs = dynamic(["10.0.0.20","10.0.0.21"]); // NetScaler NSIP/SNIP, F5 self-IPs
let vpnPool = "10.100.0.0/24"; // Gateway/APM client address pool
DeviceNetworkEvents
| where Timestamp > ago(120d)
| where RemoteIP in (appIPs) or ipv4_is_in_range(RemoteIP, vpnPool)
| where LocalPort in (445, 3389, 135, 5985, 22, 389, 636, 88)
| summarize Hosts=dcount(DeviceName), Ports=make_set(LocalPort), Conns=count() by RemoteIP, bin(Timestamp, 15m)
| where Hosts >= 10 or Ports has "445" and Ports has "3389"
| order by Timestamp asc
```
How to read it: the appliance NSIP/SNIP touching servers over SMB/RDP is abnormal; SNIP traffic to backend app servers on app ports is expected, so exclude those. A single VPN pool IP hitting at least 10 servers within 15 minutes indicates a compromised session scanning or moving laterally.

**Q4 — LDAP bind account misuse (KQL / Sentinel)**
```kql
let bindAccts = dynamic(["svc_netscaler_ldap","svc_f5_ldap"]); // fill in
let appIPs = dynamic(["10.0.0.20","10.0.0.21"]);
SecurityEvent
| where TimeGenerated > ago(120d)
| where EventID in (4624, 4768, 4769, 4776, 4625)
| extend Acct = tolower(coalesce(TargetUserName, AccountName))
| where Acct in (bindAccts)
| where IpAddress !in (appIPs) or LogonType in (2, 10)
| summarize N=count(), IPs=make_set(IpAddress,20), Hosts=make_set(Computer,20) by Acct, EventID, LogonType, bin(TimeGenerated, 1d)
```
How to read it: the bind account should appear only from the appliance IP. Any other source or interactive logon means the password left the appliance (via config read, input capture or webshell).

**Q5 — new accounts and privileged group changes after VPN anomalies (KQL / Sentinel)**
```kql
SecurityEvent
| where TimeGenerated > ago(120d)
| where EventID in (4720, 4722, 4728, 4732, 4756, 4738)
| project TimeGenerated, EventID, Target=TargetUserName, Actor=SubjectUserName, Computer, MemberName
| order by TimeGenerated asc
```
How to read it: join manually to the Q1/Q2 hits: any account creation or admin group change by a user that logged in through VPN in the previous 48 h, or by a service account, is high priority. Compare actors against known admin lists.

**Q6 — webshell / process indicators on NetScaler or F5 (on-box, Linux/BSD shell)**
```sh
# NetScaler (shell via 'shell'): files changed in web areas, recent, not part of build
find /netscaler/portal /var/netscaler/logon /var/vpn /var/tmp /tmp -type f \( -name "*.php" -o -name "*.jsp" -o -name "*.sh" -o -name "*.pl" \) -mtime -270 -ls 2>/dev/null
grep -E "\.php|cmd=|eval|base64" /var/log/httpaccess.log* | head -200
grep -Ei "SSLVPN LOGIN|AAA LOGIN|Failed" /var/log/ns.log* | tail -2000 > /tmp/review.txt
# F5 BIG-IP
find /usr/local/www /var/run /shared/tmp /tmp -type f -mtime -270 \( -name "*.php" -o -name "*.jsp" -o -name "*.sh" \) -ls 2>/dev/null
tmsh list auth user; tmsh show sys software; tmsh list ltm rule | grep -i "when HTTP"
grep -Ei "core|crash|restart" /var/log/ltm* | tail -200
```
How to read it: only a handful of vendor files should appear; each unknown `.php/.jsp/.sh` file changed in the window needs analysis (hash it, copy it off-box, compare with a clean build). Repeated web 200s to a recently created file is the webshell sign. Core/crash lines from `tmm` hint at failed exploitation. Keep the evidence; do not delete before forensic copy.

**Q7 — Splunk: Gateway session reuse and large SAML responses**
```spl
index=network sourcetype="citrix:netscaler:syslog" earliest=-120d ("SSLVPN LOGIN" OR "SSLVPN TCPCONNSTAT" OR "AAA LOGIN")
| rex field=_raw "(?i)session_?id[=: ]+(?<sid>\d+)"
| rex field=_raw "(?i)(?:source|client_ip)[=: ]+(?<cip>\d{1,3}(?:\.\d{1,3}){3})"
| stats dc(cip) as ip_count values(cip) as ips min(_time) as first max(_time) as last by host sid
| where ip_count>1
| sort first
```
How to read it: same as Q1. For web-level leak farming add a second search on proxy/WAF logs for the SAML path: `index=proxy uri_path="/saml/*" | stats count avg(bytes_out) max(bytes_out) by src_ip | where count>200 OR max_bytes_out>20000`; many requests or unusually large responses from one source are a lead. Path and thresholds are generic and need tuning.

## 7. Checklist
**Scoping**
- [ ] Inventory NetScaler (ADC/Gateway) and F5 BIG-IP devices with exact versions, patch dates, SAML IdP/AAA/APM usage and internet exposure.
- [ ] Confirm after each patch whether all existing sessions were killed (otherwise leaked tokens survive).
- [ ] Record NSIP/SNIP/self-IPs, VPN client pool, LDAP bind accounts.
- [ ] Confirm syslog from the appliances to the SIEM and retention ≥ 120 days; note any gaps.
- [ ] Obtain vendor IOC scanners and published IOCs for the listed CVEs (not available in the research file).

**Execution**
- [ ] Compare each device's version to the fixed builds for CVE-2026-3055, 8452, 19490, 88771, 88772, 88779 and (F5) 53521 and 94127; list devices that ran vulnerable builds on the public internet.
- [ ] Run Q1/Q7 for session reuse from two IPs; enrich IP ASN and country.
- [ ] Run Q2 for geography/ASN anomalies by user.
- [ ] Run Q6 on every exposed appliance (or collect a vendor scan) and review any new web-area file.
- [ ] Review appliance config for new users, new LDAP actions, new bindings, changed login pages and cron/startup scripts; diff against backup.
- [ ] Run Q3 and Q4 for internal activity from appliance or VPN pool IPs.
- [ ] Run Q5 to find account creation/privilege changes following anomalous sessions.
- [ ] Review F5 `tmsh` users, iRules, `/var/log/audit` and APM sessions for unauthorised changes.
- [ ] Hunt the endpoints reached by suspicious sessions for ransomware precursors: RMM installs, Rclone, `vssadmin delete shadows`, `wevtutil cl`.

**Close-out**
- [ ] Record per appliance: version/patch date, sessions-killed-after-patch (Y/N), anomalies, verdict.
- [ ] On any hit: rotate LDAP bind, local admin, SAML signing keys and certificates, RADIUS secrets; force password reset for VPN users seen.
- [ ] Log outcome: Confirmed / No evidence / Data gap; hand rules to engineering.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Session seen from two IPs | Mobile user switching networks with same ASN/country | One IP is a hosting/VPS ASN, or traffic from the second IP touches internal servers |
| Large/many SAML-path requests | Known scanner/pen-test window | External IP, ≥ 200 requests, varying response sizes, followed by tunnel-up for a user who did not log in |
| New `.php/.sh` in web area | Vendor patch/hotfix timestamp | Not in clean build, mtime in exploit window, subsequent HTTP hits |
| Appliance IP touching 445/3389 | Never benign | Always escalate |
| LDAP bind from non-appliance host | Admin test with ticket | Interactive logon, SPN requests, off-hours |
| F5 `tmm` crash/restart | Known software defect or upgrade | Burst of crashes after traffic from one external IP |

## 9. If confirmed (first response)
- Do not reboot before capturing: collect `ns.log`, `httpaccess.log`, shell history, memory image if possible, `tmsh` config/UCS archive for F5, and copies of suspect files.
- Kill all sessions on the device; block attacker IPs; upgrade to fixed builds; if webshell/root compromise is confirmed, rebuild from a clean image and restore a reviewed config.
- Rotate everything the appliance could access: LDAP bind, RADIUS secrets, SAML/IdP keys and certificates, local admins, and force password resets and MFA re-registration for users with suspect sessions.
- Hunt internally from VPN session IPs (Q3/Q4/Q5); disable accounts created in the window.
- If ransomware precursors are found, move to the ransomware response: isolate hosts, secure backups and hypervisors.
- Notify vendor support and document for breach-assessment.

## 10. Detection engineering follow-up
- Rule: same Gateway/APM session ID from multiple client IPs within a session.
- Rule: VPN logon from hosting ASN or second country within 24 h.
- Rule: appliance IP (NSIP/self-IP) as source of SMB/RDP/WinRM.
- Rule: LDAP bind account authenticating from a non-appliance source.
- Rule: file integrity monitoring on NetScaler/F5 web directories (hash baseline from vendor build).
- Rule: SAML-path request bursts with large responses.
- **Hardening:** patch within days of KEV; kill sessions after every patch; restrict management interfaces; move VPN to MFA with phishing-resistant methods; give the LDAP bind account minimal rights and deny interactive logon; segment VPN pool with least-privilege access; send syslog off-box in real time; restrict Gateway/APM exposure to required services only.

## 11. References
- https://www.theregister.com/2026/03/30/citrix_netscaler_flaw/
- https://www.helpnetsecurity.com/2026/08/27/netscaler-adc-gateway-cve-2026-8452/
- https://thehackernews.com/2026/07/citrix-patches-six-netscaler-flaws.html
- https://thehackernews.com/2026/03/cisa-adds-cve-2025-53521-to-kev-after.html
- https://www.darkreading.com/application-security/fortinet-big-ip-vulnerability-reclassified-rce-exploitation
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
