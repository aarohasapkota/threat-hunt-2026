# H03 — Palo Alto PAN-OS: CVE-2026-0300 (CL-STA-1132) and GlobalProtect CVE-2026-0257 (Qilin/Inc)

| Field | Value |
|---|---|
| Hunt ID | H03 |
| Category | Edge / perimeter |
| Priority | **P1** |
| Intel basis | CVE-2026-0300 PAN-OS User-ID Authentication / Captive Portal OOB write, unauth root RCE (KEV 2026-05-06), actor CL-STA-1132 (Unit 42, likely state-sponsored), exploited for weeks. CVE-2026-0257 GlobalProtect auth bypass with forged cookies as local admin (KEV 2026-05-29; Unit 42 says May 13, dates conflict), used by Qilin (Spikey Scorpius) and Inc (Tarnished Scorpius), ransomware "Known"; pivot to virtualization layer. CVE-2026-0322 PAN-OS code injection (KEV 2026-10-14, no detail). Older: CVE-2024-3400 on the frequently-exploited ransomware list. Refs: `research/02 §4`, `research/03 §1.2, 1.4` |
| Intel confidence | High for KEV facts; Medium for actor behaviour (Unit 42 via secondary summaries); Low for CVE-2026-0322 (no detail) |
| Preconditions | We run PAN-OS firewalls with User-ID Authentication Portal / Captive Portal enabled on an internet-reachable interface (CVE-2026-0300), or GlobalProtect portal/gateway exposed (CVE-2026-0257), or Prisma-style managed versions. Sources say CVE-2026-0300 exposure is limited to portals reachable from the internet. |
| Time window | 2026-03-01 → today (CVE-2026-0300 was exploited "for weeks" before 2026-05-06 disclosure; exact start not in research, so start early) |

## 1. Hypothesis
A state-linked actor (CL-STA-1132) has exploited the PAN-OS Captive Portal bug to get root on a firewall, dropped EarthWorm or ReverseSocks5 tunnelers, used credentials from the firewall (LDAP/User-ID service account) to enumerate AD, and wiped the firewall logs. Separately, ransomware affiliates (Qilin, Inc) forged GlobalProtect cookies to authenticate as local admin and moved from the firewall to hypervisors. This is visible as odd GlobalProtect/captive-portal requests, admin logins and config changes, tunneler traffic from the firewall's management/data interface, LDAP queries from the firewall's service account from new hosts, and gaps in firewall logs.

## 2. Threat intel summary
- **CVE-2026-0300:** unauth out-of-bounds write in the User-ID Authentication/Captive Portal service giving root RCE. Exploited for weeks before disclosure by CL-STA-1132 (Unit 42, likely state-sponsored). Limited exposure: portal must be reachable from the internet.
- **Post-exploitation:** EarthWorm and ReverseSocks5 tunnelers dropped; AD enumeration using credentials extracted from the firewall; systematic log destruction.
- **CVE-2026-0257:** GlobalProtect auth bypass: forged cookies authenticate as local admin. Qilin and Inc used it (Unit 42); CISA ransomware flag Known. After access, they pivoted to the virtualization layer (vCenter/ESXi).
- **Date conflict:** CISA KEV says 2026-05-29, Unit 42 says exploitation known 2026-05-13. Hunt from the earlier date or before.
- **CVE-2026-0322** (code injection, KEV 2026-10-14): no detail; treat as unverified, patch and review.
- Qilin was #1 by victim volume in 2026; its initial access is edge-device bugs and VPN credentials (secondary, NCC Group via CSO). CVE-2024-3400 (GlobalProtect) remains on the frequently-exploited-by-ransomware list.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Send crafted requests to the Captive Portal / User-ID authentication service, or forge GlobalProtect cookies |
| 2 | Execution | T1059.004 Unix Shell | Root shell on PAN-OS; run commands, stage tools |
| 3 | Persistence / Defense Evasion | T1505 Server Software Component, T1098 Account Manipulation | Add or modify local admin accounts; modify config for continued access |
| 4 | Command and Control | T1572 Protocol Tunneling, T1090.001 Internal Proxy | EarthWorm / ReverseSocks5 from the firewall to attacker infrastructure, giving a SOCKS path into the internal network |
| 5 | Credential Access | T1552.001 Credentials in Files | Extract LDAP bind, User-ID agent and service-account credentials stored on the firewall |
| 6 | Discovery | T1087.002 Domain Account, T1069.002 Domain Groups, T1018 Remote System Discovery | LDAP/SAMR enumeration of AD with firewall-held creds |
| 7 | Defense Evasion | T1070.002 Clear Linux or Mac System Logs | Delete system/traffic/threat logs on the firewall |
| 8 | Lateral Movement | T1021.001 RDP, T1021.004 SSH, T1078 Valid Accounts | Pivot with harvested creds; reach vCenter/ESXi management |
| 9 | Impact | T1486 Data Encrypted for Impact, T1489 Service Stop | Qilin/Inc ransomware on hypervisor and VMs |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| PAN-OS System, Config, GlobalProtect, Auth, Traffic, Threat logs | `CommonSecurityLog` (CEF, `DeviceVendor == "Palo Alto Networks"`) or Splunk `pan:system`, `pan:config`, `pan:globalprotect`, `pan:traffic`, `pan:threat` | 1–4, 7 |
| PAN-OS on-box | `show system info`, `show admins all`, `show jobs all`, `less mp-log`, tech support file, `show running resource-monitor` | 2–4, 7 |
| Panorama / log forwarder | Logs in Panorama, Cortex Data Lake | 1–7 |
| Domain controllers | `SecurityEvent` 4624/4625/4768/4769/4776/4662/1644 | 5, 6 |
| Endpoint/EDR | `DeviceNetworkEvents`, `DeviceProcessEvents`, `DeviceLogonEvents` | 8, 9 |
| Hypervisor | vCenter/ESXi logs (`Syslog`), `/var/log/auth.log`, `hostd.log`, `shell.log` | 8, 9 |
| Firewall flow from the firewall's own interfaces | NetFlow / upstream firewall | 4, 6 |

## 5. What to look for (detailed)
**Step 1 — CVE-2026-0300 (Captive Portal / User-ID Authentication)**
- Is the Authentication Portal (Captive Portal) enabled on any interface with a public IP? (Device > User Identification > Authentication Portal Settings; interface management profile "Response Pages", "User-ID" on an untrust interface.) If not exposed to the internet, the bug is not reachable from outside; hunt only for internal exploitation.
- Requests to the portal (HTTP/HTTPS to the response pages / redirect URL) from external IPs with anomalously large or malformed bodies, repeated crashes of the authentication daemon: system log entries for process restarts or core dumps (`pan_task`, `authd`, `useridd`, `appweb`/`mgmtsrvr` crash messages; wording varies, search for "restart", "core", "crash", "exited"). A failed exploitation attempt often produces a crash/restart.
- Time window: exploitation lasted weeks before 2026-05-06.

**Step 1 — CVE-2026-0257 (GlobalProtect)**
- GlobalProtect log (`pan:globalprotect`) events for users with no preceding portal-auth or MFA step, or successful gateway "login" without `auth` stage; admin-level local accounts appearing in GlobalProtect logs; sessions where the `user` field is a local admin/`admin` name or `unknown`.
- Cookie or session anomalies: the same authentication-override cookie used from many IPs; logins with `Source Region` that doesn't match the user; gateway login from hosting ASNs.
- Logs for `/ssl-vpn/` and `/global-protect/` paths with 200 responses from IPs that never completed login.

**Step 2–3 — on the device**
- Config log: new administrators (`admin-profile`), changes to `Device > Administrators`, `Admin Role`, new API keys (`keygen` calls), changed management profile, new SSH keys, changed "permitted IP". Admin login events from unknown IPs, including login via the XML API.
- Shell execution on PAN-OS: not logged in the normal UI. Use `less mp-log` files and Palo Alto's tech support file; request Palo Alto support/Unit 42 IOC scripts. Do not assume file names; this research gives none for the dropped implants.
- Tunneler binaries (EarthWorm, ReverseSocks5) on the firewall filesystem will not be visible via the GUI; use TSF review and the vendor IOC list.

**Step 4 — tunneler network behaviour**
- Long-lived outbound connections from the firewall's own management or loopback/public IP to unfamiliar hosts (traffic log where the source is the firewall interface address, `from_zone` = firewall or `application` = `unknown-tcp`, `ssl` without proper SNI, `socks`). Timing: beaconing with consistent session length.
- Inbound connections from the firewall's own IP into internal hosts on SOCKS-relayed ports; internal hosts receiving traffic sourced from the firewall's internal interface IP on protocols the firewall does not normally originate (445, 3389, 389, 88, 135, 22).
- DNS from the firewall to unknown domains.

**Step 5–6 — AD enumeration with firewall creds**
- LDAP bind account used by PAN-OS (group mapping, User-ID) authenticating from any host that is not the firewall (4624 type 3 / 4776 / 4768 with unexpected source IP/workstation).
- LDAP queries (event 1644 if enabled): large searches for `(objectClass=user)`, `(objectCategory=group)`, `memberOf`, `adminCount=1` from the firewall IP or service account at unusual times; SAMR enumeration (`4798/4799`, `5145` for `\samr`, `\lsarpc`, `\srvsvc` pipes).
- Kerberos 4769 with RC4 (0x17) tickets for many SPNs by the service account (kerberoasting).
- The User-ID agent service account (if used) logging on interactively or to workstations.

**Step 7 — log destruction**
- Firewall logs with gaps: continuous traffic exists on the network but no traffic logs for a window; Panorama or syslog copy holds events that the on-box log lacks. System log entries for log deletion, disk-quota/db reset, `request log` operations, or clock changes. A sudden stop in logs from one firewall in the SIEM.
- Admin logging in then logs ending shortly after.

**Step 8–9 — pivot to virtualization (CVE-2026-0257 actors)**
- Logons to vCenter (SSO) or ESXi (`Syslog` `Accepted password for root`, `shell.log`, SSH enabled event: `SSH access has been enabled`) from VPN/GlobalProtect pool addresses or from servers not normally administering virtualization.
- ESXi shell enabled outside change window; `esxcli vm process kill`, `vim-cmd vmsvc/power.off`, snapshot removal; datastore file `.vmdk` rename; ransom notes.
- Backup deletion and hypervisor shutdown before encryption (see research/03 §1.2 on ransomware pre-encryption actions).

## 6. Hunt queries
**Q1 — PAN-OS admin logins and config changes (KQL / Sentinel, CEF)**
```kql
let mgmt = dynamic(["203.0.113.10"]); // admin jump hosts
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Palo Alto Networks"
| where DeviceEventClassID in ("CONFIG","SYSTEM") or Activity has_any ("login","auth","admin","commit","set","edit","delete")
| where Message has_any ("administrator","admin","commit","password","keygen","api","ssh-key") or Activity has_any ("login","commit")
| where SourceIP !in (mgmt)
| summarize Events=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Samples=make_set(substring(Message,0,160),3) by DeviceName, SourceUserName, SourceIP, Activity
| order by First asc
```
How to read it: CEF field mapping differs by log forwarding profile. Look for admin login or commit by IPs outside the jump hosts, new admin or API key creation, and changes outside the change calendar. Verify one raw event to tune the filter.

**Q2 — GlobalProtect logins without prior auth, from hosting ASNs (KQL / Sentinel)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Palo Alto Networks"
| where DeviceEventClassID has "GLOBALPROTECT" or Activity has "globalprotect" or Message has "GlobalProtect"
| where Message has_any ("gateway-auth","portal-auth","login","tunnel","connected")
| extend Geo = geo_info_from_ip_address(SourceIP)
| summarize Events=count(), Users=make_set(SourceUserName, 20), Countries=make_set(tostring(Geo.country)), Stages=make_set(Activity) by SourceIP, bin(TimeGenerated, 1d)
| where array_length(Users) > 3 or array_length(Countries) > 1 or Stages !has "auth"
| order by TimeGenerated asc
```
How to read it: a source IP that obtains tunnels without an auth-stage event, or authenticates as many users, is a lead for cookie forgery (CVE-2026-0257) or credential stuffing. Compare local-admin names appearing as GP users.

**Q3 — Outbound long-lived sessions sourced from the firewall itself (KQL / Sentinel)**
```kql
let fwIPs = dynamic(["198.51.100.2","10.0.0.1"]); // firewall mgmt, loopback, interface IPs
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Palo Alto Networks" and DeviceEventClassID == "TRAFFIC"
| where SourceIP in (fwIPs)
| where not(ipv4_is_private(DestinationIP)) or DestinationPort in (445,3389,389,636,88,135,22,5985)
| summarize Sessions=count(), Bytes=sum(SentBytes + ReceivedBytes), Ports=make_set(DestinationPort), First=min(TimeGenerated), Last=max(TimeGenerated) by SourceIP, DestinationIP
| where Sessions > 20 or Bytes > 50000000
| order by Bytes desc
```
How to read it: the firewall's own IP should only reach update servers, DNS, NTP, Panorama, LDAP/RADIUS and syslog targets. Unknown external destinations with repeated sessions indicate a tunneler (EarthWorm/ReverseSocks5). Any 445/3389/22 initiated by the firewall IP is abnormal. Whitelist legitimate peers first.

**Q4 — firewall service account used outside the firewall (KQL / Sentinel)**
```kql
let fwIPs = dynamic(["10.0.0.1"]); // internal firewall IP(s)
let svc = dynamic(["svc_panos_ldap","svc_userid"]); // LDAP bind and User-ID agent accounts
SecurityEvent
| where TimeGenerated > ago(120d)
| where EventID in (4624, 4625, 4768, 4769, 4776, 4662)
| extend Acct = tolower(coalesce(TargetUserName, SubjectUserName))
| where Acct in (svc)
| where IpAddress !in (fwIPs) or LogonType in (2, 10)
| summarize Events=count(), Hosts=make_set(Computer, 20), IPs=make_set(IpAddress, 20) by Acct, EventID, LogonType, bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```
How to read it: the account should only appear from the firewall IP or the User-ID agent host. A new source IP, interactive logon type, or TGS requests from the account indicate the password was extracted. Pair with Q3 timing.

**Q5 — firewall-sourced LDAP/SMB reconnaissance volume (KQL / Defender XDR network or DC logs)**
```kql
let fwIPs = dynamic(["10.0.0.1"]);
DeviceNetworkEvents
| where Timestamp > ago(120d)
| where RemoteIP in (fwIPs)
| where LocalPort in (389, 636, 3268, 445, 88, 135, 3389, 22)
| summarize Hits=count(), Targets=dcount(DeviceName), Ports=make_set(LocalPort) by RemoteIP, bin(Timestamp, 1h)
| where Targets > 3
| order by Timestamp asc
```
How to read it: servers receiving connections from the firewall's internal IP on 445/3389/22 are a pivot signal (the SOCKS tunnel exits at the firewall). Targets > 3 per hour indicates scanning; confirm per host with the process that accepted it.

**Q6 — Hypervisor pivot: new ESXi SSH/shell access (KQL / Sentinel, `Syslog` from ESXi/vCenter)**
```kql
Syslog
| where TimeGenerated > ago(120d)
| where Computer has_any ("esx","vcenter","vsphere") // fill in
| where SyslogMessage has_any ("SSH access has been enabled","Shell access","Accepted password for root","Accepted keyboard-interactive","ESXi Shell","esxcli vm process kill","vim-cmd vmsvc/power","Lockdown mode")
| project TimeGenerated, Computer, ProcessName, SyslogMessage
| order by TimeGenerated asc
```
How to read it: SSH enabling, root logins from addresses in the GlobalProtect pool or non-admin hosts, lockdown-mode changes, or mass VM power-off inside minutes is the ransomware pivot step. Correlate with GlobalProtect sessions (Q2) and Qilin/Inc timelines.

**Q7 — Splunk: PAN-OS system/config anomalies and log gaps**
```spl
index=pan (sourcetype="pan:system" OR sourcetype="pan:config") earliest=-120d
| eval evt=coalesce(subtype, type)
| stats count min(_time) as first max(_time) as last values(admin) as admin values(client) as client values(cmd) as cmd values(path) as path by host
| sort first
```
```spl
| tstats count where index=pan sourcetype="pan:traffic" by host _time span=1h
| xyseries _time host count
```
How to read it: the first search shows admin/client/command history per firewall; check for unknown `client` IPs or `cmd` of `set`/`edit` on admin objects. The second shows hourly traffic-log volume per firewall; zero buckets between non-zero buckets (during business hours) are candidate log-destruction gaps. Compare the SIEM copy with on-box logs.

## 7. Checklist
**Scoping**
- [ ] Inventory PAN-OS devices (firewall, Panorama, Prisma Access) with version, hotfix level and patch date vs CVE-2026-0300 / 0257 / 0322 advisories.
- [ ] Determine whether Authentication Portal / Captive Portal is enabled on an internet-facing interface; determine whether GlobalProtect portal/gateway is exposed.
- [ ] Identify firewall IPs (management, loopback, interfaces), LDAP/User-ID service accounts, GlobalProtect pool ranges.
- [ ] Confirm logs forwarded to SIEM/Panorama (system, config, GlobalProtect, traffic) and retention ≥ 120 days.
- [ ] Obtain Palo Alto/Unit 42 published IOCs for CL-STA-1132 and CVE-2026-0257 (not in this research file).

**Execution**
- [ ] Generate a tech support file (TSF) from each exposed firewall and run Palo Alto's published checks or open a support case for review.
- [ ] Run Q1: review all admin logins, API key generation and commits since 2026-03-01.
- [ ] Run Q2: review GlobalProtect logins for missing auth stages, local-admin names, hosting ASNs.
- [ ] Run Q3 and Q5: find firewall-originated traffic to unknown destinations or internal management ports.
- [ ] Run Q4: confirm that LDAP bind/User-ID accounts only appear from the expected sources.
- [ ] Run Q7 gap analysis and compare on-box vs SIEM logs for missing windows.
- [ ] Run Q6 on vCenter/ESXi for new SSH/shell enablement and root logins from firewall-side IPs.
- [ ] Review AD for new accounts or group membership changes (4720, 4728, 4732) following any firewall anomaly.
- [ ] Search endpoints for `earthworm`, `ew.exe`, `rssocks`, `ReverseSocks5` strings in command lines or file names as an extra pass (names from Unit 42 reporting; hash IOCs not in the research).
- [ ] Confirm patched/hotfixed versions are applied for CVE-2026-0322 as well.

**Close-out**
- [ ] Record per firewall: version/patch date, exposure, TSF result, admin delta, anomalies, verdict.
- [ ] If suspected: rotate all secrets (admin, LDAP, User-ID, GP certs, IPsec PSKs), reset VPN user passwords, review vCenter/ESXi creds.
- [ ] Log outcome: Confirmed / No evidence / Data gap; send detections to engineering.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Firewall IP initiating external sessions | Update, Panorama, DNS, NTP, license servers | Repeated long sessions to unknown IPs, SOCKS-like pattern |
| Admin API key created | Automation team ticket; creator known | No ticket, unknown source IP, shortly after crash/restart messages |
| GlobalProtect sessions without auth stage | Pre-logon/always-on machine tunnels (documented) | User field is a local admin, hosting IP, many users per IP |
| Gaps in firewall logs | Documented maintenance or logging outage | Gap overlaps admin logins or portal exposure; SIEM has events the box lacks |
| LDAP bind account from non-firewall host | Admin testing with ticket | Interactive logon, kerberoasting, many SPNs |
| ESXi SSH enabled | Change ticket | Source is the VPN pool or firewall IP; followed by VM power-offs |

## 9. If confirmed (first response)
- Preserve evidence first: TSF, config backup, full packet capture on the management interface; do not factory-reset before imaging.
- Engage Palo Alto support/Unit 42; replace or rebuild the firewall from known-good image after capture; patch to the fixed release.
- Rotate all secrets that the firewall held: LDAP bind, User-ID service account, IPsec/IKE PSKs, certificates, GlobalProtect auth, admin and API credentials; reset affected VPN users.
- Block tunneler destinations; hunt internally for connections sourced from the firewall's internal IP.
- Treat AD as exposed: hunt for enumeration and kerberoasting, reset the service account, and review privileged accounts.
- If Qilin/Inc pivot suspected: lock down ESXi/vCenter (disable SSH/shell, rotate root, enable lockdown mode), verify offline backups and isolate hypervisor management.
- Restore logging to an off-box destination.

## 10. Detection engineering follow-up
- Rule: firewall-originated sessions to non-allow-listed external IPs.
- Rule: PAN-OS admin or API key creation outside change windows.
- Rule: GlobalProtect login with no auth stage or with local-admin username.
- Rule: LDAP/User-ID service account from a non-firewall source.
- Rule: firewall log volume drop > 80% vs previous 7-day same-hour baseline.
- Rule: ESXi SSH enabled from non-admin subnets.
- **Hardening:** do not expose Captive Portal / User-ID authentication to the internet (restrict via interface management profile); patch PAN-OS promptly after KEV listings; restrict management to a dedicated network; send logs off-box in real time; use least-privilege LDAP bind accounts; segment hypervisor management behind a jump host and MFA; enable threat prevention signatures for the CVEs.

## 11. References
- https://unit42.paloaltonetworks.com/captive-portal-zero-day/
- https://unit42.paloaltonetworks.com/active-exploitation-of-pan-os-cve-2026-0257/
- https://securityaffairs.com/191831/hacking/nation-state-actors-exploit-palo-alto-pan-os-zero-day-for-weeks.html
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
