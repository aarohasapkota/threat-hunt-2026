# H04 — Cisco: Catalyst SD-WAN rogue peers, SD-WAN Manager webshells, Secure FMC (Interlock), ISE and ASA/FTD

| Field | Value |
|---|---|
| Hunt ID | H04 |
| Category | Edge / perimeter |
| Priority | **P1** |
| Intel basis | Catalyst SD-WAN: CVE-2026-20127 (auth bypass, CVSS 10, KEV 2026-02-25, UAT-8616, exploited since about 2023) chained with CVE-2022-20775; CVE-2026-20182 (KEV 2026-05-14, UAT-8616); SD-WAN Manager CVE-2026-20122/20133/20128 (KEV 2026-04-20; Behinder webshell `conf.jsp` cluster, CVE mapping unverified), CVE-2026-20245/20262, CVE-2026-76504. Secure FMC CVE-2026-20131 (Interlock ransomware, zero-day from 2026-01-26, KEV 2026-03-19), CVE-2026-20316 (hard-coded password, KEV 2026-07-29), CVE-2026-20079 (auth bypass, webshells reported, KEV 2026-09-09). ISE CVE-2026-76460 (KEV 2026-09-16). ASA/FTD CVE-2026-20349 (DoS, KEV 2026-08-11), CVE-2026-76418 (unverified detail). Five Eyes SD-WAN advisory (2026-02-25). Refs: `research/02 §5`, `research/03 §1.2` |
| Intel confidence | High for KEV facts and the Five Eyes/Talos SD-WAN finding; Medium for Interlock FMC behaviour and webshell claims (secondary); Low for CVE-2026-76418, CVE-2026-20245/20262 and the CVE-to-conf.jsp mapping |
| Preconditions | We run Cisco Catalyst SD-WAN (vManage/Manager, vSmart/Controller, vBond/Validator), Secure Firewall Management Center (FMC) / Security Cloud Control, Identity Services Engine (ISE), or ASA/FTD with remote-access SSL VPN. Skip any component we do not own. |
| Time window | SD-WAN: 2023-01-01 → today if log retention allows (exploited since about 2023); realistically earliest available logs. FMC: 2026-01-01 → today (zero-day since 2026-01-26). ISE/others: 2026-06-01 → today |

## 1. Hypothesis
A threat actor (UAT-8616 for SD-WAN, Interlock for FMC) has bypassed authentication on our Cisco management plane, added a rogue peer to the SD-WAN control plane or planted a webshell on SD-WAN Manager / FMC, and is using the management system's trusted position to read device configs and credentials, map managed devices and VLANs, then move into the internal network. This would be visible as unrecognised control-connection peers, new admin users/API keys, webshell files and Java process children on the managers, and internal scanning or LDAP/SMB/RDP from management-plane addresses.

## 2. Threat intel summary
- **UAT-8616 (Talos), SD-WAN:** exploited CVE-2026-20127 (auth bypass to admin, CVSS 10) since about 2023, added a **rogue peer** to the control plane, chained with CVE-2022-20775 (path traversal/priv-esc) for root. Five Eyes advisory (2026-02-25). Advice: audit control-connection peering events. CVE-2026-20182 (SD-WAN Controller, crafted packets) showed the same post-compromise actions.
- **SD-WAN Manager:** CVE-2026-20122, 20133, 20128 (API misuse, info exposure, recoverable passwords) added to KEV 2026-04-20; a Talos cluster used a Behinder webshell named `conf.jsp` after SD-WAN Manager CVEs (mapping unverified). A public PoC (ZeroZenX) targets these three, not CVE-2026-20127. Others: CVE-2026-20245/20262 (June), CVE-2026-76504 (hex-encoding flaw, escalate to admin, zero-day, 2026-09-30).
- **Secure FMC CVE-2026-20131:** unauth root RCE via insecure Java deserialization (CVSS 10). Exploited by **Interlock ransomware** as a zero-day from 2026-01-26 (Amazon MadPot), patched 2026-03-04, disclosed 2026-03-18; they performed recon of managed FTD devices, topology and VLANs. CVE-2026-20316 (hard-coded password, zero-day) and CVE-2026-20079 (auth bypass; press reports webshells) followed.
- **ISE CVE-2026-76460:** auth bypass on API with privileged access, CVSS 10, zero-day, no workaround; third exploited ISE bug since June 2025; not attributed.
- **ASA/FTD:** CVE-2026-20349 remote-access SSL VPN DoS used to crash and reboot devices (Eclypsium via press). CVE-2026-76418 unverified.
- GTIG note: UNC5774 deployed INTERLOCK via WinRM (research/03 §1.2), a consistent post-access pattern for Interlock intrusions.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Hit vManage/Manager web/API, SD-WAN controller (DTLS/crafted packets), FMC web UI, or ISE API from the internet or from a reachable segment |
| 2 | Execution | T1059.007 JavaScript / T1059.004 Unix Shell | Java deserialization on FMC; JSP execution on SD-WAN Manager; root shell |
| 3 | Persistence | T1505.003 Web Shell | Behinder JSP webshell (`conf.jsp` named in Talos cluster) on SD-WAN Manager or FMC |
| 4 | Persistence | T1556 Modify Authentication Process / T1098 Account Manipulation | Rogue control-plane peer; new admin users or API keys on Manager/FMC/ISE |
| 5 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | CVE-2022-20775 to get root on SD-WAN |
| 6 | Credential Access | T1552.001 Credentials in Files, T1555 Credentials from Password Stores | Read device configs, stored passwords (recoverable passwords per SD-WAN Manager CVEs), ISE-held RADIUS/TACACS/AD join creds |
| 7 | Discovery | T1018 Remote System Discovery, T1016 System Network Configuration Discovery | Enumerate managed FTDs/edges, topology, VLANs (Interlock FMC recon) |
| 8 | Lateral Movement | T1021.006 Windows Remote Management, T1021.001 RDP, T1021.002 SMB | WinRM/RDP/SMB from management-plane addresses; push config to managed devices |
| 9 | Impact | T1486 Data Encrypted for Impact, T1498 Network DoS | Interlock ransomware deployment; crash/reboot ASA/FTD VPN (CVE-2026-20349) |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| SD-WAN Manager audit and system logs | `Syslog`/Splunk, on-box `/var/log/nms/`, `show control connections-history`, `show orchestrator connections-history` | 1, 3, 4 |
| SD-WAN controllers/edges | `show control connections`, `show control connections-history`, `show orchestrator valid-vedges`, `show certificate installed` | 4 |
| FMC | Audit log (System > Monitoring > Audit), syslog, `/var/log`, `/var/sf/` and web access logs | 1–4, 7 |
| ISE | Administrative logs, ADE.log, `Operations > Reports > Audit`, API logs | 1, 4, 6 |
| ASA/FTD | `CommonSecurityLog` (`DeviceVendor == "Cisco"`), syslog `%ASA-` / `%FTD-` message IDs | 1, 9 |
| Firewall/NetFlow | Traffic from manager/controller/FMC/ISE IPs | 7, 8 |
| Identity/Endpoint | `SecurityEvent` 4624/4625/4688/7045, `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents` | 8, 9 |

## 5. What to look for (detailed)
**Step 4 — SD-WAN rogue peer (highest value check)**
- Control connection history: unrecognised peers with `peer-type` vmanage/vsmart/vbond/vedge, public IPs not in your inventory, `system-ip` not in your design, `domain-id`/`site-id` values you never assigned, or `state` `up` for a peer at odd hours. Commands (verify on your release): `show control connections`, `show control connections-history`, `show orchestrator connections-history`, `show omp peers`, `show certificate installed`. The Five Eyes advice is to audit control-connection peering events.
- Syslog for control plane: `%Viptela-<...>-vsmart-6-NTCE-1000xx: control-connection-state-change` (message family varies); `CONTROL_CONNECTION_STATE_CHANGE` / `CONTROL_CONNECTION_AUTH_FAILURE` events from IPs outside the site list. Compare peer public IP against the expected list of branch WAN IPs.
- Orchestrator (vBond) logs: new device registration of `vedge` serials not in the authorised device list (`show orchestrator valid-vedges`).
- SD-WAN Manager audit log: new users, `netadmin` group membership changes, new API keys, template or policy pushes by unfamiliar actors, SSH key additions to `admin`/`vmanage-admin`.
- The exploitation window began about 2023, so use full retention and also check vendor-recommended configuration review and device sign-in certificate list for rogue entries.

**Step 1–3 — SD-WAN Manager / FMC web**
- Web access logs: requests to `.jsp` paths that do not belong to the product or that are newly created (e.g. `conf.jsp` from the Talos cluster description), POSTs with large encrypted-looking bodies (Behinder uses AES-encrypted POST bodies with fixed `Accept`/`Content-Type` characteristics), `.jsp` files with creation times inside the exploitation window.
- Files: new `.jsp`/`.war` under the web root of Manager (tomcat/webapps directories) or FMC web directory; hash-compare against vendor image; file mtime later than last upgrade date.
- Java process (tomcat/`java`) spawning `sh`, `bash`, `curl`, `wget`, `python`, `nc`, `chmod` on Manager/FMC. On FMC the deserialization bug leads to root shell from the web process.
- FMC: requests to the web UI/API from the internet with serialized Java object markers (`rO0AB` base64 or `aced0005` hex) in bodies, followed by 500 errors and a new process. FMC audit log entries for users that never logged in through normal flows.
- CVE-2026-20316 hard-coded password: logins to FMC by a built-in/service account name that should not be used interactively; FMC audit log for that account.
- CVE-2026-20079: access to FMC resources by unauthenticated sessions (200 responses without a prior login in the access log).

**Step 6 — ISE (CVE-2026-76460)**
- ISE API (ERS/OpenAPI) requests (`/ers/`, `/api/v1/`) with 200 responses from non-admin IPs or with no successful authentication preceding; creation of internal users, network devices, authorization profiles, or admin accounts via the API; changes to AD join or RADIUS shared secrets.
- ISE admin audit entries outside change windows; new `ERS Admin` accounts; changes to policy sets permitting any device.
- No workaround existed at disclosure; review all ISE nodes' admin and API logs since 2026-06.

**Step 7–8 — post-compromise from management systems**
- Source IP = Manager/Controller/FMC/ISE management IP, destination ports 445, 3389, 5985/5986 (WinRM), 22, 389/636, 88. These systems should reach only managed devices (SSH/NETCONF 830/ HTTPS 443/ DTLS 12346 / SFTunnel 8305 on FMC), NTP, DNS, syslog, and AD for ISE.
- Interlock via WinRM (UNC5774 pattern, research/03 §1.2): WinRM `wsmprovhost.exe` spawned processes and 4624 type 3 logons from the manager's address; PowerShell remote sessions (Event 4103/4104, 91/168 in `Microsoft-Windows-WinRM/Operational`).
- FMC pushing unexpected deployments to FTD: audit log "Deploy" actions; changed access policy rules (any-any), disabled intrusion policy, modified NAT; changes in managed-device configuration right after a login from a new IP.

**ASA/FTD**
- Repeated device crashes/reboots (`%ASA-` reload, traceback, "SSL VPN" process restart) — CVE-2026-20349 DoS pattern. Sudden reboot with a preceding burst of SSL-VPN connection attempts from a single IP.
- Brute-force on remote-access VPN (`%ASA-6-113005` AAA user authentication rejected, `%ASA-6-113015`), then success for the same IP. Unverified: CVE-2026-76418; patch and review.

## 6. Hunt queries
**Q1 — SD-WAN control-connection peers not in the allow-list (KQL / Sentinel, syslog from vSmart/vBond/Manager)**
```kql
let knownPeerIPs = dynamic(["198.51.100.10"]); // WAN IPs of your controllers and branch edges: load from CMDB (_GetWatchlist)
Syslog
| where TimeGenerated > ago(365d)
| where SyslogMessage has_any ("control-connection","CONTROL_CONNECTION","control connection","vbond","vsmart","vmanage","peer-type","peer-system-ip")
| extend PeerIP = extract(@"(?:peer-public-ip|public-ip|remote-ip|peer ip)[=: ]+(\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage),
         SystemIP = extract(@"(?:peer-system-ip|system-ip)[=: ]+(\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage),
         State = extract(@"(?:new-state|state)[=: ]+(\w+)", 1, SyslogMessage)
| where isnotempty(PeerIP) and PeerIP !in (knownPeerIPs)
| summarize Events=count(), First=min(TimeGenerated), Last=max(TimeGenerated), States=make_set(State), SystemIPs=make_set(SystemIP) by Computer, PeerIP
| order by First asc
```
How to read it: field names depend on the release; check a raw sample first. Each row is a controller-side peer whose public IP is not in the allow-list. A peer that reaches `up` state and is not a branch edge is a rogue peer. Combine with the on-box `show control connections-history` because syslog may be incomplete.

**Q2 — New admin accounts, API keys and policy pushes on SD-WAN Manager / FMC / ISE (KQL / Sentinel)**
```kql
Syslog
| where TimeGenerated > ago(365d)
| where Computer has_any ("vmanage","fmc","ise","sdwan") // fill in
| where SyslogMessage has_any ("user created","User Add","added user","create user","new admin","API key","token generated","password changed","group changed","role changed","ERS","adduser","useradd")
| project TimeGenerated, Computer, ProcessName, SyslogMessage
| order by TimeGenerated asc
```
How to read it: every row needs a ticket. Admin or API-key creation by an unrecognised source IP, at night, or soon after an exploit-like request (Q3) is a rogue-account lead. FMC and ISE audit logs exist in the GUI; if they are not in the SIEM, export them manually.

**Q3 — Java/web process spawning shells on Manager/FMC hosts (KQL / Defender XDR if agent present, else Splunk auditd)**
```kql
DeviceProcessEvents
| where Timestamp > ago(365d)
| where DeviceName has_any ("vmanage","sdwan","fmc","ise") // fill in
| where InitiatingProcessFileName in~ ("java","tomcat","httpd","nginx","perl")
| where FileName in~ ("sh","bash","curl","wget","nc","python","python3","chmod","whoami","id","cat")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
How to read it: appliances rarely run an EDR agent, so for most the same logic runs against `auditd` execve logs or on-box process lists. Any Java-spawned shell on these hosts is a strong sign of exploitation (CVE-2026-20131 deserialization, Behinder). Hunt web-root changes in the same time window.

**Q4 — Manager/FMC/ISE addresses initiating internal pivots (KQL / Sentinel, firewall logs)**
```kql
let mgmt = dynamic(["10.10.1.10","10.10.1.11","10.10.2.5"]); // Manager, controller, FMC, ISE IPs
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where SourceIP in (mgmt)
| where DestinationPort in (445, 3389, 5985, 5986, 22, 389, 636, 88, 135)
| summarize Conns=count(), Dsts=dcount(DestinationIP), Ports=make_set(DestinationPort), First=min(TimeGenerated) by SourceIP, bin(TimeGenerated, 1h)
| order by Dsts desc
```
How to read it: allow only documented flows (ISE → DC/LDAP/Kerberos; FMC/Manager → managed devices on their own ports). Everything else, especially 445/3389/5985 and fan-out to more than 5 destinations, is a pivot (Interlock via WinRM). Inspect the destination hosts for 4624 type 3/10 from the manager IP.

**Q5 — WinRM/RDP/PsExec logons from management-plane IPs (KQL / Sentinel)**
```kql
let mgmt = dynamic(["10.10.1.10","10.10.1.11","10.10.2.5"]);
SecurityEvent
| where TimeGenerated > ago(120d)
| where EventID in (4624, 4648, 4625)
| where IpAddress in (mgmt)
| summarize Logons=count(), Accounts=make_set(TargetUserName, 20), Types=make_set(LogonType) by Computer, IpAddress, EventID
| order by Logons desc
```
How to read it: any authentication from these IPs against Windows hosts is unexpected except ISE to DCs. Accounts used show which creds were stolen. Follow with 4688/7045/4698 on the destination and WinRM operational log for `wsmprovhost.exe` child processes.

**Q6 — ASA/FTD VPN brute force and crash/reload (KQL / Sentinel, Cisco ASA CEF/syslog)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(120d)
| where DeviceVendor =~ "Cisco" and (DeviceProduct has_any ("ASA","Firepower","FTD"))
| where DeviceEventClassID in ("113005","113015","611101","713050","722051","106023") or Message has_any ("authentication rejected","reload","traceback","crash","restart")
| summarize Events=count(), Users=dcount(SourceUserName), Reload=countif(Message has_any ("reload","traceback","crash","restart")) by SourceIP, DeviceName, bin(TimeGenerated, 1h)
| where Events > 30 or Reload > 0
| order by TimeGenerated asc
```
How to read it: bursts of rejects from one IP followed by a success are brute force. Any crash/reload event within minutes of heavy SSL-VPN traffic from one source indicates the DoS bug (CVE-2026-20349). Message IDs are examples; confirm in your log format.

**Q7 — Splunk: SD-WAN / FMC audit trail and web shell hints**
```spl
index=network (sourcetype="cisco:sdwan*" OR sourcetype="cisco:fmc*" OR sourcetype="cisco:ise*") earliest=-365d
("conf.jsp" OR ".jsp" OR "user created" OR "API key" OR "control-connection" OR "aced0005" OR "rO0AB")
| rex field=_raw "(?<src>\b\d{1,3}(?:\.\d{1,3}){3}\b)"
| stats count min(_time) as first max(_time) as last values(src) as src values(sourcetype) as st by host
| sort first
```
How to read it: a `conf.jsp` string or a serialized-object marker in request logs on any manager is a strong lead. `user created`/`API key` rows without tickets are rogue-account leads. Tune sourcetype names to your inputs.

## 7. Checklist
**Scoping**
- [ ] Inventory SD-WAN (Manager, Controller, Validator, edges), FMC/SCC, ISE nodes, ASA/FTD with version and patch date; note internet exposure of each management interface.
- [ ] Build the allow-list of expected control-connection peers (public IP, system-IP, site-ID) from the CMDB/design.
- [ ] Confirm log retention for SD-WAN control-connection history (and whether it was ever forwarded off-box).
- [ ] Identify management-plane IPs for Q4/Q5 and the legitimate flows they require.
- [ ] Obtain Cisco Talos / Five Eyes IOCs and the Cisco-published detection steps (not in the research file).

**Execution**
- [ ] On each Controller/Validator run `show control connections-history` and `show orchestrator connections-history`; compare peers against the allow-list (Q1).
- [ ] Review SD-WAN Manager users, groups, API keys, templates and recent policy pushes; compare with change tickets.
- [ ] Search Manager and FMC web roots for unexpected `.jsp`/`.war` files and `conf.jsp`; compare against a clean image hash list.
- [ ] Run Q3 (or auditd equivalent) on Manager/FMC/ISE for Java-spawned shells.
- [ ] Review FMC audit log: logins, new users, policy deployments to FTD, particularly 2026-01-26 onward.
- [ ] Review ISE admin/API logs since 2026-06 for CVE-2026-76460 (new admins, API-created objects).
- [ ] Run Q4 and Q5; investigate any non-allow-listed flow from management IPs.
- [ ] Run Q6 on ASA/FTD; list crashes/reloads and correlate with VPN traffic.
- [ ] Look for Interlock precursors on Windows hosts reached from management IPs (WinRM `wsmprovhost.exe` children, new services, RMM tools); cross-check against ransomware hunts.
- [ ] Verify firmware versions against the fixed releases in Cisco advisories for each CVE listed.

**Close-out**
- [ ] Record per product: version/patch date, peers/users reviewed, files reviewed, verdict.
- [ ] On any finding, rotate all secrets stored or reachable via the manager (device credentials, RADIUS/TACACS secrets, AD join, certificates).
- [ ] Log outcome: Confirmed / No evidence / Data gap; pass detections to engineering.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Unknown control-connection peer | Planned new branch with ticket, public IP and system-IP match | Peer IP not in design, state up, no device in inventory |
| New Manager/FMC/ISE admin or API key | Matches ticket, created by known admin | Created from external IP, off-hours, soon after unusual web request |
| `.jsp` file in web root | Vendor-shipped, hash matches clean image | New file, odd name (`conf.jsp` outside vendor), mtime in exploit window |
| Java process spawning shell | Vendor upgrade/maintenance script | Outside maintenance, with network tools (curl/wget/nc) |
| Management IP → 445/3389/5985 | Never expected | Always escalate |
| ASA/FTD reload | Known firmware upgrade or HA failover | Repeated crashes with traffic spike from one source |

## 9. If confirmed (first response)
- Preserve evidence: image the manager VM/appliance, capture logs, `show` outputs, and web-root contents before any change.
- SD-WAN: remove the rogue peer/device from the authorised list and revoke its certificate, isolate the controller from the internet, rotate controller/vManage/NETCONF credentials, and re-push trusted configuration; engage Cisco TAC.
- FMC/ISE/Manager: rebuild from a known-good image rather than patching in place if a webshell or root compromise is confirmed; rotate all stored creds and API keys.
- Rotate credentials of every managed device the system held (FTD, edges), RADIUS/TACACS secrets and AD join accounts.
- Hunt the network for activity from management IPs (Q4/Q5); isolate any host that accepted WinRM/RDP from them.
- If Interlock is suspected, invoke ransomware response: check for exfil, protect backups and hypervisors, and look for encryption staging.
- Review pushed configuration to branches/FTDs for tampering (new tunnels, routes, access rules).

## 10. Detection engineering follow-up
- Rule: new SD-WAN control-connection peer not in the watchlist (alert on any peer IP outside the allow-list).
- Rule: Manager/FMC/ISE admin or API-key creation outside change windows.
- Rule: Java/web process spawning shell on manager hosts.
- Rule: management-plane IP initiating 445/3389/5985/22 to non-managed hosts.
- Rule: ASA/FTD reload within 10 min of high SSL-VPN connection volume.
- **Hardening:** remove internet exposure of Manager, Controller, FMC and ISE management interfaces (management VLAN, allow-list); patch within days of KEV; restrict peer connections to known IPs where the design allows; forward audit logs off-box; segment management systems from user networks; use per-device unique credentials; put WinRM/RDP behind jump hosts so management-plane IPs have no route to servers.

## 11. References
- https://blog.talosintelligence.com/uat-8616-sd-wan/
- https://blog.talosintelligence.com/sd-wan-ongoing-exploitation/
- https://media.defense.gov/2026/Feb/25/2003880301/-1/-1/0/CSA_Exploitation_of_SD-WAN_Appliances.PDF
- https://www.helpnetsecurity.com/2026/03/20/cisco-fmc-interlock-ransomware-cve-2026-20131/
- https://www.helpnetsecurity.com/2026/09/17/cisco-ise-vulnerability-exploited-cve-2026-76460/
- https://cyberscoop.com/cisco-ise-zero-day-cve-2026-76460/
- https://www.hkcert.org/security-bulletin/cisco-products-multiple-vulnerabilities_20260812
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
