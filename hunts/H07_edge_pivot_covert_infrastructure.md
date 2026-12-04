# H07 — Post-edge-compromise pivot and covert infrastructure (appliance pivots, SOHO/botnet VPN logins, tunnelers)

| Field | Value |
|---|---|
| Hunt ID | H07 |
| Category | Edge |
| Priority | **P1** |
| Intel basis | China-nexus covert networks of compromised SOHO routers/IoT (NCSC UK + Five Eyes and partners advisory 2026-04-23; NCSC follow-up 2026-10-08; Volt Typhoon KV botnet, Flax Typhoon/Integrity Tech named); PAN-OS CVE-2026-0300 exploitation by CL-STA-1132 (EarthWorm, ReverseSocks5, AD enumeration with credentials taken from the firewall, log destruction); Ivanti Connect Secure chain by UTA0576 (CVE-2026-104935 etc.: hunted AD/LDAP data and local admin passwords, tampered logs/ICT); Cisco FMC/SD-WAN post-compromise (UAT-8616, Interlock); Mandiant ransomware IR 2025 (cloudflared 8%, SystemBC ~6%, chisel, rpivot, revsocks; VPN brute force; stolen creds ~21%); UNC2814/GRIDTIDE SoftEther VPN Bridge; Gentlemen: ~969 brute-forced FortiGate VPN creds. Refs: `research/03 §1.2, §1.3, §2.1`, `research/02 §2, §3, §4, §5` |
| Intel confidence | High for GTIG ransomware TTP statistics and PAN-OS/Ivanti specifics (vendor-sourced via secondary); Medium for the covert-networks advisories (search summaries, primary PDFs not read); Low for some Gentlemen figures (single-source) |
| Preconditions | Any internet-facing VPN/firewall/management appliance (PAN-OS, Fortinet, Ivanti, Cisco, Citrix, SonicWall) that can reach internal LDAP/SMB/RDP; Entra ID or VPN logs with source IP and ASN. Applies to almost every enterprise |
| Time window | 90 days for network pivots; 180 days for VPN/sign-in geography; since 2026-01-01 for tunneler persistence |

## 1. Hypothesis
An adversary who has compromised one of our edge appliances, or who holds valid VPN credentials, is using the appliance or a VPN session to reach internal systems and is hiding behind residential/SOHO proxy IPs and tunnelers. This would be visible as an appliance management/internal IP originating LDAP/SMB/RDP/WinRM traffic it never normally makes, service accounts authenticating from appliance addresses, VPN or cloud sign-ins from consumer-ISP or compromised-router addresses, and tunneler binaries (cloudflared, chisel, SystemBC, revsocks, EarthWorm, SoftEther) on servers.

## 2. Threat intel summary
- **Covert networks (2026-04-23, follow-up 2026-10-08):** NCSC UK with Five Eyes and others (10 countries) warn that China-nexus actors (Volt Typhoon KV botnet, Flax Typhoon/Integrity Tech) route operations through compromised SOHO routers and IoT devices, so the source IP of an intrusion is a residential or small-business address in the victim's own country. Guidance: baseline edge-device traffic; investigate logins from residential/SOHO IPs (primary PDF `ic3.gov CSA/2026/260423.pdf` was not read).
- **PAN-OS CVE-2026-0300 (CL-STA-1132, Unit 42):** unauthenticated root RCE; dropped EarthWorm and ReverseSocks5, enumerated AD with credentials taken from the firewall, and systematically destroyed logs. Exposure was limited to portals exposed to the internet.
- **Ivanti Connect Secure (UTA0576, Volexity):** commands run in memory, log tampering made the Integrity Checker look clean; the actor hunted corporate credentials, AD/LDAP data and local admin passwords. Detection hint: mismatch between the requested URL and the `X-DSCGI-PATH` header.
- **Other edge post-compromise (research/02):** Cisco FMC (Interlock) recon of managed FTD devices, topology and VLANs; Cisco SD-WAN (UAT-8616) added rogue peers; Fortinet CVE-2026-24858 actors created local admin accounts.
- **Ransomware IR (GTIG, 2026-03-16):** exploitation ~1/3 of initial access (VPN/firewall); stolen credentials ~21%; VPN brute force; tunnelers cloudflared (~8%), SystemBC (~6%), chisel, rpivot, revsocks; RDP in ~85% of intrusions; tunneler persistence via `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system`.
- **UNC2814/GRIDTIDE (GTIG 2026-02-26):** used SoftEther VPN Bridge and a disguised `/var/tmp/xapt` binary on Linux hosts.
- **The Gentlemen (Check Point):** ~969 brute-forced FortiGate VPN credentials plus ~14,700 pre-exploited FortiGate devices (CVE-2024-55591) stockpiled.
- No IPs or domains for these tunnelers are given in the research; the hunt is behavioural.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application / T1110 Brute Force / T1078 Valid Accounts | Exploit an edge appliance, or brute-force/credential-stuff the VPN |
| 2 | Defense Evasion | T1090.003 Multi-hop Proxy, T1584.008 Network Devices (compromised infra) | Connect from SOHO routers/residential proxies in our own country to avoid geo-blocks |
| 3 | Credential Access | T1552.001/T1555 Credentials in Files / Password Stores | Extract LDAP bind, RADIUS and admin credentials from the appliance config |
| 4 | Discovery | T1087.002 Domain Account, T1018 Remote System Discovery | LDAP queries and SMB/RDP probes with the stolen service account, sourced from the appliance IP |
| 5 | Lateral Movement | T1021.001 RDP, T1021.002 SMB, T1021.006 WinRM, T1570 Lateral Tool Transfer | Move to servers from the appliance or VPN pool; WinRM for INTERLOCK-style activity |
| 6 | Command and Control | T1572 Protocol Tunneling, T1090.001 Internal Proxy, T1219 Remote Access Software | cloudflared, chisel, SystemBC, revsocks, EarthWorm, SoftEther, RMM |
| 7 | Persistence | T1053.005 Scheduled Task, T1547.001 Run Keys | Tunneler scheduled tasks (`/MO 720`) and Run keys |
| 8 | Defense Evasion | T1070.001/.004 Clear Logs / File Deletion | Wipe appliance and Windows logs |
| 9 | Exfiltration | T1048 / T1567.002 | Egress through the tunnel or to cloud storage |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| VPN / firewall logs | `CommonSecurityLog`, `Syslog`, vendor syslog in Splunk | 1, 2 |
| Appliance flow logs / NetFlow | Firewall traffic log, `DeviceNetworkEvents` (internal) | 4, 5 |
| Windows Security | `SecurityEvent` 4624/4625/4648/4768/4769/4776/4662, `IdentityLogonEvents` | 3–5 |
| Entra | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 2 |
| Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, Sysmon 1/3/11/12/13/22 | 6, 7 |
| DNS / proxy | DNS logs, web proxy, `DeviceNetworkEvents` | 6 |
| Asset list | CMDB: appliance management IPs, VPN pools, service-account owners | all |

## 5. What to look for (detailed)
**Appliance as a source of internal traffic (Step 4–5)**
- Build a set `ApplianceIPs` = firewall/VPN/management/inside interface IPs and VPN pool CIDRs. Look for these as the *source* of: 389/636/3268/3269 (LDAP, GC), 445, 3389, 5985/5986, 135, 88, 22 to many internal hosts. Appliances normally contact only RADIUS/LDAP auth servers, syslog, NTP, update servers.
- Windows: 4624 logon type 3 or 10 with `IpAddress` equal to an appliance address; 4625 bursts from the same; 4768/4769 with `IpAddress` of an appliance; 4776 NTLM from the appliance.
- LDAP bind accounts: appliance LDAP service account authenticating from any host other than the appliance, or interactive logon (type 2/10) for it. LDAP enumeration volume: `IdentityDirectoryEvents` or DC 1644 (expensive/inefficient searches) from the appliance.
- Accounts: `svc_vpn`, `svc_ldap`, `radius`, backup/monitoring service accounts used from VPN pool IPs, workstations or at odd hours.

**VPN logins from residential / SOHO / botnet IPs (Step 2)**
- Source IP ASNs of consumer ISPs (cable/DSL/fibre) for users who normally log in from corporate or managed-device paths; same IP used by several accounts; user logging in from a residential ISP in a city where they have never been.
- Many unique source IPs per account over days (rotating proxy), each used once or twice, all in the user's own country (the covert-network signature that defeats geo-blocking).
- IPs that appear in the user's SigninLogs at the same time as the VPN login but from a different ASN (token replay vs VPN session). Compare VPN source IPs with the corporate EDR's recorded public IP for that user's laptop.
- Brute force: >10 failed logins per source IP per 10 min, or one password against many usernames; many failures then a success. Include accounts that are locked out repeatedly.
- No ASN reputation list is provided in the research; use the ISP type from your IP-intel provider and look at consumer ASN plus non-managed device.

**Tunnelers (Step 6–7)**
- `cloudflared.exe` / `cloudflared` with `tunnel run`, `--token`, `tunnel --url`; outbound to `*.trycloudflare.com` or Cloudflare edge on 7844 (QUIC/HTTP2) from servers.
- `chisel` (`chisel.exe client ... R:socks`, `server --reverse`), `rpivot`, `revsocks` (`revsocks -connect`, `-socks`), EarthWorm (`ew.exe -s rcsocks`, `-s rssocks`, `ew_for_win`), ReverseSocks5, `SystemBC` (SOCKS5 proxy, often a renamed .exe/DLL, Linux build `SYSTEMBC.LINUX`), `plink.exe`/OpenSSH `-R`/`-D` reverse tunnels (Gunra used OpenSSH tunnels).
- SoftEther VPN Bridge: `vpnbridge.exe`, `vpnserver.exe`, `vpncmd.exe`, service names `SEVPNBRIDGE`/`SEVPNSERVER`, default listener ports 443, 992 and 5555; on Linux `/var/tmp/xapt` (GRIDTIDE), systemd units with `nohup`.
- Persistence: `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "...rundll32.exe C:\windows\system32\config\red.dll Test" /ru system` (GTIG verbatim); scheduled tasks mimicking `\Microsoft\Update`; renamed binaries ("rsync", "filerw"); Run keys.
- Servers with no business reason to have outbound SOCKS or long-lived connections to a single external IP on high ports, beaconing at fixed intervals.
- Network devices: hosts that are not normally clients making DNS lookups for `trycloudflare.com`, `ngrok`, `pagekite`, `serveo`.

**Log destruction (Step 8)**
- `wevtutil cl` (Security/System), Security 1102, System 104; on appliances, sudden gaps in syslog, log files truncated, config/log rotation outside schedule.

## 6. Hunt queries
**Q1 — Appliance/VPN-pool IPs originating internal directory and admin protocols (KQL, Defender XDR)**
```kql
let applianceIPs = dynamic(["10.0.0.1","10.0.0.2"]); // firewall inside IPs, SMA/VPN mgmt IPs
let vpnPools = dynamic(["10.99.0.0/24"]);          // VPN client pools
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemotePort in (389,636,3268,3269,445,3389,5985,5986,135,22,88)
| where LocalIP in (applianceIPs) or ipv4_is_in_any_range(LocalIP, vpnPools)
| summarize Hosts=dcount(DeviceName), Ports=make_set(RemotePort), First=min(Timestamp), Last=max(Timestamp), Events=count() by LocalIP
| order by Hosts desc
```
How to read it: a firewall/appliance address that appears at all is unusual; a pool address touching >25 hosts is scanning. Because appliances are not agents, `DeviceNetworkEvents` shows these as inbound `RemoteIP`; if so, flip the filter to `RemoteIP` and count by `DeviceName`. If you lack endpoint coverage, use firewall flow logs.

**Q2 — Windows logons and Kerberos from appliance addresses, and service accounts from unexpected hosts (KQL, Sentinel)**
```kql
let applianceIPs = dynamic(["10.0.0.1","10.0.0.2"]);
let svcAccts = dynamic(["svc_vpn","svc_ldap","svc_radius"]); // appliance bind / VPN service accounts
SecurityEvent
| where TimeGenerated > ago(90d)
| where EventID in (4624,4625,4648,4768,4769,4776)
| where IpAddress in (applianceIPs) or (TargetUserName in~ (svcAccts) and LogonType in (2,3,10) and IpAddress !in (applianceIPs))
| summarize Count=count(), Hosts=dcount(Computer), Types=make_set(LogonType), Events=make_set(EventID) by TargetUserName, IpAddress
| order by Count desc
```
How to read it: LDAP bind accounts logging on interactively, or anything authenticating from an appliance IP other than its configured RADIUS/LDAP lookups, is a pivot or credential theft. The second branch catches the stolen credential used from a different host.

**Q3 — VPN logins from consumer ISPs and rotating IPs (KQL, Sentinel CEF + SigninLogs)**
```kql
let vpn = CommonSecurityLog
| where TimeGenerated > ago(180d)
| where Message has_any ("SSL-VPN","GlobalProtect","Connect Secure","AnyConnect","FortiGate","vpn") and Message has_any ("login","auth","portal-auth","connected")
| extend User = coalesce(DestinationUserName, SourceUserName)
| project TimeGenerated, User, SourceIP;
vpn
| summarize IPs=dcount(SourceIP), IPList=make_set(SourceIP, 30), Logins=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by User
| where IPs >= 8
| order by IPs desc
```
How to read it: a user with 8+ distinct source IPs in 180 days who is a desk worker is suspect (rotating residential proxies). Enrich each IP for ISP type and compare with the user's usual home IP. Next, check whether the logins come from non-managed devices and whether the same IPs appear for several users.

**Q4 — VPN brute force and spray (Splunk SPL)**
```spl
index=vpn (action=failure OR "login failed" OR "authentication failed")
| bin _time span=10m
| stats count as fails dc(user) as users values(user) as userlist by src _time
| where fails>=10 OR users>=5
| join type=left src [ search index=vpn (action=success OR "login success") | stats count as oks by src ]
| fillnull value=0 oks
| sort - fails
```
How to read it: `users>=5` from one IP is spraying; `fails>=10` against one user is brute force; a non-zero `oks` means the attack succeeded. Adjust field names (`src`, `user`, `action`) to the vendor's add-on.

**Q5 — Tunneler and tunnel-persistence hunt (KQL, Defender XDR)**
```kql
union
( DeviceProcessEvents | where Timestamp > ago(120d)
  | where FileName in~ ("cloudflared.exe","chisel.exe","revsocks.exe","ew.exe","ew_for_win.exe","rssocks.exe","vpnbridge.exe","vpnserver.exe","vpncmd.exe","plink.exe","systembc.exe","rpivot.exe")
     or ProcessCommandLine has_any ("tunnel run","trycloudflare","--token ","socks5","R:socks","rcsocks","rssocks","-connect ","--reverse","vpncmd")
     or (ProcessCommandLine has "schtasks" and ProcessCommandLine has "/MO 720")
     or ProcessCommandLine has "rundll32.exe C:\\windows\\system32\\config\\red.dll"
  | project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, Kind="proc" ),
( DeviceNetworkEvents | where Timestamp > ago(120d)
  | where RemoteUrl has_any ("trycloudflare.com","ngrok","pagekite","serveo")
  | project Timestamp, DeviceName, AccountName=InitiatingProcessAccountName, FileName=InitiatingProcessFileName, ProcessCommandLine=InitiatingProcessCommandLine, InitiatingProcessFileName=RemoteUrl, Kind="net" )
| order by Timestamp desc
```
How to read it: servers are the priority. Cloudflared on a server is acceptable only if the team uses Cloudflare Tunnel (check the approved list). `schtasks ... /MO 720` and `red.dll` are verbatim GTIG artefacts; any hit is high confidence. Rename-evasion: also run by hash/original file name via `ProcessVersionInfoOriginalFileName`.

**Q6 — Beaconing from servers to one external IP (KQL, Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| where DeviceName has_any ("srv","dc","sql","file") or DeviceName in ((DeviceInfo | where OSPlatform has "Server" | distinct DeviceName))
| summarize Conns=count(), Days=dcount(bin(Timestamp,1d)), Gap=stdev(datetime_diff('second', Timestamp, prev(Timestamp))) by DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
| where Conns > 200 and Days >= 5
| order by Conns desc
```
How to read it: low `Gap` (regular timing) to one public IP on an odd port from `rundll32.exe`, `svchost.exe` out of context, or an unsigned binary. Note: `prev()` needs a serialised, sorted input; add `| sort by DeviceName, RemoteIP, Timestamp asc` before the summarise if the engine complains. Treat results as leads only.

## 7. Checklist
**Scoping**
- [ ] List all edge/management appliances, their inside IPs and VPN pools; record into the `applianceIPs`/`vpnPools` variables.
- [ ] Identify service accounts bound to appliances (LDAP bind, RADIUS, SNMP, backup) and their owners.
- [ ] Confirm which appliance logs reach the SIEM (VPN auth, admin, traffic) and retention ≥ 90 days; list the ones that do not.
- [ ] Get the approved list for cloudflared, SSH tunnels, RMM and any VPN-bridge software.
- [ ] Choose an IP-intel source that provides ISP type/ASN (residential vs hosting).

**Execution**
- [ ] Run Q1 and Q2; investigate every appliance IP that originates internal LDAP/SMB/RDP/WinRM.
- [ ] Review service-account logons for use outside their appliance (Q2 branch 2).
- [ ] Run Q3 and Q4; enrich all VPN source IPs by ASN type; list users with ≥ 8 source IPs.
- [ ] Compare VPN source IP with the EDR-recorded public IP of the user's managed device.
- [ ] Run Q5 for tunnelers and tunnel-persistence tasks across all endpoints and servers.
- [ ] Run Q6 on servers; review each long-lived outbound connection.
- [ ] For Linux servers: search for `/var/tmp/xapt`, systemd units with `nohup`, SSH `-R`/`-D` processes, SoftEther services.
- [ ] Check for log clearing (Security 1102, System 104) and gaps in appliance syslog around suspicious sessions.
- [ ] For each appliance, run the vendor integrity check and apply the vendor-specific hunt (e.g. H06 for SonicWall) (do not trust the self-check alone for Ivanti; the actor tampered with it).

**Close-out**
- [ ] Record: pivoting appliance IPs, accounts used, hosts reached, tunnelers found, first and last activity.
- [ ] Hand confirmed indicators (not provided by the research, so created from your own findings) to detection engineering.
- [ ] Log outcome: Confirmed compromise / No evidence / Data gap (list unlogged appliances).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Appliance IP originates LDAP/RADIUS traffic | Only to the configured auth servers on 389/636/1812 | Appears on 445/3389/5985, many hosts, or at off-hours |
| Service account logon from new host | Documented job/host change | Interactive or RDP logon; from VPN pool or workstation |
| VPN login from a consumer ISP | User working from home on a managed device, consistent history | New ISP/country for user, non-managed device, followed by internal discovery |
| Many VPN source IPs for one user | Mobile user switching networks, stable device ID | Each IP used once or twice, all hosting/residential proxy, device ID absent |
| cloudflared on a host | IT-approved tunnel with known tunnel ID | On a server with no approval, run as SYSTEM task, created after a VPN login |
| Long-lived outbound to one IP | Known SaaS/backup agent | Odd port, unsigned/renamed binary, fixed interval |

## 9. If confirmed (first response)
- Isolate the appliance (capture memory/disk or VM snapshot first), then rebuild from known-good firmware; rotate every secret stored on it.
- Block the attacker source IPs at the edge, but expect the actor to move to new residential proxies; rely on account and host containment instead.
- Disable and reset implicated VPN users and all accounts that logged on from the appliance or pool; reset service-account passwords, including LDAP bind.
- Remove tunneler binaries, scheduled tasks and Run keys; rebuild affected servers.
- Reset `krbtgt` twice if domain admin credentials were exposed.
- Review egress logs for exfiltration and for the tunnel destination.
- Preserve logs before they rotate; check whether the actor cleared them.

## 10. Detection engineering follow-up
- Analytic: appliance/VPN-pool IP as source of 445/3389/5985/389 beyond an allow-list (Q1).
- Analytic: service accounts authenticating from non-allowed hosts or interactively (Q2).
- Analytic: tunneler process names, `trycloudflare.com` DNS, `/MO 720` scheduled tasks (Q5).
- Analytic: VPN source-IP churn per user and spray detection (Q3/Q4).
- Hardening: segment VPN pool and appliance management plane (deny-by-default to internal); require device-certificate or compliant-device checks on VPN; phishing-resistant MFA; restrict outbound from servers; block Cloudflare tunnel and dynamic-DNS categories; forward appliance logs off-box in real time; baseline edge-device traffic as the covert-networks advisory recommends.

## 11. References
- https://www.ic3.gov/CSA/2026/260423.pdf
- https://www.ncsc.gov.uk/news/ncsc-and-partners-issue-advice-to-counter-china-linked-campaign-targeting-thousands-of-devices
- https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/defending-against-china-nexus-covert-networks-of-compromised-devices
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://unit42.paloaltonetworks.com/captive-portal-zero-day/
- https://securityaffairs.com/191831/hacking/nation-state-actors-exploit-palo-alto-pan-os-zero-day-for-weeks.html
- https://www.securityweek.com/ivanti-zero-day-chain-gave-attackers-root-access-to-fully-patched-vpn/
- https://securityaffairs.com/188521/apt/google-gtig-disrupted-china-linked-apt-unc2814-halting-attacks-on-53-orgs-in-42-countries.html
- https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/
