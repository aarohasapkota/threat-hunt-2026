# H15 — NTLM hash leakage and relay (Outlook CVE-2026-124194, coercion, relay to AD CS/LDAP/SMB)

| Field | Value |
|---|---|
| Hunt ID | H15 |
| Category | Endpoint / Identity |
| Priority | **P2** |
| Intel basis | Outlook CVE-2026-124194 (Nov 2026 Patch Tuesday 2026-11-10, exploited, CVSS 6.5, CISA KEV; NTLMv2 hash disclosure to an attacker-controlled location through a malicious Office file; hash can be relayed or cracked offline; no actor named); APT28 HOOKEDGE PowerShell loopback listener to coerce NTLM (Symantec via THN 2026-10-20); Kerberos relay via DNS CNAME CVE-2026-20929 (Jan 2026) to AD CS web enrollment; Kerberos RC4/NTLM hardening CVE-2026-20833; Windows LDAP RCE CVE-2026-119958 (Nov, critical). Refs: `research/01 Nov`, `research/03 §2.2`, `research/05 §1.2–1.3` |
| Intel confidence | High that CVE-2026-124194 is exploited (KEV); Medium for HOOKEDGE coercion detail; Medium for CVE-2026-20929 (CrowdStrike page read; event IDs are generic hunting tradecraft, not from the source) |
| Preconditions | Windows AD with NTLM not fully disabled (NTLM auditing available); Outlook/M365 Apps clients; outbound SMB (445) or WebDAV (80/443 via WebClient) not blocked at the perimeter; AD CS web enrollment or LDAP without signing/channel binding raise relay risk. |
| Time window | Since 2026-01-01 for relay/coercion; since 2026-09-01 for Outlook leak (CVE-2026-124194 exploitation start date not in research) |

## 1. Hypothesis
An adversary has caused users' machines to send NTLMv2 authentication to attacker-controlled servers (through a malicious Office file exploiting CVE-2026-124194, a UNC/WebDAV link, or a script-driven coercion such as the APT28 HOOKEDGE listener) and is relaying or cracking those hashes to authenticate to LDAP, SMB or AD CS as the victim. This would be visible as outbound SMB/WebDAV connections to internet hosts, NTLM logons from sources that do not match the account's usual workstation, and certificate or LDAP changes made by machine/user accounts from the wrong host.

## 2. Threat intel summary
- **CVE-2026-124194** (Outlook, M365 Apps and Office LTSC 2021/2024): spoofing flaw that discloses the **NTLMv2 hash** to an attacker-controlled location when the user opens a malicious Office file. CVSS 6.5, **exploited**, in KEV. Microsoft: the hash "can be relayed or cracked offline". Credited to an Anthropic researcher using Claude. No actor named.
- **APT28 HOOKEDGE campaign** (Symantec, THN 2026-10-20): credential theft includes "pushing SSH key and SSH tunnel" and a **PowerShell loopback listener to coerce NTLM authentication**; `ld.exe` dropped via `curl` over SSH. Targets: law enforcement, naval shipbuilder, aircraft-engine maker in NATO states.
- **Kerberos relay via DNS CNAME, CVE-2026-20929** (patched Jan 2026; CrowdStrike): attacker answers DNS with a CNAME to the CA host plus an A record to attacker IP; victim requests `HTTP/<CA>` service ticket and attacker relays it to AD CS web enrollment (ESC8-style) to obtain a certificate. Works with NTLM disabled. A related HTTP Kerberos relay with multicast poisoning to AD CS (~Aug 2026) is unverified.
- **NTLM/Kerberos hardening (CVE-2026-20833):** DC default moves to AES-SHA1, RC4 blocked in phases, NTLM reduction and IAKerb planned H2 2026. This will break legacy dependencies and is useful for baselining NTLM use.
- **Windows LDAP RCE CVE-2026-119958** (CVSS 9.8, unauthenticated, Nov 2026) is a DC risk; exploitation not stated.
- Gap: no 2026 AD CS ESC-specific advisory found; no attacker infrastructure IOCs for CVE-2026-124194.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.001 Spearphishing Attachment / T1566.002 Link | Send a DOCX/XLSX or link that references a remote UNC/WebDAV resource (`\\attacker\share`, `http://attacker@80/...`) |
| 2 | Credential Access | T1187 Forced Authentication | Outlook/Office (CVE-2026-124194) or Explorer connects to attacker server and sends NTLMv2; or a PowerShell loopback listener coerces auth locally (HOOKEDGE) |
| 3 | Credential Access | T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay, T1557 Adversary-in-the-Middle | Attacker responds with its own server or relays to LDAP/SMB/AD CS HTTP endpoints |
| 4 | Credential Access | T1110.002 Password Cracking | Crack captured NTLMv2 offline, then log in with the plaintext |
| 5 | Credential Access / Persistence | T1649 Steal or Forge Authentication Certificates | Relay to AD CS web enrollment to get a certificate for the victim or a machine account |
| 6 | Defense Evasion / Priv Esc | T1078.002 Domain Accounts | Authenticate as the victim over SMB/LDAP/WinRM from an attacker host |
| 7 | Persistence | T1098 Account Manipulation / T1556 | Set RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`), add shadow credentials, change group membership via relayed LDAP |
| 8 | Lateral Movement | T1021.002 SMB/Windows Admin Shares | Move to servers with relayed or cracked credentials |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint network + file | `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceProcessEvents` | 1–2 |
| Perimeter firewall / proxy / DNS | firewall egress logs, `DnsEvents`, `CommonSecurityLog` | 2 |
| Domain controller security logs | `SecurityEvent` 4624, 4625, 4648, 4768, 4769, 4776, 5136, 4662, 4742 | 3–8 |
| NTLM audit logs | `Microsoft-Windows-NTLM/Operational` event 8001, 8002, 8004 | 2–6 |
| AD CS CA logs | `SecurityEvent` 4886, 4887, 4768 (PKINIT); IIS logs of `/certsrv` | 5 |
| Identity | `IdentityLogonEvents`, `IdentityDirectoryEvents` (Defender for Identity) | 3–8 |
| Email | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo` | 1 |

## 5. What to look for (detailed)
**Step 2 — outbound NTLM-bearing connections to the internet**
- `DeviceNetworkEvents` where `RemotePort in (445, 139)` and `RemoteIPType == "Public"` from workstations: a user machine should never SMB to the internet. Initiating processes `OUTLOOK.EXE`, `WINWORD.EXE`, `EXCEL.EXE`, `explorer.exe`, `System` (PID 4) are the classic ones for hash leaks.
- WebDAV: `svchost.exe` (WebClient service) connecting to external hosts on 80/443/8080 with `DavWWWRoot` in the URL, or Office opening `\\host@SSL\DavWWWRoot\...` / `http://host@80/...` paths; `RemoteUrl` containing `DavWWWRoot`. WebClient enabled on workstations makes the fallback possible when 445 is blocked.
- Office documents with external `Target="file://..."`, `\\...`, or `http://...` in `.rels` relationships and `oleObject` links; Outlook messages with `\\host\share\img.png` in HTML body or calendar invites, meeting `LOCATION` fields.
- Firewall hits on first connection from a user host to a new IP:445 shortly after an email open or document open (correlation: ≤ 60 s after `OUTLOOK.EXE`/`WINWORD.EXE` start or a file write in the Outlook cache).
- DNS queries for external names followed by 445 connection to the resolved address.

**Step 2 — local coercion (HOOKEDGE)**
- PowerShell command lines using `System.Net.HttpListener`, `[System.Net.Sockets.TcpListener]`, `Start-Job` with listener, `127.0.0.1`/`localhost` and `Invoke-WebRequest -UseDefaultCredentials` / `Net.CredentialCache::DefaultNetworkCredentials`, or `net use \\127.0.0.1\...`. The listener returns `WWW-Authenticate: NTLM` so a local request leaks or relays the user's NTLM; this is how HOOKEDGE coerced auth (exact script not in research).
- `msedge.exe`/`ld.exe`/PowerShell connecting to `localhost` on high ports shortly after document open.
- Sysmon 3 (loopback) or `DeviceNetworkEvents` with `RemoteIP == "127.0.0.1"` and `LocalPort` in unusual high range from `powershell.exe`.

**Step 3–5 — relay evidence on DCs and CA**
- 4624 logon type 3 with `AuthenticationPackageName = NTLM` and `LmPackageName = NTLM V2`, where `IpAddress` is a host that does not match the `WorkstationName`/account's known machine, or `WorkstationName` is empty/random. Same account logging on from two hosts in seconds.
- 4624 for **machine accounts** (`<HOST>$`) over NTLM from an IP that does not belong to that host (coercion relay signature; PetitPotam/PrinterBug style).
- 4776 (NTLM validation) volume per source; 4625 bursts after leak (password spray using cracked or related passwords).
- `NTLM Operational` log 8004 on DCs listing NTLM usage by client/target; use to find sources and baseline legitimate NTLM.
- LDAP relay: 5136 (directory service object modified) by a user/machine account for `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink` (shadow credentials), `member` of privileged groups, or `ms-DS-MachineAccountQuota` use creating computer accounts (4741) when initiated from an unexpected IP.
- 4662 on directory objects with property GUID for replication rights, or Defender for Identity alerts "Suspicious additions to sensitive groups" and "LDAP reconnaissance".
- AD CS: 4886 (request received) and 4887 (issued) where the requester account does not match the originating IP/host, and IIS `/certsrv/certfnsh.asp` POSTs from workstations; certificate template `User` or `Machine` requested over HTTP (ESC8). Following 4768 with PKINIT (certificate pre-auth; `CertIssuerName`, `PreAuthType=16`) from a new host.
- CVE-2026-20929 variant: 4769 service tickets for `HTTP/<CA host>` from clients that never use the CA web interface; DNS server logs / Sysmon 22 with a CNAME answer pointing to CA/DC hosts, dynamic DNS record creation by unexpected users.

**Step 4 — cracking aftermath**
- Successful logon of the user from a new host (VPN/hosting IP) soon after a hash-leak event; password-based sign-ins to Entra or VPN from new geography after the leak window.
- Workstation passwords weaker than policy: check for accounts that still have password sign-ins within days of leakage.

## 6. Hunt queries
**Q1 — workstations connecting to public SMB/WebDAV (KQL / Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(180d)
| where (RemotePort in (445, 139) and RemoteIPType == "Public")
   or (RemoteUrl has "DavWWWRoot" or RemoteUrl has "@SSL" or RemoteUrl matches regex @"@\d{2,5}")
   or (RemotePort in (80,443,8080) and InitiatingProcessFileName =~ "svchost.exe" and InitiatingProcessCommandLine has "WebClient")
| where ActionType in ("ConnectionSuccess","ConnectionAttempt","ConnectionFailed")
| summarize Attempts=count(), First=min(Timestamp), Last=max(Timestamp), Procs=make_set(InitiatingProcessFileName,10) by DeviceName, RemoteIP, RemotePort, RemoteUrl
| order by First asc
```
How to read: any public IP on 445/139 from a client is a leak candidate even if the firewall blocked it (ConnectionFailed still means the hash was offered if the SMB negotiation began; check the egress firewall). Group by RemoteIP: one attacker IP hit by many hosts indicates a campaign.

**Q2 — Outlook/Office to external SMB/WebDAV within a minute of opening a file (KQL)**
```kql
let office = DeviceProcessEvents | where Timestamp > ago(180d) and FileName in~ ("OUTLOOK.EXE","WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE")
 | project DeviceName, OfficeStart=Timestamp, OfficeProc=FileName;
DeviceNetworkEvents
| where Timestamp > ago(180d) and RemoteIPType == "Public" and (RemotePort in (445,139) or RemoteUrl has "DavWWWRoot")
| where InitiatingProcessFileName in~ ("OUTLOOK.EXE","WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE","System","explorer.exe","svchost.exe")
| join kind=inner office on DeviceName
| where Timestamp between (OfficeStart .. OfficeStart + 10m)
| project Timestamp, DeviceName, OfficeProc, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
```
How to read: matches the CVE-2026-124194 pattern (user opens a malicious Office file → client sends NTLM to an attacker host). Retrieve the document through `DeviceFileEvents` or the user's mailbox and examine external relationships.

**Q3 — PowerShell loopback listener / local NTLM coercion (HOOKEDGE) (KQL)**
```kql
DeviceProcessEvents
| where Timestamp > ago(330d)
| where FileName in~ ("powershell.exe","pwsh.exe") or InitiatingProcessFileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has_any ("HttpListener","TcpListener","DefaultNetworkCredentials","UseDefaultCredentials","NetworkCredential")
   and ProcessCommandLine has_any ("127.0.0.1","localhost","http://+:","http://*:")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```
How to read: administrators rarely start local HTTP listeners that request NTLM authentication. Look at the parent (`WINWORD.EXE`, `cmd.exe` running a `.bat`) and correlate with H14 hits (HOOKEDGE).

**Q4 — NTLM network logons where source IP does not match the workstation / machine accounts from foreign IPs (Sentinel SecurityEvent)**
```kql
SecurityEvent
| where TimeGenerated > ago(60d) and EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| where TargetUserName !endswith "$" and TargetUserName !in ("ANONYMOUS LOGON") 
| extend Src = IpAddress, Wks = toupper(WorkstationName)
| summarize Hosts=dcount(Computer), Srcs=dcount(Src), SrcList=make_set(Src,10), First=min(TimeGenerated) by TargetUserName, bin(TimeGenerated,10m)
| where Srcs >= 3 or Hosts >= 5
| order by First desc
```
How to read: users authenticating via NTLM to many hosts from several IPs in minutes is relay/spray behaviour. Next filter: replace `TargetUserName !endswith "$"` with `endswith "$"` and compare `IpAddress` to the machine's known IP (join `DeviceNetworkInfo` or the DHCP/CMDB) to find machine-account relays.

**Q5 — directory changes typical of relay-to-LDAP (Sentinel SecurityEvent 5136 / 4741)**
```kql
SecurityEvent
| where TimeGenerated > ago(180d)
| where (EventID == 5136 and AttributeLDAPDisplayName in ("msDS-AllowedToActOnBehalfOfOtherIdentity","msDS-KeyCredentialLink","member","servicePrincipalName","msDS-AllowedToDelegateTo","userAccountControl"))
   or EventID == 4741
| project TimeGenerated, Computer, EventID, SubjectUserName, SubjectLogonId, ObjectDN, AttributeLDAPDisplayName, AttributeValue, TargetUserName
| order by TimeGenerated desc
```
How to read: RBCD, shadow credentials or new machine accounts created by an ordinary user or machine account (not a provisioning service) point to LDAP relay. Match `SubjectLogonId` to the originating 4624 and its source IP.

**Q6 — AD CS: certificate requests where requester and source do not match, and web enrollment POSTs (KQL / IIS)**
```kql
union
(SecurityEvent | where TimeGenerated > ago(180d) and EventID in (4886,4887)
 | project TimeGenerated, Computer, EventID, Requester, CertificateTemplate=tostring(parse_xml(EventData).EventData.Data[2]) , RequestId=tostring(parse_xml(EventData).EventData.Data[0])),
(W3CIISLog | where TimeGenerated > ago(180d) and csUriStem has "/certsrv" and csMethod == "POST"
 | project TimeGenerated, Computer, cIP, csUriStem, csUserName, scStatus)
| order by TimeGenerated desc
```
How to read: field names differ between CA log providers; adapt. Workstations or non-admin IPs POSTing to `/certsrv/certfnsh.asp`, particularly with template `User`/`Machine`, signal ESC8-style relay. A machine account requesting a certificate for another identity is a finding.

**Q7 — Splunk: DC NTLM logons from IPs outside the account's normal set**
```spl
index=wineventlog EventCode=4624 Logon_Type=3 Authentication_Package=NTLM Account_Name!="*$" Account_Name!="ANONYMOUS LOGON"
| stats dc(Source_Network_Address) as srcs values(Source_Network_Address) as src_ips values(Workstation_Name) as wks count by Account_Name, host
| where srcs>=3
| sort - srcs
```
How to read: several distinct source IPs per account on one server indicates relays or credential spraying. Compare `Workstation_Name` with `Source_Network_Address` using the DHCP/CMDB table.

## 7. Checklist
**Scoping**
- [ ] Confirm whether Outlook/Office clients are patched for CVE-2026-124194 (November 2026 or later update) and list unpatched builds.
- [ ] Confirm whether outbound 445/139 is blocked at the perimeter and whether the WebClient service is enabled on workstations.
- [ ] Confirm NTLM auditing (`Network security: Restrict NTLM: Audit...`) is on and the NTLM Operational log is collected from DCs.
- [ ] Determine LDAP signing / channel binding, SMB signing, and AD CS web enrollment (EPA/HTTPS) status; list CA hosts.
- [ ] Verify data: firewall egress logs ≥ 180 days; 4624/5136/4886/4887 on DCs and CAs; `DeviceNetworkEvents`.

**Execution**
- [ ] Run Q1 and Q2; list all public SMB/WebDAV destinations and the affected users.
- [ ] For each destination, check threat intelligence and identify whether the destination hosts an attacker server; search email for lures that reference that host.
- [ ] Run Q3 for HOOKEDGE-style loopback listeners and pivot to H14 queries on hits.
- [ ] Run Q4/Q7 to find NTLM fan-out and machine-account relays.
- [ ] Run Q5 for RBCD/shadow-credential/new-machine-account changes; review privileged group changes.
- [ ] Run Q6; compare certificate requests with their source IPs; review issued certificates for privileged identities.
- [ ] Review `DeviceNetworkEvents` for NTLM-capable web calls to external IPs from `svchost.exe` (WebClient).
- [ ] For each leaked user, check sign-ins from new locations over the following 30 days (Entra `SigninLogs`) and VPN logs.
- [ ] Review DNS server logs for CNAME-to-CA/DC answers and unauthorised dynamic registrations (CVE-2026-20929 pattern).

**Close-out**
- [ ] Record leaked accounts, destinations, relay targets and any certificates issued.
- [ ] Hand IOCs (destination IPs, lure documents) to detection engineering and firewall teams.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (e.g., no NTLM logs).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Client SMB to public IP | Our cloud file service or partner with documented SMB over VPN | Unknown IP, first seen after an email open, multiple hosts hitting the same IP |
| WebClient/WebDAV to external host | SharePoint/OneDrive mapped drive (`*.sharepoint.com`) | Unknown domain or IP, `@SSL`/`DavWWWRoot` path from a mail attachment |
| NTLM logon from multiple IPs | Terminal servers, NAT, proxy, or vulnerability scanner on the approved list | Same user from workstation IP and unknown IP within seconds, machine account from a non-matching IP |
| 5136 RBCD/KeyCredentialLink change | Intune/Entra Connect/Hello for Business provisioning with matching service account | By a normal user or machine account, from an unusual source IP |
| Cert request via `/certsrv` | Admin/PKI team workstation with ticket | Workstation requests for `Machine`/`User` template with identity mismatch |

## 9. If confirmed (first response)
- Reset passwords for every user whose NTLM was sent to the attacker; for privileged or machine accounts, rotate and reset twice; revoke refresh tokens in Entra.
- Revoke any certificates issued through relayed requests; revoke and re-issue as needed; review the CA's issued list.
- Remove malicious RBCD/shadow-credential attributes and rogue computer accounts; review privileged group memberships.
- Block the destination IPs/domains at the firewall, block outbound 445/139 and WebDAV externally, and disable the WebClient service where not needed.
- Patch Outlook/Office for CVE-2026-124194; quarantine lure emails fleet-wide.
- Hunt the fleet for the lure document hash and for the same destination IP.
- If a DC or CA account was relayed, treat AD as potentially compromised: engage IR and consider krbtgt rotation.

## 10. Detection engineering follow-up
- Analytic: client → public 445/139 or `DavWWWRoot` (Q1), high fidelity; add Outlook/Office parent variant (Q2).
- Analytic: PowerShell HttpListener/loopback with default credentials (Q3).
- Analytic: 5136 on RBCD/KeyCredentialLink by non-provisioning accounts; 4741 by non-IT accounts.
- Analytic: certificate request source/requester mismatch; POST to `/certsrv` from workstations.
- **Hardening:**
  - Block outbound SMB/WebDAV at the perimeter; disable WebClient on servers and where not needed.
  - Enforce SMB signing, LDAP signing and channel binding, EPA on AD CS web enrollment (or disable HTTP enrollment); remove ESC8-vulnerable templates.
  - Reduce NTLM: audit then restrict (Microsoft's RC4/NTLM reduction plan, CVE-2026-20833); add privileged accounts to Protected Users.
  - Set `ms-DS-MachineAccountQuota` to 0; limit who can write RBCD and KeyCredentialLink.
  - Patch Office for CVE-2026-124194; block Office from opening external-linked files via Trust Center and ASR where possible.

## 11. References
- https://blog.qualys.com/vulnerabilities-threat-research/2026/11/10/microsoft-patch-tuesday-november-2026-security-update-review
- https://thehackernews.com/2026/10/russian-apt28-breaches-nato-naval.html
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CrowdStrike blog on Kerberos relay via DNS CNAME (CVE-2026-20929), cited in `research/05 §1.2` (URL not recorded in the research file)
- https://www.crowdstrike.com/en-us/blog/detecting-kerberos-relay-attack-via-dns-cname-abuse/
