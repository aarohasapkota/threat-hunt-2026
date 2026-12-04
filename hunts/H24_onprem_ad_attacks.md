# H24 — On-prem Active Directory: Kerberos relay to AD CS, DC-facing CVEs, Kerberoasting, dMSA and DCSync

| Field | Value |
|---|---|
| Hunt ID | H24 |
| Category | Identity |
| Priority | **P1** |
| Intel basis | Kerberos relay via DNS CNAME to AD CS web enrollment, CVE-2026-20929 (patched Jan 2026; CrowdStrike, Cymulate); Windows Netlogon CVE-2026-41089 (May 2026 Patch Tuesday; Canadian Cyber Centre says open-source reporting indicates exploitation, unverified); LDAP RCE CVE-2026-119958 (Nov 2026); Kerberos KDC RCE CVE-2026-47288 (Jun 2026) and Kerberos auth bypass CVE-2026-69676 (Sep 2026, "Exploitation More Likely"); AD CS RCE CVE-2026-62818 (Aug 2026); AD DS RCE CVE-2026-45648 (Jun 2026) and CVE-2026-33826 (Apr 2026); RC4 deprecation CVE-2026-20833; dMSA / BadSuccessor (CVE-2025-53779); GTIG ransomware TTPs (2026-03-16): AD exports to `C:\Users\Public\Music\users.csv`. Refs: `research/05 §1.2–1.4`, `research/01` (monthly sections), `research/03 §1.2` |
| Intel confidence | High for CVE-2026-20929 (vendor page read); Medium for the Patch Tuesday CVEs (patch existence is solid, no confirmed in-the-wild use except as noted); Low for CVE-2026-41089 exploitation (unverified); Low for dMSA in 2026 (no confirmed in-the-wild report found) |
| Preconditions | On-prem Active Directory with domain controllers, and AD CS (Enterprise CA with web enrollment / CES) for the relay and ESC hunts. DC Security logs forwarded to the SIEM; Sysmon on servers. If AD CS is not deployed, skip steps 2–3 of the attack path. |
| Time window | 2026-01-13 (CVE-2026-20929 patch date) → today. For patch-gap exposure use each CVE's Patch Tuesday date. |

## 1. Hypothesis
An adversary with a foothold on one domain host, or with unauthenticated network reach to a DC, is abusing Kerberos or AD CS to become a privileged domain account: relaying a service ticket for `HTTP/<CA>` to AD CS web enrollment (works with NTLM disabled), requesting RC4 service tickets for Kerberoasting, using dMSA to inherit a privileged account, or running DCSync. This is visible as certificate requests whose requester does not match the source host, anomalous PKINIT logons, bursts of RC4 4769 events, `msDS-DelegatedMSA*` changes, and replication requests (4662) from non-DC machines. A parallel risk is unpatched DCs exposed to the 2026 DC-facing RCE CVEs.

## 2. Threat intel summary
- **CVE-2026-20929 (patched Jan 2026, CVSS 7.5):** attacker answers DNS with a CNAME pointing at a target (e.g. the CA host) plus an A record to the attacker IP. The victim requests a service ticket for `HTTP/<CA>` and the attacker relays it to AD CS web enrollment (ESC8-style), obtaining a certificate. It works with NTLM disabled. CrowdStrike detects it via anomalous certificate authentication correlated with unusual service-ticket requests. A related HTTP Kerberos relay with multicast poisoning to AD CS web enrollment was reported around Aug 2026 [S/U]; Synacktiv (Black Hat Asia 2026) covered authentication-reflection mitigation bypasses (details not read).
- **Patch Tuesday DC-facing criticals (research/01):** Netlogon stack overflow CVE-2026-41089 (unauthenticated, SYSTEM on DC; May 2026); Kerberos KDC RCE CVE-2026-47288 and AD DS RCE CVE-2026-45648 (Jun 2026); AD CS RCE CVE-2026-62818 (Aug 2026); Kerberos auth bypass leading to RCE on a DC CVE-2026-69676 (Sep 2026); Windows LDAP RCE CVE-2026-119958 (CVSS 9.8, unauthenticated, Nov 2026); AD RCE CVE-2026-33826 (Apr 2026). None of these are marked exploited in our research except CVE-2026-41089 (unverified).
- **RC4 deprecation, CVE-2026-20833 [S]:** DC default moves to AES-SHA1 and RC4 is blocked in phases; NTLM reduction and IAKerb planned H2 2026. RC4 4768/4769 events (`TicketEncryptionType 0x17`) are both a Kerberoasting signal and a legacy-dependency finder.
- **dMSA / BadSuccessor (CVE-2025-53779):** 2025 Akamai research; the patch removed the instant path but the dMSA credential-acquisition technique remains. No confirmed 2026 in-the-wild reports.
- **Post-compromise (GTIG, Mandiant IR in 2025):** AD exports to `C:\Users\Public\Music\users.csv` / `AllWindows.csv`, AdFind and similar scanners, Mimikatz (~18%), RDP lateral movement (~85%), PsExec/WinRM/WMIC/SMBExec; scheduled tasks mimicking `\Microsoft\Update`.
- No 2026 AD CS ESC-specific advisory was found in the research (gap), so ESC1–ESC8 template hunting is generic tradecraft.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Discovery | T1087.002 Domain Account, T1482 Domain Trust Discovery, T1018 Remote System Discovery | AdFind / BloodHound / `nltest` / LDAP enumeration; export to `C:\Users\Public\Music\users.csv` |
| 2 | Credential Access | T1557 Adversary-in-the-Middle | Poison DNS / multicast, return a CNAME to the CA and an A record to the attacker; capture the victim's `HTTP/<CA>` ticket |
| 3 | Credential Access | T1649 Steal or Forge Authentication Certificates | Relay to AD CS web enrollment (`/certsrv`) to obtain a certificate for the victim (machine or user) |
| 4 | Credential Access | T1558.003 Kerberoasting | Request RC4 service tickets for SPN accounts, crack offline |
| 5 | Privilege Escalation | T1078.002 Domain Accounts, T1098 Account Manipulation | PKINIT with the relayed certificate; or create a dMSA linked to a privileged account (BadSuccessor) |
| 6 | Credential Access | T1003.006 DCSync | Replication requests (`DS-Replication-Get-Changes[-All]`) from a non-DC |
| 7 | Initial Access / Execution | T1190 Exploit Public-Facing Application / T1210 Exploitation of Remote Services | Network exploit of an unpatched DC (Netlogon, LDAP, KDC, AD DS, AD CS CVEs) |
| 8 | Lateral Movement | T1021.001 RDP, T1021.002 SMB/Admin Shares, T1021.006 WinRM | Move with the new tickets/certificates |
| 9 | Persistence | T1556 / T1098 | Golden/Silver ticket material, new AD CS certificates (long validity), rogue template changes |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| DC Security log | `SecurityEvent` 4768, 4769, 4771, 4624, 4662, 5136, 5137, 4742, 4741, 4738, 4728/4732/4756 | 3–6 |
| CA Security log | 4886, 4887, 4888, 4890, 4896, 4898, 4899, 4900; IIS logs for `/certsrv/`, `/certsrv/certfnsh.asp`, CES | 2–3 |
| Defender for Identity | `IdentityDirectoryEvents`, `IdentityLogonEvents`, `IdentityQueryEvents` | 1, 4, 6 |
| DNS | DNS server analytic log (event 256/257), debug log; Sysmon 22 | 2 |
| Sysmon (servers) | 1, 3, 11, 22 | 1, 8 |
| Network | NDR / Zeek (krb, dce_rpc drsuapi), firewall | 6, 7 |
| Patch inventory | `DeviceTvmSoftwareVulnerabilities`, WSUS/ConfigMgr | 7 |

## 5. What to look for (detailed)
**Step 2–3 — Kerberos relay to AD CS (CVE-2026-20929)**
- DC `4769` (service ticket requested) for `ServiceName` like `HTTP/<CA host>` (or `HTTP/<CA FQDN>`) from clients that do not normally browse the CA, or where the `IpAddress` is a workstation or server never seen using certsrv. The client may have asked for a name that resolved by CNAME to the CA.
- AD CS `4886` (request received) and `4887` (issued): the `Requester` account is the victim (often a machine account `HOST$` or a privileged user) while the source IP in IIS logs for `POST /certsrv/certfnsh.asp` or CES differs from that account's own host. The template is usually `Machine`, `User`, `DomainController` or a custom one.
- A `4768` with PKINIT (`PreAuthType 16` / certificate information populated, `CertIssuerName` set) for an account that has never used smart-card or certificate logon, from a new host/IP; follow with `4769` and `4624` type 3 from the same IP.
- DNS evidence: responses containing a CNAME to a CA, DC or file server host, with the A record in an unusual subnet; new DNS records created by non-admin users (DNS dynamic updates, event 5136 on `dnsNode` objects in `MicrosoftDNS`); LLMNR/NBT-NS/mDNS poisoning (Sysmon 22 lookups followed by a connection to a workstation IP rather than the CA).
- IIS `Authorization: Negotiate` requests to `/certsrv/` from IPs outside admin and enrolment ranges; HTTP `401` followed by `200` on `certfnsh.asp`.

**Step 4 — Kerberoasting and the RC4 transition**
- `4769` with `TicketEncryptionType = 0x17` (RC4) and `ServiceName` not ending in `$` and not `krbtgt`, from one `IpAddress`/`TargetUserName` for 10+ distinct services in a few minutes. After CVE-2026-20833 enforcement, RC4 requests for accounts without `msDS-SupportedEncryptionTypes` set may fail (`4769` failure `0x1B`/`0xE`, or `4768/4771` errors); both successes and failures are interesting.
- Defender for Identity `IdentityDirectoryEvents`/alerts for "Kerberoasting" style SPN enumeration. LDAP queries for `servicePrincipalName=*` with `userAccountControl` filters (`IdentityQueryEvents`).

**Step 5 — dMSA / BadSuccessor**
- `5137` (object created) with `objectClass msDS-DelegatedManagedServiceAccount` outside the OU/admin team normal process, and `5136` modifications of `msDS-ManagedAccountPrecededByLink`, `msDS-DelegatedMSAState`, `msDS-GroupMSAMembership`.
- Accounts holding `CreateChild` on OUs (check ACLs for non-admins). Repeated dMSA password retrieval (`msDS-ManagedPassword` reads) in a short window (Akamai).
- A sudden Kerberos logon by a dMSA that inherits a privileged account's group memberships; `4768/4769` for the dMSA principal from an unusual host.

**Step 6 — DCSync and AD export**
- `4662` on the domain object with `Properties` containing `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` (DS-Replication-Get-Changes), `{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}` (Get-Changes-All) or `{89e95b76-444d-4c62-991a-0facbeda640c}` (Get-Changes-In-Filtered-Set), where the `SubjectUserName` is not a DC machine account or Entra Connect service account. Matching network: DRSUAPI `DsGetNCChanges` from a non-DC IP.
- `5136` granting these rights (ACL change on the domain head), or `4728/4732/4756` adding to `Domain Admins`, `Enterprise Admins`, `Administrators`.
- Files: `C:\Users\Public\Music\users.csv`, `AllWindows.csv`; processes `AdFind.exe`, `adfind` renamed, `csvde.exe`, `ldifde.exe`, `dsquery`, `nltest /dclist`, `BloodHound`/`SharpHound.exe`; PowerShell `Get-ADUser -Filter *` with `Export-Csv`. LDAP query volume spike per host (`IdentityQueryEvents`).

**Step 7 — DC-facing CVE exposure and exploit attempts**
- Patch status of all DCs and CAs against the Patch Tuesday for each CVE: Netlogon CVE-2026-41089 (May), KDC CVE-2026-47288 and AD DS CVE-2026-45648 (Jun), AD CS CVE-2026-62818 (Aug), Kerberos CVE-2026-69676 (Sep), LDAP CVE-2026-119958 (Nov), AD CVE-2026-33826 (Apr). Unpatched DCs reachable from workstation or guest subnets are the exposure.
- Behavioural signs: `lsass.exe`, `netlogon`, `kdcsvc`, or the LDAP service crashing or restarting (Application Error 1000, Service Control Manager 7031/7034), WER crash dumps on a DC, followed by new services or processes spawned from `lsass.exe`/`svchost.exe` on the DC; Sysmon 1 with a DC `lsass.exe` as parent; unexpected `cmd.exe`/`powershell.exe` on a DC; large unauthenticated connections to Netlogon RPC (`NetrServerReqChallenge`, `NetrServerAuthenticate3`) or LDAP (389/636/3268) from workstation subnets.
- For CVE-2026-41089 specifically the exploitation claim is unverified; treat network anomalies as hypotheses, not confirmation.

**Step 8–9 — lateral movement and persistence**
- `4624` type 3 or 10 with `AuthenticationPackageName Kerberos` and `LogonProcessName Kerberos` from hosts the account never used; `7045`/`4697` service creation (PsExec-style `PSEXESVC`), `4698` scheduled tasks mimicking `\Microsoft\Update`.
- Certificates issued with long validity or odd SANs (`4887` attributes) and 4898/4899 template changes.

## 6. Hunt queries
**Q1 — service-ticket requests for HTTP/<CA> from unexpected clients (KQL / Sentinel)**
```kql
let caHosts = dynamic(["ca01","ca02"]); // replace with CA short names; add FQDNs
SecurityEvent
| where TimeGenerated > ago(120d) and EventID == 4769
| extend Svc = tolower(ServiceName), Client = IpAddress, Acct = TargetUserName // parsed columns; else extract from EventData XML
| where Svc startswith "http/" and Svc has_any (caHosts)
| summarize Requests=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Accts=make_set(Acct, 20) by Client
| order by Requests desc
```
How to read it: column names assume the Sentinel `SecurityEvent` parsed schema; if your connector leaves them in `EventData`, extract with `extract()`. List the clients that request the CA's HTTP service ticket. Normal clients are the admin jump hosts and enrolment systems; any ordinary workstation or a host in a user VLAN is a lead. Then run Q2 for the same time.

**Q2 — certificate issued whose requester does not match the source (KQL / Sentinel, CA log)**
```kql
SecurityEvent
| where TimeGenerated > ago(120d) and EventID in (4886, 4887)
| extend Requester = tostring(extract(@"Requester:\s+(\S+)", 1, EventData)),
         Template = tostring(extract(@"Certificate Template:\s+(\S+)", 1, EventData)),
         ReqId = tostring(extract(@"Request ID:\s+(\d+)", 1, EventData))
| summarize Events=make_set(EventID), First=min(TimeGenerated) by Requester, Template, ReqId, Computer
| where set_has_element(Events, 4887)
| order by First desc
```
How to read it: this is the issuance list. Join with IIS logs (`W3CIISLog` `csUriStem has "certfnsh.asp"`, `cIP`) on request time ±1 min. A machine or privileged-user requester whose `cIP` is a different host is relay behaviour. Review every `DomainController`, `Machine`, `User` and custom-template issuance to non-admin IPs; also look at validity period and SAN in the full 4887 text.

**Q3 — PKINIT logons from a new source for accounts without certificate history (KQL / Sentinel)**
```kql
let baseline = SecurityEvent
| where TimeGenerated between (ago(120d) .. ago(14d)) and EventID == 4768
| where tostring(EventData) has "PreAuthType" and tostring(EventData) has_any ("<Data Name=\"PreAuthType\">16<","<Data Name=\"PreAuthType\">17<")
| summarize BaseIPs=make_set(IpAddress, 50) by TargetUserName;
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4768
| where tostring(EventData) has_any ("<Data Name=\"PreAuthType\">16<","<Data Name=\"PreAuthType\">17<")
| join kind=leftouter baseline on TargetUserName
| where isnull(BaseIPs) or not(set_has_element(BaseIPs, IpAddress))
| project TimeGenerated, TargetUserName, IpAddress, Computer, EventData
```
How to read it: PreAuthType 16/17 is PKINIT. Accounts that never used certificate auth and now do from a new IP are strong leads for a stolen or relayed certificate. Expected benign: smart-card rollouts, Windows Hello for Business, NDES/Intune cert-based logons.

**Q4 — Kerberoasting: RC4 service tickets in bursts (KQL / Sentinel)**
```kql
SecurityEvent
| where TimeGenerated > ago(120d) and EventID == 4769
| where TicketEncryptionType == "0x17" and ServiceName !endswith "$" and ServiceName !~ "krbtgt"
| summarize Tickets=count(), Services=dcount(ServiceName), SvcList=make_set(ServiceName, 20) by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where Services >= 5
| order by Services desc
```
How to read it: one account/IP requesting RC4 tickets for 5+ distinct SPNs in 10 minutes is Kerberoasting. A monitoring or inventory tool that sweeps SPNs is benign; confirm. Also list services still receiving RC4 tickets overall (drop the burst filter) to find the legacy dependencies that will break with CVE-2026-20833 enforcement.

**Q5 — DCSync by non-DC accounts and dMSA changes (KQL / Sentinel)**
```kql
let dcs = dynamic(["DC01$","DC02$"]); // DC machine accounts and Entra Connect service account
let dcsync = SecurityEvent
| where TimeGenerated > ago(120d) and EventID == 4662
| where tostring(EventData) has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2","1131f6ad-9c07-11d1-f79f-00c04fc2dcd2","89e95b76-444d-4c62-991a-0facbeda640c")
| where SubjectUserName !in~ (dcs) and SubjectUserName !endswith "$"
| project TimeGenerated, Kind="dcsync", SubjectUserName, Computer, Detail=Properties;
let dmsa = SecurityEvent
| where TimeGenerated > ago(120d) and EventID in (5136, 5137)
| where tostring(EventData) has_any ("msDS-DelegatedManagedServiceAccount","msDS-ManagedAccountPrecededByLink","msDS-DelegatedMSAState")
| project TimeGenerated, Kind="dmsa", SubjectUserName, Computer, Detail=tostring(EventData);
union dcsync, dmsa | order by TimeGenerated desc
```
How to read it: every DCSync row not from a DC or the sync account is a lead. dMSA rows are rare; each one should map to a change ticket. Cross-check with Defender for Identity alerts ("Suspected DCSync attack").

**Q6 — AD export files and enumeration tools (KQL / Defender XDR)**
```kql
union
(DeviceFileEvents | where Timestamp > ago(120d) | where FolderPath has @"\Users\Public\Music\" and FileName in~ ("users.csv","AllWindows.csv")
 | project Timestamp, DeviceName, Kind="file", Detail=strcat(FolderPath, FileName), InitiatingProcessFileName, InitiatingProcessCommandLine),
(DeviceProcessEvents | where Timestamp > ago(120d)
 | where FileName in~ ("AdFind.exe","csvde.exe","ldifde.exe","SharpHound.exe") or ProcessCommandLine has_any ("adfind","-f objectcategory","Get-ADUser -Filter","nltest /dclist","nltest /domain_trusts","Rubeus","kerberoast")
 | project Timestamp, DeviceName, Kind="proc", Detail=ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine)
| order by Timestamp desc
```
How to read it: a file in `C:\Users\Public\Music` named `users.csv` is a GTIG ransomware artifact. AD admin tooling by named admins is benign; the same tools on a server by a service account or via `cmd` from a web shell is not.

**Q7 — Splunk: RC4 Kerberoasting and DCSync**
```spl
index=wineventlog source="WinEventLog:Security" earliest=-120d (EventCode=4769 OR EventCode=4662)
| eval svc=Service_Name
| where (EventCode=4769 AND Ticket_Encryption_Type="0x17" AND NOT like(svc,"%$") AND svc!="krbtgt")
     OR (EventCode=4662 AND (like(Properties,"%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%") OR like(Properties,"%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%")) AND NOT like(Account_Name,"%$"))
| bin _time span=10m
| stats count dc(svc) as services values(svc) as svc_list by _time EventCode Account_Name Client_Address
| where (EventCode=4769 AND services>=5) OR EventCode=4662
```
How to read it: `EventCode=4769` rows are Kerberoast bursts; `4662` rows are replication rights used by a non-machine account. Field names depend on the Windows TA; map them.

**On-box check — DC and CA patch and service state**
Run `Get-HotFix` / `wmic qfe` and compare the installed monthly cumulative update on every DC and CA to the Patch Tuesday that fixes each CVE listed above. On CAs, `certutil -view -restrict "Disposition=20" -out "RequesterName,CertificateTemplate,NotAfter,CommonName"` lists issued certificates; review IIS `u_ex*.log` in `C:\inetpub\logs\LogFiles\` for `/certsrv/`.

## 7. Checklist
**Scoping**
- [ ] List all DCs, CAs and whether web enrollment (`/certsrv`) or CES is installed; record whether EPA/HTTPS is required on those sites.
- [ ] Confirm DC Security log 4768/4769/4662/5136 auditing is on and forwarded; confirm CA auditing (Audit Certification Services) is on, and that 4886/4887 events are collected.
- [ ] Obtain patch level of every DC and CA, mapped to the CVEs in section 2; list unpatched ones.
- [ ] Obtain DNS server logs or analytic logging; check whether Sysmon 22 exists on servers.
- [ ] Confirm NTLM and RC4 policy state, and the RC4 / `msDS-SupportedEncryptionTypes` plan.

**Execution**
- [ ] Run Q1; review clients requesting `HTTP/<CA>` tickets; compare to enrolment hosts.
- [ ] Run Q2 and the IIS log check; match requester to source IP for every non-trivial issuance.
- [ ] Run Q3 for PKINIT from new sources; resolve each account's expected certificate use.
- [ ] Run Q4; list RC4-ticket services and accounts, and Kerberoast bursts.
- [ ] Run Q5; review DCSync and dMSA rows; audit ACLs for `CreateChild` on OUs for non-admins.
- [ ] Run Q6 and sweep all servers for `C:\Users\Public\Music\users.csv` and `AllWindows.csv`.
- [ ] Review DNS records created recently pointing at the CA/DC names or CNAMEs to them; check for LLMNR/mDNS poisoning (disable both).
- [ ] Look for DC crash or restart events (7031/7034, Application Error 1000 for `lsass.exe`) since each CVE's Patch Tuesday.
- [ ] Enumerate vulnerable certificate templates (ESC1–ESC8) with an AD CS audit tool and compare to issuance in Q2.
- [ ] Review Domain Admin / Enterprise Admin membership changes (4728/4732/4756) since 2026-01-13.

**Close-out**
- [ ] Record: DCs/CAs patched, certificates suspect, accounts roasted, DCSync hits, templates fixed.
- [ ] Hand confirmed indicators to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `HTTP/<CA>` 4769 from a client | Admin jump host, enrolment automation or monitoring | Ordinary workstation/server, after a DNS change, then a 4887 issuance for another account |
| Certificate issued to Requester X from IP Y | IP is X's own host or the known enrolment proxy (NDES, Intune) | IP differs; template is Machine/User/DomainController; validity or SAN unusual |
| PKINIT 4768 from new IP | Smart-card or WHfB rollout, planned | Account never used certs, host in server/user VLAN, followed by lateral logons |
| RC4 4769 | Legacy app with a known SPN and fixed schedule | Many SPNs in minutes from one host or account; accounts with high privilege and old passwords |
| 4662 replication rights | DC, Entra Connect or backup service account | Any other account, especially from a workstation IP |
| dMSA create/modify | Approved change by AD admin | Unapproved, `msDS-ManagedAccountPrecededByLink` pointing at a privileged account |
| `users.csv` in `Public\Music` | None known | Present on any server; created by `cmd`/`powershell`/AdFind |
| DC process crash | Known driver or patch issue with a ticket | `lsass.exe` crash then new process or service on the DC |

## 9. If confirmed (first response)
- Isolate the source host of relay/DCSync/Kerberoast traffic; preserve memory and event logs.
- For a relayed or illicit certificate: revoke it on the CA, publish a new CRL, remove the template or require manager approval, and reset the impersonated account. Certificates survive password resets, so revoke them explicitly.
- For DCSync or suspected Domain Admin loss: assume krbtgt and all privileged credentials are compromised; plan a double `krbtgt` reset and rotate service-account passwords (move to AES, gMSA).
- For Kerberoasting hits: rotate passwords of every account whose tickets were requested (25+ char) and set AES-only.
- Patch DCs and CAs to the CVE fixes, with DCs first; restrict network access to Netlogon, LDAP and Kerberos from workstation VLANs where possible.
- Require HTTPS with EPA on AD CS web enrollment, or remove the role if unused.
- Review accounts and ACLs created by the actor; remove dMSAs and unexpected ACEs.
- Engage IR for a full AD compromise assessment if DCSync or DC code execution is confirmed.

## 10. Detection engineering follow-up
- Analytic rule: Q2 requester/source mismatch for 4887 (join with IIS).
- Analytic rule: Q5 DCSync by non-DC and dMSA object creation/modification.
- Analytic rule: Q4 burst RC4 4769; plus report on any RC4 usage while RC4 is being phased out.
- Analytic rule: PKINIT logon from a new IP for an account without cert history (Q3).
- **Hardening:**
  - Enable EPA and require HTTPS on AD CS web enrollment; disable `/certsrv` where unused; audit templates for ESC1–ESC8.
  - Disable LLMNR, mDNS and NBT-NS; restrict DNS dynamic updates to secure only and limit who can create DNS records.
  - Move SPN accounts to gMSA/AES-only; remove RC4 dependencies before enforcement.
  - Restrict `CreateChild` on OUs and dMSA creation to a tier-0 group.
  - Patch DCs and CAs within days of each Patch Tuesday that lists DC-facing criticals; segment DC access.
  - Protect Tier 0: Protected Users, Credential Guard, no logons of Domain Admins on lower tiers.

## 11. References
- https://www.crowdstrike.com/en-us/blog/detecting-kerberos-relay-attack-via-dns-cname-abuse/
- https://cymulate.com/blog/kerberos-authentication-relay-via-cname-abuse/
- https://www.synacktiv.com/sites/default/files/2026-05/bypassing_authentication_reflections_mitigations_for_system_shells.pdf
- https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch
- Monthly Patch Tuesday coverage for the CVEs above: see `research/01_microsoft_patch_tuesday_2026.md` (Apr, May, Jun, Aug, Sep, Nov sections).
- GTIG "Ransomware Under Pressure: TTPs in a Shifting Threat Landscape" (2026-03-16), per `research/03 §1.2`.
