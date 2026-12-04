# H09 — On-prem Exchange Server and ADFS: OWA XSS, email-delivered RCE, token-signing certificate theft (Golden SAML)

| Field | Value |
|---|---|
| Hunt ID | H09 |
| Category | Server app |
| Priority | **P2** (P1 if Exchange or ADFS is internet-facing and any 2026 patch was late) |
| Intel basis | Exchange OWA XSS/spoofing CVE-2026-42897 (exploited; Patch Tuesday 2026-06-09; Exchange Emergency Mitigation Service applied a workaround before the fix, per search summary); CVE-2026-62911 Exchange EoP (Aug 2026; Outpost24 describes auth bypass exposing all mailboxes, unverified); CVE-2026-55007 Exchange RCE via malicious Visio attachment (Sep 2026); CVE-2026-118207 Exchange RCE, CVSS 9.8, reachable by anyone who can email the org (Nov 2026); CVE-2026-96940 OOB advisory 2026-10-02 (CVSS 8.8, privilege escalation/mailbox read; from low-quality blogs, **unverified**); ADFS EoP CVE-2026-56155 (Patch Tuesday 2026-07-14, exploited, KEV, reportedly found by Microsoft while investigating attacks). Refs: `research/01 (Jun, Jul, Aug, Sep, Oct, Nov)` |
| Intel confidence | High that CVE-2026-42897 and CVE-2026-56155 were exploited; Low for CVE-2026-62911 and CVE-2026-96940 (unverified); Medium for CVE-2026-55007 and 118207 (patch-day listings, no exploitation reported in the research). No actors are named for any of these |
| Preconditions | We run Exchange Server on-premises (including hybrid management servers) and/or ADFS. If mail is fully Exchange Online and there is no ADFS, skip |
| Time window | 2026-06-01 → today for Exchange (OWA XSS exploited at June release); 2026-01-01 → today for ADFS token-signing certificate and relying-party changes (the exploited EoP predates the July fix, so look earlier) |

## 1. Hypothesis
An adversary has exploited OWA (CVE-2026-42897), sent a crafted message or Visio attachment that triggers Exchange code execution (CVE-2026-118207, CVE-2026-55007), or used the ADFS EoP (CVE-2026-56155) to take SYSTEM on the ADFS server, then exported the token-signing certificate to forge SAML tokens (Golden SAML). This would be visible as `w3wp.exe`/`UMWorkerProcess.exe`/`MSExchangeMailboxAssistants` spawning shells, new files in Exchange web directories, mass mailbox access, and on ADFS, certificate export/DKM key reads, new relying parties, and cloud sign-ins that have no matching ADFS authentication.

## 2. Threat intel summary
- **CVE-2026-42897 (OWA, June 2026):** cross-site scripting/spoofing in OWA, exploited in the wild. The Exchange Emergency Mitigation Service applied a workaround before the fix (search summary). No actor or payload is named.
- **CVE-2026-62911 (Aug 2026):** Exchange EoP; one source says authentication bypass exposing all mailboxes. Unverified.
- **CVE-2026-55007 (Sep 2026):** Exchange RCE via a malicious Visio attachment.
- **CVE-2026-96940:** reported out-of-band advisory dated 2026-10-02 (CVSS 8.8, privilege escalation with mailbox read). Source quality is low: **unverified**. Confirm with Microsoft MSRC before relying on it.
- **CVE-2026-118207 (Nov 2026):** Exchange RCE, CVSS 9.8, reachable by anyone who can send mail to the organisation. Exploitation not reported in the research.
- **CVE-2026-56155 (ADFS EoP, Jul 2026):** exploited, in CISA KEV. Microsoft found it while investigating attacks. No actor named. Impact of ADFS compromise: token-signing certificate theft and Golden SAML, which gives long-lived forged access to federated apps (M365 and others) that survives password resets. (The Golden SAML mechanism is general tradecraft, not stated in the research for this CVE.)
- No IOCs (paths, hashes, IPs) for any of these are in the research. Hunt on behaviour and on Microsoft's published guidance for each CVE.
- Mandiant 2025: exploitation is ~1/3 of ransomware initial access; stolen creds ~21%.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Hit OWA (`/owa/`), EWS, ECP or Autodiscover; or deliver a malicious email/Visio attachment |
| 2 | Initial Access | T1566.001 Spearphishing Attachment | Email a Visio attachment to a mailbox so server-side parsing triggers RCE (CVE-2026-55007) |
| 3 | Execution | T1059.001 PowerShell, T1059.003 Windows Command Shell | `w3wp.exe` (MSExchangeOWAAppPool/ECPAppPool), `UMWorkerProcess.exe` or Transport services spawn shells |
| 4 | Persistence | T1505.003 Web Shell | Write `.aspx` to `\FrontEnd\HttpProxy\owa\auth\`, `\ecp\`, or `inetpub\wwwroot\aspnet_client\` |
| 5 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | Exploit CVE-2026-62911 / CVE-2026-56155 to SYSTEM or Exchange Trusted Subsystem |
| 6 | Credential Access | T1003.001 LSASS Memory, T1552.004 Private Keys | Dump credentials on Exchange; on ADFS export the token-signing cert and read the DKM key from AD |
| 7 | Credential Access / Persistence | T1606.002 SAML Tokens, T1484.002 Trust Modification | Forge SAML tokens (Golden SAML); add a federated domain or relying party |
| 8 | Collection | T1114.001 Local Email Collection, T1114.002 Remote Email Collection | `New-MailboxExportRequest`, EWS mass access, ApplicationImpersonation |
| 9 | Persistence | T1098.002 Additional Email Delegate Permissions | Add FullAccess/ApplicationImpersonation role, transport rules to forward |
| 10 | Lateral Movement | T1021.002 SMB, T1021.006 WinRM | Move from Exchange (high AD privileges) to DCs |
| 11 | Exfiltration | T1041 / T1567 | Stage PSTs or mail exports and exfiltrate |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| IIS logs on Exchange | `W3CIISLog`, `C:\inetpub\logs\LogFiles`, `...\Exchange Server\V15\Logging\HttpProxy` | 1, 2 |
| Exchange logs | Transport/message tracking, `MSExchange Management` log, admin audit log (`Search-AdminAuditLog`) | 2, 8, 9 |
| Endpoint | `DeviceProcessEvents`, `DeviceFileEvents`, Sysmon 1/11/7 | 3–6 |
| Windows Security | 4624, 4672, 4688, 4662, 4769, 4697 | 5, 6, 10 |
| ADFS | Event log `AD FS/Admin` (e.g. 307, 403, 410, 411, 412, 501, 510), `AD FS Auditing` in Security (1200–1203, 4624), `Microsoft-Windows-ADFS/Admin` | 5–7 |
| AD | `IdentityDirectoryEvents`, Security 4662 on DKM container, 5136 | 6, 7 |
| Entra | `SigninLogs`, `AuditLogs` (domain federation changes), `AADNonInteractiveUserSignInLogs` | 7 |
| M365 | `OfficeActivity`/`CloudAppEvents` (mailbox access) | 8 |

## 5. What to look for (detailed)
**Step 1–2 — Exchange exploitation**
- IIS/HttpProxy requests to `/owa/auth/`, `/owa/`, `/ecp/`, `/EWS/Exchange.asmx`, `/autodiscover/autodiscover.json` with unusual query strings, very long parameters or script tags (`<script`, `javascript:`, `onerror=`) in URL/POST data for the OWA XSS class; request volume spikes to a single user's OWA session; `X-AnonResource` and `X-BEResource` style SSRF headers from past ProxyLogon-class chains are not documented for 2026 CVEs in the research, so treat as generic.
- Messages with Visio attachments (`.vsd`, `.vsdx`, `.vsdm`, `.vss`, `.vst`) from external senders to many mailboxes, or to a single mailbox that is rarely used, followed by process activity on the Exchange server. For CVE-2026-118207 look at any inbound mail within seconds of anomalous process creation on a transport/mailbox server, since mail alone may be the trigger.
- OWA XSS: referrers or logons with a token for a different user, `Set-` operations in OWA sessions the user does not usually perform; user complaints of odd prompts.

**Step 3–4 — process tree and files**
- `w3wp.exe` with `-ap "MSExchangeOWAAppPool"`, `"MSExchangeECPAppPool"`, `"MSExchangeServicesAppPool"`, `"MSExchangeAutodiscoverAppPool"` spawning `cmd.exe`, `powershell.exe`, `rundll32.exe`, `certutil.exe`, `curl.exe`, `whoami.exe`, `net.exe`, `nltest.exe`.
- `UMWorkerProcess.exe`, `Microsoft.Exchange.*.exe`, `MSExchangeTransport.exe`, `MSExchangeMailboxAssistants` (via `Microsoft.Exchange.Store.Worker.exe`) spawning any shell.
- File creation of `.aspx`, `.ashx`, `.dll` in `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\`, `...\ecp\`, `C:\inetpub\wwwroot\aspnet_client\`, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`, and `C:\Windows\Temp`/`C:\ProgramData`.
- PowerShell cmdlets in IIS context: `New-MailboxExportRequest`, `New-ManagementRoleAssignment ... ApplicationImpersonation`, `Add-MailboxPermission`, `Set-OabVirtualDirectory`, `New-TransportRule`, `Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn` from a non-admin context.

**Step 5–6 — escalation and credential theft**
- LSASS access from Exchange processes; `procdump`, `comsvcs.dll MiniDump`; `ntdsutil` or `vssadmin create shadow` on Exchange servers; Exchange computer account (Exchange Trusted Subsystem) performing replication-like activity (4662 with `1131f6aa`/`1131f6ad` GUIDs).

**Step 5–7 — ADFS (separate host)**
- Process on the ADFS server accessing the token-signing certificate private key: `Export-PfxCertificate`, `certutil -exportPFX`, `mimikatz crypto::certificates`, `AADInternals`/`ADFSDump`-style tools (names are general tradecraft); Security 4663 on the private key file under `C:\ProgramData\Microsoft\Crypto\...\MachineKeys\` or `C:\Windows\ServiceProfiles\ADFSService\AppData\Roaming\Microsoft\Crypto\...`.
- Read of the DKM container in AD (`CN=ADFS,CN=Microsoft,CN=Program Data,DC=...`) by an account other than the ADFS service account: 4662 on that object with Properties containing the DKM attribute; LDAP queries with `thumbnailPhoto` on the DKM key (general tradecraft).
- ADFS event 1007 (certificate export) not recorded by default; use 4663/Sysmon 11 and 4688. AD FS/Admin events for certificate rollover: unexpected token-signing or token-decrypting certificate changes (Event 307, 399), new or modified relying party trusts or claims rules (Event 307/510, `Add-AdfsRelyingPartyTrust`, `Set-AdfsRelyingPartyTrust`), `Set-AdfsProperties -AutoCertificateRollover $false`.
- `AD FS Auditing` (Security 1200/1202/1203): token issued without a matching authentication (no 1200/411 before a cloud 1202), i.e. tokens that ADFS never issued. **This is the core Golden SAML indicator**: M365 sign-ins with `AuthenticationProtocol` SAML/federated for which ADFS has no corresponding sign-in.
- Entra `AuditLogs`: "Set domain authentication", "Set federation settings on domain", "Add unverified domain", "Set DirSyncEnabled", new federated domain; `SigninLogs` where `FederatedCredentialId`/token issuer is the ADFS issuer, at hours/IPs inconsistent with user behaviour, for users whose password is not used (MFA claim present in token but no MFA event).

**Step 8–9 — mail collection and persistence**
- Admin audit log entries: `New-MailboxExportRequest`, `New-TransportRule` (BCC/redirect), `Set-Mailbox -ForwardingSmtpAddress`, `Add-MailboxPermission -AccessRights FullAccess`, `New-ManagementRoleAssignment`.
- EWS requests by one account against many mailboxes (impersonation); unusual `ClientInfoString`; new PST files under `C:\inetpub\wwwroot\aspnet_client\` or a share, then HTTP downloads.

## 6. Hunt queries
**Q1 — Exchange/IIS worker processes spawning shells (KQL, Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(180d)
| where InitiatingProcessFileName in~ ("w3wp.exe","UMWorkerProcess.exe","MSExchangeTransport.exe","Microsoft.Exchange.Store.Worker.exe","EdgeTransport.exe","Microsoft.Exchange.UM.CallRouter.exe")
| where InitiatingProcessCommandLine has_any ("MSExchange","Exchange Server")
   or DeviceName in ((DeviceInfo | where Timestamp > ago(7d) | where DeviceName matches regex @"(?i)(exch|mbx|ex\d)" | distinct DeviceName)) // tune
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","certutil.exe","curl.exe","rundll32.exe","whoami.exe","net.exe","net1.exe","nltest.exe","bitsadmin.exe","mshta.exe","wmic.exe","schtasks.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read it: Exchange runs few child processes under w3wp; any shell is suspect. Known legitimate: Exchange health scripts run as `powershell.exe` from `MSExchangeHMWorker`/`HealthManager` (parent differs), so exclude only by parent and command-line, not by process name alone. The earliest row marks likely start; compare with the patch dates.

**Q2 — Files dropped in Exchange web directories (KQL, Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(180d)
| where ActionType in ("FileCreated","FileModified")
| where FolderPath has_any (@"\FrontEnd\HttpProxy\owa\auth", @"\FrontEnd\HttpProxy\ecp", @"\inetpub\wwwroot\aspnet_client", @"\Exchange Server\V15\ClientAccess", @"\Temporary ASP.NET Files")
| where FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".dll" or FileName endswith ".js" or FileName endswith ".config"
| where InitiatingProcessFileName !in~ ("msiexec.exe","setup.exe","TrustedInstaller.exe","ExSetup.exe","ExSetupUI.exe")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```
How to read it: patch installs write many files (excluded by installer parents). Anything else writing `.aspx`/`.dll` into `owa\auth` or `aspnet_client` is a webshell candidate; take SHA256 and compare with the Exchange build's file hashes.

**Q3 — ADFS server: certificate export and DKM access (KQL, Sentinel SecurityEvent)**
```kql
let adfsServers = dynamic(["ADFS01","ADFS02"]);
SecurityEvent
| where TimeGenerated > ago(240d)
| where Computer has_any (adfsServers)
| where (EventID == 4663 and ObjectName has_any (@"\Microsoft\Crypto\", @"\MachineKeys", @"\ADFSService\AppData") and AccessMask in ("0x1","0x20089"))
   or (EventID == 4688 and (CommandLine has_any ("Export-PfxCertificate","certutil -exportpfx","exportPFX","AdfsDump","AADInternals","ADFSpoof","Get-AdfsProperties","Export-AADIntADFSCertificates")))
   or (EventID == 4662 and ObjectName has "ADFS")
| project TimeGenerated, Computer, EventID, SubjectUserName, ProcessName, ObjectName, CommandLine
| order by TimeGenerated asc
```
How to read it: only the ADFS service account and the OS should touch key material. Any admin or tool process reading the private key or running export cmdlets is a lead. Verify 4663/4662 auditing is enabled (SACL on the key/DKM container); absence of hits can mean no auditing, not no attack.

**Q4 — Golden SAML: cloud sign-ins with no ADFS authentication (KQL, Sentinel)**
```kql
let adfsAuth = SecurityEvent
  | where TimeGenerated > ago(120d)
  | where EventID == 1200 or (EventID == 411 and Computer has "ADFS") // map to your AD FS Auditing events; may be in Event table
  | project AdfsTime=TimeGenerated, UPN=tolower(tostring(SubjectUserName)), AdfsIP=IpAddress;
SigninLogs
| where TimeGenerated > ago(120d)
| where ResultType == 0 and (tostring(parse_json(tostring(AuthenticationDetails))[0].authenticationMethod) has "Federated" or AuthenticationProtocol has_any ("saml","SAML") or FederatedCredentialId != "")
| extend UPN = tolower(UserPrincipalName)
| join kind=leftouter (adfsAuth) on UPN
| where isempty(AdfsTime) or AdfsTime !between ((TimeGenerated - 10m) .. TimeGenerated)
| project TimeGenerated, UPN, IPAddress, AppDisplayName, Country=tostring(LocationDetails.countryOrRegion), AdfsTime
| order by TimeGenerated desc
```
How to read it: federated sign-ins with no ADFS authentication in the previous 10 minutes mean the token was not issued by our ADFS (or auditing is incomplete). Expect false positives from session reuse (refresh tokens) and from ADFS Event mapping; restrict to interactive sign-ins and to first-sign-in-in-session. Confirm that AD FS auditing is enabled before drawing conclusions.

**Q5 — Exchange admin audit: mail export, impersonation, transport rules (Splunk SPL)**
```spl
index=exchange (sourcetype="MSExchange:AdminAudit" OR sourcetype="ms:o365:management") 
 (Cmdlet="New-MailboxExportRequest" OR Cmdlet="New-TransportRule" OR Cmdlet="New-ManagementRoleAssignment" OR Cmdlet="Add-MailboxPermission" OR Cmdlet="Set-Mailbox" OR Operation IN ("New-MailboxExportRequest","New-TransportRule","New-ManagementRoleAssignment","Add-MailboxPermission"))
| eval params=coalesce(Parameters, 'Parameters{}.Value')
| search params IN ("*ApplicationImpersonation*","*FullAccess*","*FilePath*","*RedirectMessageTo*","*BlindCopyTo*","*ForwardingSmtpAddress*")
| table _time, host, Caller, Cmdlet, Operation, params, ClientIP
| sort _time
```
How to read it: each hit should have a change ticket. `ApplicationImpersonation` assignments and `FilePath` exports to UNC/web paths are classic mail theft staging. For Exchange Online, use `OfficeActivity`/`CloudAppEvents` equivalents.

**Q6 — Federation and domain trust changes in Entra (KQL, Sentinel AuditLogs)**
```kql
AuditLogs
| where TimeGenerated > ago(240d)
| where OperationName in ("Set domain authentication","Set federation settings on domain","Add unverified domain","Verify domain","Set DirSyncEnabled","Add service principal credentials","Update application – Certificates and secrets management")
| project TimeGenerated, OperationName, Actor=tostring(InitiatedBy.user.userPrincipalName), App=tostring(InitiatedBy.app.displayName), Target=tostring(TargetResources[0].displayName), IP=tostring(InitiatedBy.user.ipAddress), Props=tostring(TargetResources[0].modifiedProperties)
| order by TimeGenerated desc
```
How to read it: federation changes are rare. Unplanned domain federation or certificate additions to service principals in the compromise window are high priority.

## 7. Checklist
**Scoping**
- [ ] Inventory Exchange servers (build, CU/SU level, internet exposure, hybrid) and ADFS farms.
- [ ] Record patch dates for CVE-2026-42897 (Jun), CVE-2026-62911 (Aug), CVE-2026-55007 (Sep), CVE-2026-118207 (Nov) and CVE-2026-56155 (Jul); check whether the Exchange Emergency Mitigation Service is enabled.
- [ ] Verify the status of the unverified items (CVE-2026-62911 and CVE-2026-96940) with MSRC; record the answer in the hunt notes.
- [ ] Confirm IIS/HttpProxy logs, Sysmon/EDR and AD FS auditing (Security 1200–1203 and SACLs on the key/DKM container) exist with ≥ 180 days retention.
- [ ] Identify normal admin accounts and change windows for Exchange and ADFS.

**Execution**
- [ ] Run Q1 and Q2 on all Exchange servers.
- [ ] Review IIS logs for the OWA/ECP/EWS patterns across the unpatched windows for each CVE.
- [ ] Search email for inbound Visio attachments (`EmailEvents`/message tracking) from external senders; review recipients.
- [ ] Run Q3 on every ADFS server; check certificate store and key ACLs and last rollover dates.
- [ ] Run Q4 and Q6; reconcile cloud federated sign-ins against ADFS logs.
- [ ] Run Q5 and review all mail export, impersonation and transport-rule changes.
- [ ] Review the ADFS relying-party trusts and claim rules against the last known-good export.
- [ ] Check Exchange servers for LSASS access and AD replication-style activity.
- [ ] Review AD permissions of the Exchange security groups (Exchange Trusted Subsystem, Exchange Windows Permissions) for unexpected rights.

**Close-out**
- [ ] Record: exploited server, first/last activity, webshell/tool paths, mailboxes accessed, ADFS certificate status.
- [ ] If any ADFS compromise is suspected, schedule double token-signing certificate rollover.
- [ ] Hand queries and confirmed indicators to detection engineering.
- [ ] Log outcome: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `w3wp.exe` Exchange pool → powershell | Health manager or Exchange admin tool with known script name | Parent is OWA/ECP pool, command line encoded, writes files |
| New `.aspx` in `owa\auth` | Written by Exchange setup/CU with change record | Written by w3wp or shell, not in the build's file list |
| Visio attachment | Known sender, normal business flow | External sender, many recipients, followed by process anomalies |
| ADFS cert access | ADFS service account/rollover process | Admin tool or script reading the key; export cmdlets |
| Federated sign-in without ADFS event | ADFS auditing not enabled, or session token reuse | Auditing is on, new IP/ASN, high-privilege app, forged MFA claim |
| `New-MailboxExportRequest` | Legal/eDiscovery ticket | No ticket, exports to web or temp paths |

## 9. If confirmed (first response)
- Isolate the Exchange server (keep volatile data); rebuild it rather than cleaning; apply the latest cumulative and security updates.
- Reset passwords for accounts that logged on to the server; treat the Exchange computer account's AD rights as compromised and reset them.
- On ADFS suspicion: roll over the token-signing and token-decrypting certificates twice (invalidates forged tokens), rotate the ADFS service account and DKM-protected secrets, review relying-party trusts; consider moving to cloud authentication.
- Revoke Entra sessions and refresh tokens for affected users (`Revoke-MgUserSignInSession`) and review OAuth grants.
- Remove malicious transport rules, forwarding, role assignments and mailbox permissions.
- Scope mail accessed (message/audit logs) and notify as required.
- Hunt for follow-on: DC access, RMM, ransomware precursors.

## 10. Detection engineering follow-up
- Analytic: shell child of an Exchange IIS worker or transport process (Q1); file writes to Exchange web paths (Q2).
- Analytic: AD FS key/DKM access by non-service accounts (Q3); cloud federated sign-in without ADFS issuance (Q4); federation setting changes (Q6).
- Analytic: ApplicationImpersonation or export assignments (Q5).
- Hardening: patch Exchange; enable the Exchange Emergency Mitigation Service and AMSI body scanning; restrict OWA/ECP external exposure (publish through a reverse proxy, deny `/ecp` externally); remove Exchange's excess AD permissions (Split permissions / shared permissions model review); migrate off ADFS or put it on Tier 0 isolation with HSM-protected token-signing keys; enable AD FS auditing; require compliant-device and MFA at Entra regardless of federated claims.

## 11. References
- https://www.redmondmag.com/articles/2026/06/09/microsoft-june-patch-tuesday-breaks-records.aspx
- https://www.malwarebytes.com/blog/bugs/2026/07/july-2026-patch-tuesday-fixes-622-microsoft-cves-including-three-zero-days
- https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-july-2026/
- https://outpost24.com/blog/microsoft-patch-tuesday-july-2026/
- https://thecybersecguru.com/exploits/cve-2026-96940-microsoft-exchange-vulnerability/ (unverified)
