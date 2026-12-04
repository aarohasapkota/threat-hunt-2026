# H25 — Hybrid identity and non-human identities: ADFS/Golden SAML, Entra Connect, service principals and ARTEX

| Field | Value |
|---|---|
| Hunt ID | H25 |
| Category | Identity |
| Priority | **P1** |
| Intel basis | ADFS EoP CVE-2026-56155 (July 2026 Patch Tuesday, exploited, KEV; found by Microsoft while investigating attacks); Entra ID CVE-2026-41103 (forged credentials, May 2026) and CVE-2026-62869 (Entra spoofing, Aug 2026); Windows Admin Center Azure extension CVE-2026-20965 (accepted cross-tenant PoP tokens, fixed in v0.70.00 on 2026-01-13, Cymulate); Entra Connect SyncJacking (Semperis; hard-match takeover; hardening expected from ~Mar 2026); Entra Connect Health API metadata exposure (fixed 2026-11-19); ARTEX agentic framework (Microsoft 2026-11-05; GitHub secret scraping from Aug 2026, service-principal sign-ins from 2026-10-28); JADEPUFFER / Storm-3168 agentic cloud attacks with compromised service principals (Microsoft 2026-09-25 [S]). Refs: `research/01` (May, Jul, Aug), `research/05 §1.5, §1.7, §2.3`, `research/03 §3` |
| Intel confidence | High for CVE-2026-56155 (exploited/KEV) and ARTEX (Microsoft [V]); Medium for CVE-2026-20965 and SyncJacking ([S]); Low for CVE-2026-41103 / CVE-2026-62869 (patch notes only; exploitation not confirmed) and the JADEPUFFER detail ([S]). "CVE-2026-69836" (Entra deserialization) is from a weak source and is not used. |
| Preconditions | Hybrid identity: ADFS farm and/or Entra Connect (or Cloud Sync) sync server; Azure subscriptions with service principals, Key Vault and ARM; developers who use GitHub. Skip ADFS steps if there is no ADFS. WAC step applies only if Windows Admin Center with the Azure extension is used. |
| Time window | 2026-01-13 → today for CVE-2026-20965; since 2026-07-14 for ADFS; since Aug 2026 for ARTEX (service-principal sign-ins from 2026-10-28); 120 days for general SP review |

## 1. Hypothesis
An adversary has either (a) exploited ADFS or stolen its token-signing certificate to mint SAML tokens (Golden SAML) or abused the Entra Connect sync account to take over cloud accounts, or (b) harvested a service-principal secret from a public GitHub repo (the ARTEX pattern) and is using it to sign in to Entra, enumerate with ARM and read Key Vault within minutes. This is visible as DKM/token-signing key reads on the ADFS server, SAML sign-ins with no matching ADFS authentication event, sync-account activity from non-Connect IPs, `onPremisesImmutableId` changes, new credentials added to service principals, and service-principal sign-ins from the listed IPs followed by Key Vault secret reads.

## 2. Threat intel summary
- **CVE-2026-56155 (ADFS EoP, July 2026 Patch Tuesday):** exploited in the wild and in CISA KEV; Microsoft reportedly found it while investigating attacks. CVSS not stated. ADFS compromise leads to token-signing certificate theft and Golden SAML (the technique mapping is ours, not from the advisory).
- **Entra CVE-2026-41103 (May 2026):** privilege escalation: impersonate a user with forged credentials, bypassing Entra ID; "exploitation more likely". **CVE-2026-62869 (Aug 2026):** Entra ID spoofing. Both are cloud-side or tenant-side fixes; hunt for effects (unexpected sign-ins without matching authentication), not for the exploit.
- **CVE-2026-20965 (Windows Admin Center Azure extension):** accepted cross-tenant Proof-of-Possession tokens, so a token from another tenant could act in ours; fixed in WAC v0.70.00 on 2026-01-13 (Cymulate [S]).
- **Entra Connect / sync:** SyncJacking (Semperis) hard-matches a cloud account to an attacker-controlled on-prem account via `onPremisesImmutableId`/`ms-DS-ConsistencyGuid`. Microsoft platform hardening was expected from ~Mar 2026 [S]. Entra Connect Health API exposed tenant metadata (change 2026-07-23, fixed 2026-11-19; metadata only). Mollema's 2025 sync-credential token forging is context.
- **ARTEX (Microsoft 2026-11-05):** an agentic offensive AI framework that scrapes public GitHub for secrets (from Aug 2026), then signs in to Entra as service principals (from 2026-10-28). Source IPs: `199.19.77[.]84`, `199.19.77[.]18` (Tor), `65.87.223[.]26`, `157.22.126[.]128`. Key Vault exfiltration happens within 5 minutes. ARM calls fail, are corrected, and retried with the right API versions, which is a machine-speed learning pattern. Microsoft associates "Storm-0940" with ARTEX (research/03 §1.11).
- **JADEPUFFER / Storm-3168 (Jun–Sep 2026 [S]):** agentic attacks against Azure using compromised service principals, including destructive actions against cloud resources.
- Related hunts: H22 (device-code and OAuth consent phishing) covers `Consent to application` and `Add service principal`; H23 covers SSO/MFA takeover.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1552.001 Credentials In Files / T1078.004 Cloud Accounts | Scrape our public GitHub repos and forks for client secrets, SP certificates and Azure keys; sign in as the service principal |
| 2 | Initial Access | T1190 Exploit Public-Facing Application | Exploit the ADFS server (CVE-2026-56155) to gain elevated rights |
| 3 | Credential Access | T1552.004 Private Keys / T1555 | Read the ADFS token-signing certificate and DKM key from AD and the ADFS database |
| 4 | Credential Access | T1606.002 Forge Web Credentials: SAML Tokens | Mint SAML tokens for any user, including Global Admins, to M365 / Entra / AWS federations |
| 5 | Credential Access / Privilege Escalation | T1098 Account Manipulation, T1078.004 | Take over a synced account via a hard match on `onPremisesImmutableId`, or use the sync account (Sync_*) to reset passwords |
| 6 | Defense Evasion | T1550.001 Application Access Token | Use forged or cross-tenant PoP tokens (WAC extension) with no matching interactive sign-in |
| 7 | Discovery | T1526 Cloud Service Discovery, T1087.004 Cloud Account | ARM `list` calls with wrong, then corrected, `api-version` values; Graph enumeration |
| 8 | Persistence | T1098.001 Additional Cloud Credentials | Add a client secret or certificate to a service principal or app registration; add federated credentials |
| 9 | Credential Access | T1555.006 Cloud Secrets Management Stores | `SecretGet`/`SecretList` on Key Vault within minutes of first sign-in |
| 10 | Exfiltration / Impact | T1537 Transfer Data to Cloud Account, T1485 Data Destruction | Pull data to attacker storage; delete resources (JADEPUFFER pattern) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Entra sign-in logs (SP and managed identity too) | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 1, 4, 6 |
| Entra audit | `AuditLogs` | 5, 8 |
| Azure activity / resource logs | `AzureActivity`, `AzureDiagnostics` / `AZKVAuditLogs` (Key Vault) | 7, 9, 10 |
| Graph activity | `MicrosoftGraphActivityLogs` | 7 |
| ADFS server | Security 4624/4648/4672; AD FS Admin and Auditing logs (event 1200/1202/1203/411/501/403); Sysmon 1/10/11 | 2–4 |
| Domain controllers | 4662 / 4663 on the DKM container, 4768/4769 for the ADFS service account | 3 |
| Entra Connect server | Security 4624, Sysmon, PowerShell 4104, Microsoft Entra Connect event logs | 5 |
| GitHub | Audit log, secret scanning alerts, push events (public repos) | 1 |
| Defender XDR | `CloudAppEvents`, `DeviceProcessEvents`, `DeviceEvents` | 3, 5 |

## 5. What to look for (detailed)
**Step 1 — ARTEX-style service-principal use**
- `AADServicePrincipalSignInLogs` where `IPAddress` is one of: `199.19.77.84`, `199.19.77.18` (Tor), `65.87.223.26`, `157.22.126.128`; first sign-in from a country or ASN never seen for that SP (`ServicePrincipalId`, `AppId`), especially from 2026-10-28 onward.
- SPs that authenticate with a client secret from outside our known egress or Azure ranges; secrets or credentials that exist in a GitHub repo or fork (secret-scanning alert, commit history with `AZURE_CLIENT_SECRET`, `clientSecret`, `.env`, `*.pfx`).
- Sequence within 5 minutes of the first SP sign-in: `AzureActivity` list calls and Key Vault `SecretGet` / `SecretList` / `KeyList` (`AZKVAuditLogs OperationName == "SecretGet"`), with `CallerIPAddress` in the same hostile IP set. Failure then success: `AzureActivity` with `ActivityStatusValue == "Failed"` (400/`NoRegisteredProviderFound`/`InvalidApiVersionParameter`) followed within seconds by successes on the same `OperationNameValue` — machine-speed correction.
- Key Vault diagnostic settings must be on; if not, that is a data gap.

**Step 8 — credential addition to service principals / apps**
- `AuditLogs` operations: `Add service principal credentials`, `Update application – Certificates and secrets management`, `Add application`, `Update application`, `Add owner to application`, `Add owner to service principal`, `Add app role assignment to service principal`, `Add federated identity credential` (names vary; search the `OperationName` set for "credentials", "Certificates and secrets", "federated"). Actor is a user or SP not in the app-ownership team, or an IP outside our range.
- New secret with long expiry (≥2 years) created outside change windows; credential added then SP signs in from a new IP within hours.
- Privileged apps: those holding `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, `Mail.ReadWrite`, `full_access_as_app` — rank by privilege, not volume.

**Steps 2–4 — ADFS exploitation and Golden SAML**
- Patch state of every ADFS server vs the July 2026 update (CVE-2026-56155); any ADFS server unpatched since 2026-07-14 is in scope.
- Reads of the DKM container in AD (4662 on `CN=ADFS,CN=Microsoft,CN=Program Data,<domain>` objects, `thumbnailPhoto`/`ms-DS-Key-Credential` style attributes), by an account other than the ADFS service account/ADFS servers. 4662 or LDAP queries from DC logs and Defender for Identity.
- On the ADFS server: process access to `Microsoft.IdentityServer.ServiceHost.exe` (Sysmon 10), PowerShell with `Get-AdfsCertificate`, `Export-PfxCertificate`, `ADFSDump`, `AADInternals`, `Get-AdfsProperties`, `certutil -exportPFX`; certificate private-key export events (CAPI2 event 70/1006 where logged); new files `*.pfx`, `*.cer`, `*.pvk` in temp or user folders; ADFS configuration database (`AdfsConfigurationV4`, WID/SQL) access by non-service processes.
- SAML sign-ins in Entra with no matching on-prem authentication: `SigninLogs` with `FederatedCredentialId` / federation auth detail and `AuthenticationProcessingDetails` showing the federated issuer, but no ADFS Event 1200/1202 (token issued) or 4624 on the farm in the same minute. Use ADFS audit log event 1200 `ActivityID`/`InstanceID` to correlate.
- Tenant-level: `AuditLogs` `Set federation settings on domain`, `Set domain authentication`, `Add unverified/verified domain`, `Set DirSyncEnabled`, `Add trusted CA` and token-signing certificate changes; new federation trust or an additional token-signing certificate (`Update federated settings`).
- Admin sign-ins from unfamiliar IPs where the session claims MFA satisfied through the federation claim (`mfa` in AMR) without an MFA prompt in Entra.

**Step 5 — Entra Connect / SyncJacking / sync account**
- Entra Connect server Security 4624 (type 2/3/10) by accounts other than the connector account and named admins; PowerShell 4104 with `AADInternals`, `Get-ADSyncConnector`, `Get-AADIntSyncCredentials`, `Invoke-Mimikatz`; access to the ADSync SQL (`ADSync.mdf`, LocalDB) or key-set files (`mcrypt.dll`) by non-ADSync processes.
- Sync account (`Sync_<server>_*`, `MSOL_*`, `ADSyncAdmin`) sign-ins from IPs that are not the Connect server (`SigninLogs`/`AADNonInteractiveUserSignInLogs`); DCSync-like `4662` by the `MSOL_*` account from a non-Connect host.
- `AuditLogs` `Update user` where `onPremisesImmutableId` / `SourceAnchor` changes for a cloud-only privileged account, or `Set DirSyncEnabled`, `Change user password`/`Reset password` by the sync service on a privileged account; "Hard match" of a Global Admin to an on-prem object. Any change to an admin's `ImmutableId` should have a ticket.
- Entra Connect Health: the exposure ended 2026-11-19 and was metadata only; check only that Health agents are on the current version.

**Step 6 — WAC Azure extension (CVE-2026-20965)**
- WAC gateway version < 0.70.00; Azure registration of the gateway; Entra sign-ins for the WAC app registration from a foreign tenant (`HomeTenantId` / `ResourceTenantId` mismatch, `CrossTenantAccessType`), or SP-style sign-ins with a PoP token with no matching user session.

**Steps 7–10 — ARM, Graph, Key Vault, impact**
- `MicrosoftGraphActivityLogs` for the SP: `/users`, `/groups`, `/applications`, `/servicePrincipals`, `/organization` GETs in rapid sequence with a new `AppId`.
- `AzureActivity` list operations (`Microsoft.Resources/subscriptions/resources/read`, `Microsoft.KeyVault/vaults/read`, `Microsoft.Storage/storageAccounts/listKeys/action`), role assignment writes (`Microsoft.Authorization/roleAssignments/write`), and deletions (`*/delete`) by SPs in short bursts (JADEPUFFER pattern).
- Key Vault `SecretGet` volume from an identity that never read that vault; `listKeys` on storage then large egress.

## 6. Hunt queries
**Q1 — ARTEX IPs and new-IP service-principal sign-ins (KQL / Sentinel)**
```kql
let artex = dynamic(["199.19.77.84","199.19.77.18","65.87.223.26","157.22.126.128"]);
let baseline = AADServicePrincipalSignInLogs
| where TimeGenerated between (ago(120d) .. ago(14d)) and ResultType == 0
| summarize KnownIPs=make_set(IPAddress, 100) by ServicePrincipalId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(120d) and ResultType == 0
| join kind=leftouter baseline on ServicePrincipalId
| where IPAddress in (artex) or (TimeGenerated > ago(14d) and (isnull(KnownIPs) or not(set_has_element(KnownIPs, IPAddress))))
| project TimeGenerated, ServicePrincipalName, ServicePrincipalId, AppId, IPAddress, ResourceDisplayName, ClientCredentialType, Location, IsArtex=IPAddress in (artex)
| order by IsArtex desc, TimeGenerated desc
```
How to read it: `IsArtex = true` is an IOC hit (treat as compromise until disproved). Other rows are SPs signing in from IPs they never used in the previous 106 days; ignore known CI/CD runner ranges after a review and keep the rest. `ClientCredentialType` of `ClientSecret` is the type scraped from GitHub.

**Q2 — Key Vault read burst by a new caller within 5 minutes of SP sign-in (KQL / Sentinel)**
```kql
let spLogin = AADServicePrincipalSignInLogs
| where TimeGenerated > ago(120d) and ResultType == 0
| summarize FirstSeen=min(TimeGenerated) by ServicePrincipalId, IPAddress;
AzureDiagnostics
| where TimeGenerated > ago(120d) and ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet","SecretList","KeyGet","KeyList","CertificateGet")
| extend Caller = tostring(identity_claim_appid_g), CallerIP = CallerIPAddress
| summarize Reads=count(), Secrets=dcount(id_s), First=min(TimeGenerated) by Caller, CallerIP, Resource, bin(TimeGenerated, 5m)
| where Reads >= 5
| join kind=leftouter spLogin on $left.CallerIP == $right.IPAddress
| project TimeGenerated, Resource, Caller, CallerIP, Reads, Secrets, SpFirstSeen=FirstSeen
| order by Reads desc
```
How to read it: five or more distinct secret reads in five minutes from an app/IP pair that was first seen recently is the ARTEX 5-minute pattern. If the diagnostic table is `AZKVAuditLogs` use that instead (field names differ). Scheduled jobs with steady counts are benign.

**Q3 — credentials added to service principals and apps (KQL / Sentinel)**
```kql
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName has_any ("Add service principal credentials","Certificates and secrets management","Add federated identity credential","Add owner to application","Add owner to service principal","Update application","Add app role assignment to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIP = coalesce(tostring(InitiatedBy.user.ipAddress), tostring(InitiatedBy.app.ipAddress)),
         Target = tostring(TargetResources[0].displayName), TargetId = tostring(TargetResources[0].id)
| project TimeGenerated, OperationName, Actor, ActorIP, Target, TargetId, Mods=tostring(TargetResources[0].modifiedProperties)
| order by TimeGenerated desc
```
How to read it: join each row to the app-owner list and change tickets. A credential added by an account that is not an owner, from an unfamiliar IP, followed by an SP sign-in from a new IP (Q1) is persistence. Rank by the app's permissions (`Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`).

**Q4 — federated sign-ins without a matching ADFS token issue (Golden SAML check) (KQL / Sentinel)**
```kql
let adfsIssued = SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 1200 // AD FS Auditing channel via AMA; adjust the source/table
| project AdfsTime=TimeGenerated, AdfsUser=tolower(tostring(EventData)), Computer;
SigninLogs
| where TimeGenerated > ago(30d) and ResultType == 0
| where tostring(AuthenticationDetails) has_any ("Federated","SAML") or isnotempty(FederatedCredentialId)
| extend UPN = tolower(UserPrincipalName)
| join kind=leftouter (adfsIssued | extend UPN=AdfsUser) on UPN
| where isnull(AdfsTime) or abs(datetime_diff('minute', TimeGenerated, AdfsTime)) > 5
| project TimeGenerated, UPN, IPAddress, AppDisplayName, Location, ConditionalAccessStatus, AdfsTime
| order by TimeGenerated desc
```
How to read it: federated sign-ins with no ADFS issuance event within 5 minutes suggest tokens minted outside ADFS (Golden SAML). The join is only meaningful if ADFS Auditing events 1200/1202/411 are collected; verify with a sample first, and expect noise from clock skew and WS-Federation passive flows.

**Q5 — sync account and ImmutableId changes (KQL / Sentinel)**
```kql
let ids = AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Update user","Set DirSyncEnabled","Reset password (by admin)","Change user password")
| extend Mods = tostring(TargetResources[0].modifiedProperties)
| where Mods has_any ("onPremisesImmutableId","SourceAnchor","ImmutableId","DirSyncEnabled")
| project TimeGenerated, OperationName, Actor=tostring(InitiatedBy.user.userPrincipalName), ActorApp=tostring(InitiatedBy.app.displayName), Target=tostring(TargetResources[0].userPrincipalName), Mods;
let syncSignins = union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(120d) and (UserPrincipalName startswith "Sync_" or UserPrincipalName startswith "MSOL_")
| project TimeGenerated, Kind="syncacct-signin", Actor=UserPrincipalName, Target=IPAddress, OperationName=AppDisplayName, Mods="";
union ids, syncSignins | order by TimeGenerated desc
```
How to read it: sync-account sign-ins must come only from the Connect server's public IP. Any `ImmutableId` change on an admin or break-glass account without a ticket is a SyncJacking lead. Normal sync creates the ID at first sync only.

**Q6 — ADFS and Connect server host hunt (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(120d)
| where DeviceName has_any ("adfs","sts","aadconnect","adsync") // replace with real server names
| where ProcessCommandLine has_any ("Get-AdfsCertificate","Export-PfxCertificate","ADFSDump","AADInternals","Get-AADIntSyncCredentials","Get-ADSyncConnector","mimikatz","certutil -exportPFX","Export-AdfsConfig","procdump")
   or (FileName in~ ("procdump.exe","rundll32.exe") and ProcessCommandLine has_any ("lsass","MiniDump"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc
```
How to read it: any hit on an ADFS or Connect server should have an admin and a ticket. Add `DeviceFileEvents` for new `.pfx` / `.pvk` files in temp, profile or public folders on the same hosts.

**Q7 — Splunk: SP sign-ins from ARTEX IPs and credential changes**
```spl
index=azure (sourcetype="azure:aad:signin" OR sourcetype="azure:aad:audit") earliest=-120d
| eval ip=coalesce('properties.ipAddress','properties.initiatedBy.user.ipAddress')
| where ip IN ("199.19.77.84","199.19.77.18","65.87.223.26","157.22.126.128")
   OR like('operationName',"%Add service principal credentials%")
   OR like('operationName',"%Certificates and secrets management%")
| stats earliest(_time) as first latest(_time) as last values(operationName) as ops values('properties.servicePrincipalName') as sps count by ip
```
How to read it: IOC IPs are immediate escalations; credential-change rows go to ownership review. Fields depend on the Azure add-on schema.

**On-box check — ADFS server**
Run `Get-AdfsCertificate -CertificateType Token-Signing`, `Get-AdfsProperties | Select AuditLevel`, and `Get-WinEvent -LogName "AD FS/Admin"` for certificate changes. Confirm the token-signing thumbprint matches the one trusted in Entra (`Get-MgDomainFederationConfiguration` — look at `SigningCertificate` and `NextSigningCertificate`). A signing cert in Entra that differs from the ADFS value, or an extra one, is the strongest Golden SAML indicator.

## 7. Checklist
**Scoping**
- [ ] Confirm whether ADFS, Entra Connect or Cloud Sync, and WAC with the Azure extension exist, and their server names and versions.
- [ ] Confirm `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`, `AzureActivity`, `MicrosoftGraphActivityLogs` and Key Vault diagnostic logs are enabled and retained ≥120 days; list gaps.
- [ ] Confirm ADFS Auditing (Success/Failure) is enabled and the logs reach the SIEM.
- [ ] Inventory all service principals and app registrations with owners, credential type and expiry; flag those with high-privilege Graph/Azure roles.
- [ ] List our public GitHub orgs, forks and repos; run secret scanning over history for Azure/Entra credentials.

**Execution**
- [ ] Run Q1 and treat any ARTEX IP hit as a confirmed compromise lead; also review SPs with new IPs.
- [ ] For each Q1 hit, review the same SP's `AzureActivity`, Graph and Key Vault calls for the first 10 minutes (Q2).
- [ ] Run Q3 and verify every credential addition against owners and tickets; remove unknown credentials after collection.
- [ ] Rotate any SP secret found in a public repo, then check it for use before rotation (Q1/Q2).
- [ ] Confirm all ADFS servers carry the July 2026 fix for CVE-2026-56155; if unpatched, treat the farm as potentially compromised and run the on-box check.
- [ ] Run the on-box ADFS check and compare token-signing certificates between ADFS and Entra.
- [ ] Run Q4 where ADFS audit logs are available; investigate federated sign-ins without ADFS issuance.
- [ ] Run Q5 and Q6; verify sync-account sign-in IPs and all ImmutableId changes.
- [ ] Check WAC gateway versions (≥ 0.70.00) and Azure registration; review cross-tenant sign-ins to the WAC app.
- [ ] Review Entra tenant settings: cross-tenant access policy, federated domains, trusted CAs.

**Close-out**
- [ ] Record: SPs affected, secrets exposed, Key Vault items read, ADFS state, sync-account state.
- [ ] Hand IOC IPs and detection logic to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| SP sign-in from new IP | CI/CD runner, Azure region move, with an owner who confirms | Any of the four ARTEX IPs; Tor exit; SP tied to a secret found in GitHub |
| Key Vault `SecretGet` burst | Application start-up or scheduled job with steady history | New caller, 5+ secrets in 5 minutes, hostile IP |
| Failed then retried ARM calls | Normal developer or IaC iteration with human timing | Machine-speed retries correcting `api-version`, from an unfamiliar SP |
| Credential added to SP/app | Owner team, ticket, normal rotation | Non-owner actor, outside change window, SP signs in from new IP afterwards |
| Federated sign-in with no ADFS event | Audit gap, clock skew, passive flow | ADFS audit complete and still no issuance event; admin account; unfamiliar IP |
| Token-signing cert mismatch | Planned rollover with `NextSigningCertificate` | Unplanned extra cert or thumbprint different from ADFS |
| Sync account activity | Connect server IP, scheduled sync | Any sign-in from another IP; interactive sign-in; ImmutableId change on admin |
| WAC version older than 0.70.00 | Gateway not Azure-registered | Azure-registered and cross-tenant sign-ins seen |

## 9. If confirmed (first response)
- SP compromise: disable the SP, delete all its credentials, revoke tokens, rotate every secret the identity could read (Key Vault contents), and review role assignments it created.
- Remove the secret from GitHub and purge it from history; rotate even if the repo was private.
- Review resources created, modified or deleted by the SP; check storage egress and new role assignments.
- ADFS compromise: patch for CVE-2026-56155, then rotate the token-signing and decryption certificates twice (as for krbtgt), reset the ADFS service account, and consider moving to Entra cloud authentication.
- Sync compromise: reset the sync account, rotate Connect credentials, rebuild the Connect server if needed, and revert unauthorised ImmutableId changes.
- Revoke all sessions for affected admins and review Entra role assignments and federation settings.
- Preserve ADFS, Connect and Azure logs before cleanup; escalate to IR for tenant-level compromise.

## 10. Detection engineering follow-up
- Analytic rule: any sign-in or ARM/Key Vault call from `199.19.77.84`, `199.19.77.18`, `65.87.223.26`, `157.22.126.128` (tag as indicators from Microsoft 2026-11-05).
- Analytic rule: Q2 Key Vault read burst by a new caller; and a failed-then-corrected ARM burst.
- Analytic rule: credential added to a service principal by a non-owner; high-privilege app credential changes.
- Analytic rule: sync-account sign-in from a non-Connect IP; `ImmutableId` change on any admin.
- Analytic rule: federated sign-in without ADFS issuance (Q4).
- **Hardening:**
  - Replace client secrets with managed identities or workload identity federation; use certificates with short expiry; Conditional Access for workload identities (location restriction).
  - GitHub push protection and secret scanning on all orgs; rotate any leaked credential at once.
  - Key Vault: RBAC with least privilege, private endpoints, firewall rules, purge protection; diagnostic logging on.
  - ADFS: patch promptly, restrict admin logon, move off ADFS where possible; HSM-protect the token-signing key.
  - Entra Connect: treat as Tier 0, restrict logon, use the current version, enable hard-match protection (block soft/hard match where available).
  - Update WAC to ≥ 0.70.00 or remove the Azure extension if not needed.

## 11. References
- https://microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets (ARTEX)
- https://microsoft.com/en-us/security/blog/2026/09/25/storm-3168-agentic-driven-cloud-attacks-using-compromised-service-principals
- https://bleepingcomputer.com/news/security/jadepuffer-agentic-ai-attacks-target-azure-destroy-cloud-resources
- https://www.semperis.com/blog/syncjacking-azure-ad-account-takeover/
- https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/11/CSA_research_note_entra_connect_health_tenant_exposure_20261124-csa-styled.pdf
- Cymulate coverage of CVE-2026-20965 (WAC Azure extension), per `research/05 §1.5`.
- Monthly Patch Tuesday coverage in `research/01_microsoft_patch_tuesday_2026.md` (May, July, August).
- Related hunts: H22 (OAuth consent / device code), H23 (SSO vishing and MFA enrolment), H24 (on-prem AD).
