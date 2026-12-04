# H29 — Intune / MDM / admin-plane weaponization (mass remote wipe, Stryker pattern)

| Field | Value |
|---|---|
| Hunt ID | H29 |
| Category | Cloud / SaaS |
| Priority | **P1** |
| Intel basis | Stryker (8-K/A 2026-04-09, identified Mar 11 2026): tens of thousands of devices remotely wiped, multi-day disruption; reported (not confirmed by Stryker) compromised Intune / Global Admin account, Intune remote wipe, no malware; attributed to Handala (Iran-linked, per US government via TechCrunch). Vectra Handala playbook write-up. RMM abuse as destructive/delivery channel (Huntress +277% YoY, RustDesk/Atera to ransomware in 1-2 h). Refs: `research/04 §1a, §5`, `research/05 §4.2, §4.3` |
| Intel confidence | Medium: Stryker facts come from the 8-K plus press (TechRadar, Vectra); initial access vector not confirmed; Handala attribution via TechCrunch |
| Preconditions | We use Intune (or another MDM such as Workspace ONE/Jamf/Kandji) managing laptops, phones or servers; Entra ID Global/Intune Administrators exist; or we run RMM tools able to push commands to many endpoints |
| Time window | 2026-03-01 → today for admin changes; 30 days for wipe-action baselines. Keep 180 days if the log retention allows |

## 1. Hypothesis
An adversary (Handala-style wiper operator or an extortion crew) has taken over a Global Administrator, Intune Administrator or Cloud Device Administrator account (or a service principal with `DeviceManagementManagedDevices.PrivilegedOperations.All`) and is about to issue, or has issued, bulk wipe/retire/delete commands to managed devices, with no malware on the endpoints. It would be visible as admin sign-ins from unusual locations, new privileged role assignments or accounts, then a burst of `wipe` / `retire` / `delete` Intune audit events and Graph calls.

## 2. Threat intel summary
- **Stryker (identified 2026-03-11):** tens of thousands of devices remotely wiped, multi-day disruption, material to Q1 results. Reported root cause: a compromised Intune/Global Admin account; the destructive action was an Intune remote wipe, with no malware needed. Stryker has not confirmed the vector.
- **Actor:** Handala, Iran-linked (US government statement via TechCrunch). Vectra describes its playbook (destructive, hack-and-leak, uses legitimate admin tools).
- **Pattern:** admin-plane tools (Intune, Entra admin roles, RMM) deliver destruction at tenant scale without EDR-visible payloads; the wipe is a legitimate MDM action executed by the device's management client.
- **Research mapping:** T1485, T1561, T1078.004, T1098 (`research/04 §5`); hunt signals listed: new Global Admin creation, mass wipe or retire actions, admin sign-ins from new geos; recommendation is multi-admin approval.
- **RMM as parallel channel:** RustDesk/Atera can go from install to ransomware in 1-2 h; multiple RMMs on one host; ScreenConnect delayed use (Feb click, July login) [S]. The same pattern applies if attackers push scripts or uninstall security tools through an RMM console.
- **Helpdesk-impersonation entry:** Teams + Quick Assist impersonation (Microsoft 2026-03-16, 2026-09-02) is a possible way to reach an admin workstation, but there is no source linking it to Stryker.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1078.004 Cloud Accounts | Sign in to Entra/Intune as a compromised admin (phish/AiTM/infostealer, password reuse); vector for Stryker not confirmed |
| 2 | Discovery | T1087.004 Cloud Account | Graph/portal enumeration of admins, groups, device counts (`deviceManagement/managedDevices`) |
| 3 | Persistence | T1136.003 Create Cloud Account | Create a new Global Admin or Intune Administrator account, or add a rogue app registration |
| 4 | Privilege Escalation | T1098.003 Additional Cloud Roles | Assign Global Administrator / Intune Administrator / Cloud Device Administrator via PIM or direct |
| 5 | Defense Evasion / Execution | T1072 Software Deployment Tools | Use Intune scripts, Win32 apps or remote actions (and RMM consoles) to reach endpoints |
| 6 | Impact | T1561 Disk Wipe | Intune "Wipe" on all/many devices; "Retire" and "Delete" to strip management |
| 7 | Impact | T1485 Data Destruction | Mass wipe of phones and laptops, including BYOD and servers managed by Intune |
| 8 | Impact | T1531 Account Access Removal | Remove admins, reset passwords, lock out incident responders |
| 9 | Execution | T1219 Remote Access Software | If Intune is hardened, use RMM (Atera, ScreenConnect, RustDesk) to push destructive scripts |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Entra audit logs | `AuditLogs` (role assignments, user create, PIM) | 3, 4 |
| Entra sign-in logs | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 1 |
| Intune audit and operational logs | `IntuneAuditLogs`, `IntuneOperationalLogs`, `IntuneDeviceComplianceOrg` (diagnostic setting to Log Analytics) | 5-8 |
| Microsoft Graph activity logs | `MicrosoftGraphActivityLogs` | 2, 6 |
| Defender XDR | `CloudAppEvents`, `IdentityDirectoryEvents`, `DeviceEvents` | 1, 6 |
| RMM console audit | Vendor logs | 9 |
| Endpoint | `DeviceProcessEvents` (reset/wipe client behaviour), event log `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin` | 6 (victim side) |

## 5. What to look for (detailed)
**Step 1 — admin sign-ins**
- `SigninLogs` for users holding Global Administrator, Intune Administrator, Cloud Device Administrator, Privileged Role Administrator: first-time countries, hosting ASNs, new user agent, a sign-in without managed/compliant device, `ConditionalAccessStatus` = notApplied, MFA satisfied by "previously satisfied" token claim.
- Sign-ins to "Microsoft Intune portal" / "Microsoft Intune Enrollment" / "Microsoft Graph Command Line Tools" / "Graph Explorer" application IDs by admins.
- Spike of failed sign-ins (50126, 50053) for the admin accounts preceding success, or a legitimate admin whose password was reset shortly before.

**Step 3-4 — admin creation and role changes**
- `AuditLogs` `OperationName`: `Add user`, `Add member to role`, `Add eligible member to role` (PIM), `Add scoped member to role`, `Update user`, `Reset password (by admin)`, `Add service principal`, `Update application – Certificates and secrets management`, `Add app role assignment to service principal` (Intune/Graph permissions).
- Role template IDs of interest: Global Administrator `62e90394-69f5-4237-9190-012177145e10`, Intune Administrator `3a2c62db-5318-420d-8d74-23affee5d9d5`, Cloud Device Administrator `7698a772-787b-4ac8-901f-60d6b08affd2`.
- Account created and role-assigned within minutes by a different admin; account names mimicking service accounts; creation outside change windows.

**Step 5-8 — Intune actions**
- `IntuneAuditLogs` fields: `OperationName` like "wipe ManagedDevice", "retire ManagedDevice", "delete ManagedDevice", "remoteLock", "resetPasscode", "bulkWipe"; `ActivityType`; `Actor` UPN or app ID; `TargetObjectIds` count. Burst threshold: more than 10 wipe/retire/delete actions per actor within 15 minutes, or any all-devices-in-group action.
- Graph calls (`MicrosoftGraphActivityLogs`): `POST /deviceManagement/managedDevices/{id}/wipe`, `/retire`, `/cleanWindowsDevice`, `/rebootNow`, `/deviceManagement/managedDevices/bulkWipe`(beta) , `/deviceManagement/windowsAutopilotDeviceIdentities` deletes, `DELETE /deviceManagement/managedDevices/{id}`. Many calls with `RequestUri` varying by device id, same token, hosting IP.
- Intune configuration changes just before: new compliance policy that marks all devices noncompliant, new PowerShell script/remediation assigned to "All devices", new Win32 app deployments, removal of device-category scope tags or admin scope tags (RBAC), and changes to "Enrollment restrictions".
- Devices going offline en masse: Intune `lastSyncDateTime` stops for many devices, then devices re-appear as "Not registered/Out of box" in Autopilot (wiped devices boot to OOBE). Helpdesk tickets of devices at OOBE or showing the "reset" screen.
- Windows client side: `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin` events around remote wipe; `DeviceProcessEvents` showing `deviceenroller.exe`, `omadmclient.exe`, `SystemResetPlatform` / `systemreset.exe` / `RemoteWipe` MDM CSP actions (`./Vendor/MSFT/RemoteWipe/doWipe`) on many hosts within minutes.

**Step 9 — RMM as destructive channel**
- RMM console audit: script execution against "all" endpoints; new technician account; agent uninstalls of EDR; first-time install of a second RMM (`ScreenConnect.ClientService.exe`, `AteraAgent.exe`, `rustdesk.exe`, `AnyDesk.exe`) on servers (Sysmon 1, 7045); script content containing `format`, `cipher /w`, `Remove-Item -Recurse`, `diskpart`.

**Prevention-state checks**
- Intune "Multi Admin Approval" (access policies) enabled for wipe/retire/delete/script/app; Conditional Access for admin roles requiring phishing-resistant MFA and compliant device; PIM for Global/Intune Admin; break-glass accounts monitored.

## 6. Hunt queries
**Q1 — bursts of Intune wipe/retire/delete by one actor (KQL / Sentinel)**
```kql
IntuneAuditLogs
| where TimeGenerated > ago(120d)
| where OperationName has_any ("wipe","retire","delete ManagedDevice","bulk","cleanWindows")
| extend Actor = tostring(parse_json(Properties).Actor.UPN), ActorApp = tostring(parse_json(Properties).Actor.ApplicationName), IP = tostring(parse_json(Properties).Actor.IPAddress)
| summarize Actions=count(), Ops=make_set(OperationName, 10), First=min(TimeGenerated), Last=max(TimeGenerated), IPs=make_set(IP, 5) by Actor, ActorApp, bin(TimeGenerated, 15m)
| where Actions >= 5
| order by Actions desc
```
How to read: any actor with 5+ destructive actions per 15 min. Compare to the ticketed device-refresh or offboarding batches. Property names vary; look at a sample `Properties` JSON first.

**Q2 — privileged role assignment and new admin accounts (KQL)**
```kql
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Add member to role","Add eligible member to role","Add scoped member to role","Add user","Reset password (by admin)","Add service principal credentials","Add app role assignment to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), IP = tostring(InitiatedBy.user.ipAddress)
| extend Target = tostring(TargetResources[0].userPrincipalName), RoleName = tostring(TargetResources[0].displayName)
| where RoleName has_any ("Global Administrator","Intune Administrator","Cloud Device Administrator","Privileged Role Administrator","Privileged Authentication Administrator") or OperationName in ("Add user","Reset password (by admin)")
| project TimeGenerated, OperationName, Actor, IP, Target, RoleName, Result
| order by TimeGenerated desc
```
How to read: each Global/Intune admin assignment needs a PIM request or ticket. An `Add user` followed within an hour by `Add member to role` on the same target is the Stryker-type admin creation to investigate.

**Q3 — Graph wipe/retire calls (KQL; needs MicrosoftGraphActivityLogs)**
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(60d)
| where RequestMethod in ("POST","DELETE")
| where RequestUri has_any ("/deviceManagement/managedDevices","/deviceManagement/windowsAutopilotDeviceIdentities","/bulkWipe") and RequestUri has_any ("/wipe","/retire","/cleanWindowsDevice","/bulkWipe") or (RequestMethod=="DELETE" and RequestUri has "managedDevices")
| summarize Calls=count(), Devices=dcount(RequestUri), IPs=make_set(IPAddress, 5), Apps=make_set(AppId, 5) by UserId, ServicePrincipalId, bin(TimeGenerated, 15m)
| where Calls >= 5
| order by Calls desc
```
How to read: same as Q1 but at API level; catches service principals and scripts that bypass the portal. Unknown `AppId` with `PrivilegedOperations` is critical.

**Q4 — admin sign-ins from new locations (KQL)**
```kql
let admins = IdentityInfo | where AssignedRoles has_any ("Global Administrator","Intune Administrator","Cloud Device Administrator") | distinct AccountUPN;
let hist = SigninLogs | where TimeGenerated between (ago(90d) .. ago(7d)) | where UserPrincipalName in~ (admins) | summarize Known=make_set(tostring(LocationDetails.countryOrRegion)) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == 0 and UserPrincipalName in~ (admins)
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=leftouter hist on UserPrincipalName
| where isnull(Known) or not(set_has_element(Known, Country))
| project TimeGenerated, UserPrincipalName, Country, IPAddress, AppDisplayName, DeviceDetail, ConditionalAccessStatus, AutonomousSystemNumber
```
How to read: admins from a country never seen in 90 days; unmanaged device or `ConditionalAccessStatus` notApplied raises severity.

**Q5 — mass device-side wipe indicators (Defender XDR)**
```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("DeviceWipe","RemoteWipe") or AdditionalFields has "doWipe" or InitiatingProcessFileName in~ ("deviceenroller.exe","omadmclient.exe") and FileName in~ ("systemreset.exe")
| summarize Hosts=dcount(DeviceId), First=min(Timestamp), Last=max(Timestamp) by bin(Timestamp, 15m)
| where Hosts >= 5
```
How to read: many hosts running reset within minutes. ActionType names vary; also check `DeviceProcessEvents` for `systemreset.exe`. If Defender sensors go silent after the wipe, absence of heartbeat in `DeviceInfo` for many devices in the same window is the evidence.

**Q6 — Splunk: Entra audit for role changes then Intune actions**
```spl
index=azure (sourcetype="azure:aad:audit" OR sourcetype="azure:intune:audit")
| eval kind=case(match(operationName,"(?i)Add member to role|Add user|eligible"),"admin",match(operationName,"(?i)wipe|retire|delete.*managed"),"destroy")
| where isnotnull(kind)
| bin _time span=30m
| stats count by _time, kind, initiatedBy.user.userPrincipalName
| xyseries _time kind count
| where admin>0 AND destroy>=5
```
How to read: windows where admin changes and wipe bursts coincide. Sourcetypes depend on your Azure add-on.

## 7. Checklist
**Scoping**
- [ ] Confirm which MDMs/RMMs are in use and how many devices each can wipe or script.
- [ ] Enumerate holders of Global Administrator, Intune Administrator, Cloud Device Administrator and Intune RBAC custom roles with wipe permission; flag any non-human or stale holder.
- [ ] Confirm `IntuneAuditLogs` and `MicrosoftGraphActivityLogs` diagnostic settings export to Log Analytics; if not, enable now and note the gap.
- [ ] Check whether Multi Admin Approval is on for wipe/retire/delete, and whether CA enforces phishing-resistant MFA and compliant device for admin roles.
- [ ] Inventory app registrations with `DeviceManagementManagedDevices.PrivilegedOperations.All` or `DeviceManagementConfiguration.ReadWrite.All`.

**Execution**
- [ ] Run Q2 and verify every privileged role grant and admin account creation since 2026-03-01 against PIM/tickets.
- [ ] Run Q4 for admin sign-ins from new countries/ASNs; investigate non-compliant device sign-ins.
- [ ] Run Q1 and Q3 over the full retention window; reconcile large batches with approved lifecycle events.
- [ ] Run Q5 for any simultaneous reset events; list devices wiped without a ticket.
- [ ] Review Intune changes: scripts/apps assigned to All Devices, compliance policy edits, RBAC scope-tag changes.
- [ ] Review app registrations and service principals with Intune write/privileged permissions; check credential add dates.
- [ ] Review RMM consoles: technician accounts, script runs, agent installs in the last 90 days.
- [ ] Check break-glass account sign-ins; they should be zero.
- [ ] Check that offboarding/lost-device wipes by helpdesk are individually ticketed.

**Close-out**
- [ ] Record: privileged accounts reviewed, anomalies found, controls missing.
- [ ] Open tickets to enable Multi Admin Approval and CA gaps.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Burst of wipe/retire actions | Ticketed refresh/offboarding batch from a named helpdesk/engineer, corporate IP | Actor is an admin that rarely uses Intune, hosting IP, devices across groups, no ticket |
| New Global/Intune admin | PIM-approved, named person, change ticket | Created by another admin session from new IP; account then wipes or resets others |
| Admin sign-in from new country | Travel confirmed with the admin | Hosting ASN, non-compliant device, followed by role changes |
| App with PrivilegedOperations | Registered by Intune team for a documented automation | Created recently, secret added from new IP, unknown publisher |
| RMM script to all hosts | Planned patching job with signed script | New technician, script includes disk-wipe or EDR uninstall |

## 9. If confirmed (first response)
- Immediately remove the actor's roles and sessions: disable account, revoke refresh tokens, reset password, remove rogue admin accounts and app credentials. Do this before they issue further wipes.
- Use Intune/Entra access policies to block wipe; if a wipe is in progress, remove the Intune service principal permission or suspend admin RBAC role assignments; consider temporary tenant-level CA block for all but break-glass.
- Take stock of wiped devices; wiped devices need re-imaging via Autopilot; prepare recovery and communication to staff (the out-of-band channel must not rely on affected devices).
- Preserve Intune, Entra audit and Graph logs.
- Rotate Global Admin and break-glass credentials via a trusted clean workstation.
- Notify legal, exec comms, regulators (8-K Item 1.05 if material) and law enforcement; Iran-linked actor context for government contacts.
- Review RMM consoles and revoke technician access.

## 10. Detection engineering follow-up
- Rule: Q1 >= 5 wipe/retire/delete per actor per 15 minutes (high), >= 25 critical with auto-response (disable account).
- Rule: Q2 new Global/Intune admin or role assignment outside PIM.
- Rule: admin sign-in from new country/non-compliant device (Q4).
- Rule: Graph PrivilegedOperations calls by app not on allow-list (Q3).
- **Hardening:** Intune Multi Admin Approval for wipe/retire/delete; PIM with approval for Global and Intune Admin; phishing-resistant MFA and compliant-device CA for admin roles; separate cloud-only admin accounts; Intune RBAC scoping (scope tags/groups) so no single role can wipe all devices; restrict bulk device actions; tested recovery (Autopilot re-provisioning); monitor break-glass.

## 11. References
- https://www.techradar.com/pro/security/stryker-hackers-allegedly-wiped-tens-of-thousands-of-devices-without-using-any-malware
- https://www.vectra.ai/blog/what-the-stryker-incident-reveals-about-handalas-attack-playbook
- https://techcrunch.com/2026/09/15/the-worst-hacks-and-breaches-of-2026-so-far/
- Stryker 8-K/A 2026-04-09 (see `research/04 §1a`)
