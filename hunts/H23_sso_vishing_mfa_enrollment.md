# H23 — SSO vishing and attacker MFA-device enrollment (ShinyHunters / SLSH style)

| Field | Value |
|---|---|
| Hunt ID | H23 |
| Category | Identity |
| Priority | **P1** |
| Intel basis | ShinyHunters / Scattered LAPSUS$ Hunters (SLSH) SSO vishing wave from late Jan 2026 (Mandiant/GTIG, reported 2026-01-31; Okta warning Jan 2026; clusters UNC6661, UNC6671, UNC6240); Microsoft "Defending SaaS-based applications against ShinyHunters OAuth abuse" 2026-07-13; Instructure/Canvas, Charter, Carnival, Harvard, UPenn (TechCrunch 2026-09-15); Meta/Instagram AI-chatbot recovery abuse (404 Media, early 2026); deepfake voice (M-Trends 2026). Refs: `research/03 §1.10`, `research/05 §1.6, §3.6`, `research/04 §1b, §3, §5` |
| Intel confidence | Medium-High for the SLSH cluster behaviour (Mandiant via THN [V], Okta warnings); Medium for scale numbers (100+ orgs per Silent Push); Low for deepfake-voice prevalence ("40% of BEC" is a vendor claim, unverified) |
| Preconditions | We use Okta and/or Entra ID for SSO, with a help desk that can reset passwords or MFA, and SaaS apps (Salesforce, M365/SharePoint/OneDrive, Slack, Atlassian). Skip Okta queries if there is no Okta. |
| Time window | 2026-01-01 → today (wave began late Jan 2026) |

## 1. Hypothesis
An SLSH-style actor has phoned our staff or help desk posing as IT, led the caller to a victim-branded SSO lookalike page that relays the login and MFA in real time, and then enrolled their own MFA factor or device on the account. With that session they bulk-export SaaS data (SharePoint/OneDrive, Salesforce, Slack), then send phishing from the compromised mailbox and delete the sent items. This is visible as a new MFA factor or registered device within minutes of a sign-in from an anonymizer or hosting IP, a help-desk reset ticket with no matching employee request, and large export or download activity afterwards.

## 2. Threat intel summary
- **SLSH SSO vishing wave (from late Jan 2026):** Mandiant/GTIG reported 2026-01-31. Targets Okta, Google and Microsoft SSO at 100+ organisations (Silent Push). A live voice call is paired with an adaptive phishing kit that proxies the Okta/Entra login and relays MFA in real time (Okta, Jan 2026).
- **UNC6661:** IT-impersonation calls, then a victim-branded credential harvest page, then the attacker registers their own MFA device, moves laterally, exfiltrates from SaaS, and phishes onward from compromised mailboxes, deleting sent items. Domains registered via NICENIC.
- **UNC6671:** Tucows domains, targets Okta customer accounts, uses PowerShell for bulk pulls from SharePoint and OneDrive.
- **UNC6240 (ShinyHunters):** extortion and harassment of victims. UNC6040 is a separate June 2025 Salesforce vishing actor.
- **Salesforce side (Microsoft 2026-07-13):** vishing walks users through OAuth consent for a fake "Data Loader" connected app; also credential stuffing, AiTM, device-code phishing and guest-user Aura abuse. A connected-app IP seen on Jun 11 was `138.226.246.94` (that IP is from the Klue incident record; treat as context only). Microsoft's hunt: SSO sign-ins by users at risk score 90+. The "~1,000 orgs" claim is unconfirmed.
- **Victims 2026 (TechCrunch, secondary):** Instructure/Canvas (sources conflict on the initial vector; ransom reportedly paid), Charter, Carnival, Harvard, UPenn. Other mentioned items: new OAuth app consent such as "ToogleBox Email Recall" (Nopal Cyber, May 2026 [S]).
- **Variants:** Meta/Instagram account recovery abused by getting Meta's AI chatbot to send reset codes to attacker-chosen emails (404 Media, early 2026). Deepfake executive voice used against help desks (M-Trends 2026: vishing ~23% of cloud-related incidents [S]).
- **Mitigation advice from sources:** FIDO2 and live-video help-desk verification.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Resource Development | T1583.001 Acquire Infrastructure: Domains | Register a `<ourcompany>-sso` / `<ourcompany>-okta` style domain (NICENIC, Tucows) and a kit that proxies our IdP |
| 2 | Initial Access | T1566.004 Spearphishing Voice | Call staff posing as IT, or call the help desk posing as an employee, possibly with a cloned voice |
| 3 | Credential Access | T1056.003 Web Portal Capture / T1557 AiTM | User types password and MFA into the lookalike page; the kit relays them live |
| 4 | Credential Access | T1621 MFA Request Generation | Caller instructs user to approve the push or read out a code |
| 5 | Persistence | T1556.006 Modify Authentication Process: MFA / T1098.005 Device Registration | Attacker adds their own authenticator, phone number, FIDO key, or registers a device |
| 6 | Initial Access / Defense Evasion | T1078.004 Cloud Accounts | Sign in as the user from anonymizer/hosting IPs with the enrolled factor |
| 7 | Credential Access | T1528 Steal Application Access Token (consent variant) | Guide the user to consent to a rogue connected app (e.g. fake "Data Loader") |
| 8 | Discovery / Collection | T1213.002 SharePoint, T1213.004 Customer Relationship Management Software, T1530 Data from Cloud Storage | PowerShell bulk pulls from SharePoint/OneDrive, Salesforce reports and API exports, Slack and Atlassian exports |
| 9 | Lateral Movement | T1534 Internal Spearphishing | Send phishing from the compromised mailbox to colleagues |
| 10 | Defense Evasion | T1070.008 Clear Mailbox Data | Delete the sent items |
| 11 | Exfiltration / Impact | T1567 Exfiltration Over Web Service | Move the data out; later extortion/harassment (UNC6240) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Okta System Log | Okta ingest (Splunk `okta:im2`, Sentinel `Okta_CL`/`OktaSSO`) | 3–6 |
| Entra sign-ins | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 3, 6 |
| Entra audit | `AuditLogs` ("User registered security info", "Register device", "Reset password") | 5 |
| M365 audit | `OfficeActivity`, `CloudAppEvents` (FileDownloaded, FileSyncDownloadedFull, MailItemsAccessed, SoftDelete/HardDelete) | 8–10 |
| Salesforce / SaaS audit | Event Monitoring (`LoginEvent`, `ReportEvent`, `ApiEvent`, `ConnectedApp`), Slack Audit Logs | 7, 8 |
| Help-desk ticketing and telephony | ITSM tickets, call records | 2, 5 |
| DNS / proxy / mail | Newly registered domain feeds, `EmailEvents`, `UrlClickEvents` | 1, 3 |
| Identity risk | `AADUserRiskEvents`, `AADRiskyUsers` | all |

## 5. What to look for (detailed)
**Step 1 — lookalike SSO domains**
- Domains containing our brand plus `sso`, `okta`, `login`, `helpdesk`, `portal`, `vpn`, registered in the last 90 days (registrar NICENIC or Tucows are intel hints, not filters). Source: certificate transparency, DNS/proxy hits, `UrlClickEvents`, SaaS referrer data.
- Proxy/DNS hits from our users to those domains, often 5–15 minutes after a call.

**Steps 3–4 — the relayed login**
- Okta System Log: `user.session.start` or `policy.evaluate_sign_on` with `client.ipAddress` in a hosting/anonymizer ASN, `securityContext.isProxy = true`, or a geography that differs from the user's norm; followed by `user.authentication.auth_via_mfa` success for the same session. Push approvals (`system.push.send_factor_verify_push`, `user.mfa.okta_verify.deny_push`, `user.mfa.attempt_bypass`) in bursts show push fatigue or guided approval.
- Entra: `SigninLogs` with `AuthenticationRequirement = multiFactorAuthentication`, MFA satisfied (`MfaDetail`), but IP/ASN, user agent, or `DeviceDetail` is new; risk detections for anonymizedIPAddress, unfamiliarFeatures, attackerinTheMiddle, or "Microsoft Entra threat intelligence".
- Two sessions for the same user in minutes: the real user (corporate IP) and the attacker (hosting IP) with the same `AppDisplayName`.

**Step 5 — attacker MFA enrollment (the key signal)**
- Okta: `user.mfa.factor.activate`, `user.mfa.factor.update`, `device.enrollment.create`, `user.account.update_password`, `user.account.reset_password`, `user.mfa.factor.reset_all` (admin reset) shortly after a `user.session.start` from an unusual IP. Also `system.mfa.factor.deactivate` and `user.mfa.factor.deactivate`.
- Entra `AuditLogs`: `User registered security info`, `User registered all required security info`, `Admin registered security info`, `User deleted security info`, `Register device`, `Add registered owner to device`, `Reset password (by admin)`, `Reset user password`, `Update StsRefreshTokenValidFrom` (after reset). The registration `InitiatedBy` IP is the attacker if the user was not on corporate network.
- Registration within 0–30 min of a sign-in from an IP the user has never used; registered method is a new phone number, new authenticator app, or a different country code.
- Self-service password reset (SSPR) events ending in factor change; Temporary Access Pass issued (`Admin registered security info` with method `Temporary Access Pass`).

**Help-desk abuse**
- Tickets or calls requesting password reset or MFA reset where the caller was verified only by employee ID, manager name or date of birth. Time-correlate: ticket closed → `user.mfa.factor.reset_all` / Entra reset → new factor activation from a different IP within 60 minutes.
- Resets performed by help-desk admin accounts outside that team's normal queue or outside business hours; multiple resets for executives or IT staff in one day.
- Calls from numbers outside the user's known numbers, or voices described by staff as "slightly robotic" (deepfake voice, unverified prevalence).

**Step 7 — rogue OAuth connected app (Salesforce/M365 variant)**
- `AuditLogs` `Consent to application` or `Add service principal` for an app whose name imitates "Data Loader" or an email-recall tool ("ToogleBox Email Recall" was named in a May 2026 report), unverified publisher, mail or file scopes.
- Salesforce: new connected app, API/report export from IPs not in vendor ranges, bulk SOQL, `ReportExport` spikes, guest-user Aura calls.

**Steps 8–10 — collection, internal phishing, cleanup**
- `CloudAppEvents`/`OfficeActivity`: `FileDownloaded` / `FileSyncDownloadedFull` / `FileAccessed` bursts across many sites by one user, ClientIP in a hosting ASN; or a PowerShell user agent (`PnP`, `MSOnline`, `PowerShell`) hitting SharePoint. Hundreds to thousands of files in under an hour.
- `MailItemsAccessed` with high count; `New-InboxRule` / `Set-InboxRule` (see H22 for rule patterns); `SoftDelete` / `HardDelete` / `MoveToDeletedItems` in the Sent Items folder in volume.
- `EmailEvents` sent by the compromised user right after the enrollment, with URL to a lookalike domain, many recipients inside the tenant.
- Slack: `export` / bulk `file_downloaded`; Atlassian: audit "export" events.

**Meta AI-chatbot recovery variant (for our own customer or social accounts)**
- Reset codes sent to a non-registered email after a chatbot conversation (research/04 §5). Applies only if we run corporate Meta/Instagram accounts or build chatbot-based recovery. Check brand-account recovery email lists and chatbot recovery flow logs.

## 6. Hunt queries
**Q1 — new MFA method or device right after a sign-in from a new IP (KQL / Sentinel, Entra)**
```kql
let lookback = 120d;
let regs = AuditLogs
| where TimeGenerated > ago(lookback)
| where OperationName in ("User registered security info","Admin registered security info","User registered all required security info","Register device","Add registered owner to device","Reset password (by admin)","Reset user password")
| extend UPN = tolower(coalesce(tostring(TargetResources[0].userPrincipalName), tostring(InitiatedBy.user.userPrincipalName)))
| extend RegIP = tostring(InitiatedBy.user.ipAddress)
| project RegTime=TimeGenerated, UPN, OperationName, RegIP, Detail=tostring(TargetResources[0].modifiedProperties);
let usual = SigninLogs
| where TimeGenerated between (ago(lookback) .. ago(7d)) and ResultType == 0
| summarize KnownIPs=make_set(IPAddress, 200) by UPN=tolower(UserPrincipalName);
SigninLogs
| where TimeGenerated > ago(lookback) and ResultType == 0
| extend UPN = tolower(UserPrincipalName)
| join kind=inner regs on UPN
| where TimeGenerated between ((RegTime - 30m) .. RegTime)
| join kind=leftouter usual on UPN
| where isnull(KnownIPs) or not(set_has_element(KnownIPs, IPAddress))
| project SigninTime=TimeGenerated, RegTime, UPN, IPAddress, ASN=AutonomousSystemNumber, RegIP, OperationName, AppDisplayName, RiskLevelDuringSignIn, Detail
| order by RegTime desc
```
How to read it: each row is a successful sign-in from a never-seen IP in the 30 minutes before a security-info change. Expected benign rows are new-hire onboarding and phone replacements. Escalate where the IP is a hosting or anonymizer ASN, risk level is medium/high, or the registered method is a phone number in a new country.

**Q2 — help-desk reset followed by MFA enrolment from a different IP (KQL / Sentinel)**
```kql
let resets = AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Reset password (by admin)","Reset user password","Admin registered security info","Admin deleted security info","Reset password (self-service)")
| extend UPN = tolower(tostring(TargetResources[0].userPrincipalName)), Admin = tostring(InitiatedBy.user.userPrincipalName)
| project ResetTime=TimeGenerated, UPN, Admin, OperationName;
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("User registered security info","Register device","User registered all required security info")
| extend UPN = tolower(tostring(TargetResources[0].userPrincipalName)), EnrollIP = tostring(InitiatedBy.user.ipAddress)
| join kind=inner resets on UPN
| where TimeGenerated between (ResetTime .. (ResetTime + 60m))
| project ResetTime, EnrollTime=TimeGenerated, UPN, Admin, OperationName1=OperationName, EnrollIP
| order by ResetTime desc
```
How to read it: pair each reset with the enrolment that follows. Match `ResetTime` against help-desk tickets and call recordings. Resets that happen with no ticket, or a ticket where the caller failed no verification step, are escalations. Group by `Admin` to find an agent being targeted.

**Q3 — Okta System Log: factor activation after session from anonymizer (SPL)**
```spl
index=okta sourcetype="okta:im2" earliest=-120d
  (eventType="user.mfa.factor.activate" OR eventType="device.enrollment.create" OR eventType="user.mfa.factor.reset_all"
   OR eventType="user.account.reset_password" OR eventType="user.account.update_password" OR eventType="user.session.start")
| eval user=coalesce('actor.alternateId','target{}.alternateId')
| eval ip='client.ipAddress', isProxy='securityContext.isProxy', asn='securityContext.asNumber'
| sort 0 user _time
| streamstats current=f window=1 last(eventType) as prev_event last(ip) as prev_ip last(_time) as prev_time by user
| where (eventType="user.mfa.factor.activate" OR eventType="device.enrollment.create")
  AND (_time-prev_time)<1800 AND (isProxy="true" OR ip!=prev_ip)
| table _time user eventType prev_event prev_ip ip asn isProxy 'client.geographicalContext.country' 'client.userAgent.rawUserAgent'
```
How to read it: a factor activation within 30 minutes of a different-IP event for the same user. Check IP reputation and ASN, and whether the user was at the keyboard. In Sentinel use the Okta connector table with the same event types.

**Q4 — bulk SharePoint/OneDrive download by one user from a hosting IP (KQL / Defender XDR)**
```kql
CloudAppEvents
| where Timestamp > ago(120d)
| where Application in ("Microsoft SharePoint Online","Microsoft OneDrive for Business")
| where ActionType in ("FileDownloaded","FileSyncDownloadedFull","FileCopied")
| summarize Files=count(), Sites=dcount(tostring(RawEventData.SiteUrl)), IPs=make_set(IPAddress,10), UAs=make_set(tostring(RawEventData.UserAgent),5)
    by AccountObjectId, AccountDisplayName, bin(Timestamp, 1h)
| where Files > 500 or (Files > 100 and Sites > 5)
| order by Files desc
```
How to read it: compare each user's hourly count to their own baseline. Results with PowerShell/PnP user agents, a hosting IP, and a security-info change in the previous 24 hours (Q1/Q2) are high confidence. Backup or migration service accounts are the usual benign cause.

**Q5 — sent-item deletion and internal phishing from a compromised mailbox (KQL / Defender XDR)**
```kql
let susp = CloudAppEvents
| where Timestamp > ago(120d)
| where ActionType in ("SoftDelete","HardDelete","MoveToDeletedItems")
| where tostring(RawEventData.Folder.Path) has "Sent Items"
| summarize Deleted=count() by AccountObjectId, AccountDisplayName, bin(Timestamp, 1h)
| where Deleted >= 5;
EmailEvents
| where Timestamp > ago(120d) and EmailDirection == "Intra-org"
| summarize Sent=count(), Recipients=dcount(RecipientEmailAddress), Urls=sum(UrlCount) by SenderObjectId, SenderFromAddress, bin(Timestamp, 1h)
| join kind=inner (susp | extend SenderObjectId=AccountObjectId) on SenderObjectId, Timestamp
| where Recipients >= 10 and Urls > 0
| project Timestamp, SenderFromAddress, Sent, Recipients, Urls, Deleted
```
How to read it: a user who sends the same URL-bearing message to 10+ colleagues and then deletes from Sent Items inside the same hour is a strong compromise signal. Pull the message and URL from `EmailUrlInfo`.

**Q6 — lookalike SSO domains in clicks and DNS (KQL / Defender XDR)**
```kql
let brand = dynamic(["ourcompany","ourco"]); // replace with real brand strings
UrlClickEvents
| where Timestamp > ago(120d)
| extend Host = tostring(parse_url(Url).Host)
| where Host has_any (brand) and Host has_any ("sso","okta","login","helpdesk","portal","vpn","mfa","verify")
| where Host !endswith ".ourcompany.com" and Host !endswith ".okta.com" and Host !endswith ".microsoftonline.com" // adjust
| summarize Clicks=count(), Users=dcount(AccountUpn), First=min(Timestamp) by Host
| order by First asc
```
How to read it: every host here is an unreviewed lookalike. Check registration age and registrar, resolve to hosting IP, and match click time to calls reported by users.

## 7. Checklist
**Scoping**
- [ ] Confirm which IdPs we run (Okta, Entra) and that Okta System Log and Entra `AuditLogs` are ingested with ≥120 days retention.
- [ ] Confirm whether Okta or Entra restrict MFA enrolment to trusted networks or require phishing-resistant methods; list exceptions.
- [ ] Get help-desk ticket export and call logs for password/MFA reset requests since 2026-01-01; confirm the current identity-verification script.
- [ ] Brand strings for lookalike searches agreed with brand-protection owner.
- [ ] Identify SaaS audit sources (Salesforce Event Monitoring, Slack, Atlassian) and whether they are retained.

**Execution**
- [ ] Run Q1 and review all results where IP ASN is hosting/anonymizer or the method is a new phone number.
- [ ] Run Q2 and match each admin reset to a ticket and to the verification steps taken. Record resets with no ticket.
- [ ] Run Q3 against the Okta log (or its Sentinel equivalent) for factor activations after unusual sessions.
- [ ] Run Q6 and pull whois/registrar data and certificate transparency entries for each unreviewed host.
- [ ] Run Q4; for each hit, determine whether it is a service account or a user, and the IP's ASN.
- [ ] Run Q5 and review the message content of any internal phish.
- [ ] Review OAuth consents since 2026-01-01 for apps resembling "Data Loader" or email-recall tools (use H22's Q5 for the consent query).
- [ ] Check Salesforce for new connected apps, report exports and API calls from non-vendor IPs; note the IP `138.226.246.94` is a Klue-incident IP for reference only.
- [ ] Ask the help desk team whether they received suspicious calls (callbacks refused, urgency, requests to reset executive accounts) and collect numbers called from.
- [ ] For each suspect account, list all registered MFA methods and devices and mark any added in the last 120 days that the user does not recognise (confirm with the user over a verified channel).

**Close-out**
- [ ] Record: accounts affected, factors enrolled by attacker, data pulled, internal phishing sent, domains found.
- [ ] Hand lookalike domains and IPs to detection engineering and to the brand takedown process.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| New MFA method registered | Within the onboarding window, from a corporate IP or compliant device, ticket exists | New IP/ASN (hosting, VPN, Tor), registered by user within 30 min of a risky sign-in, new country code phone |
| Admin password / MFA reset | Ticket exists, verification logged, user signs in from usual device afterwards | No ticket, or reset followed by sign-in from new IP and a factor activation; reset of an executive or IT admin |
| Okta session from proxy | Corporate VPN or known travel pattern | `isProxy` true plus factor activation, push burst, or sign-in from a never-seen country |
| Bulk file download | Backup/migration account, or user in a known project | Hosting IP, PowerShell user agent, many sites, within 24 h of a security-info change |
| Sent-item deletion | One or two items by a user tidying | Five or more deleted in an hour, after internal mail with URLs |
| OAuth consent to "Data Loader" style app | Admin-approved vendor app with verified publisher | Unverified publisher, requested right after a call or help-desk event |

## 9. If confirmed (first response)
- Disable the account and revoke all sessions (Entra `Revoke-MgUserSignInSession`; Okta clear sessions). Access tokens may live up to ~1 h.
- Remove all MFA factors and registered devices the attacker added, then re-enrol in person or over a verified live video call. Do not rely on the same phone number.
- Reset the password and, for Okta, revoke tokens and OAuth grants; remove rogue connected apps and service principals.
- Delete phishing messages from all mailboxes (content search / purge) and block the lookalike domains at proxy, DNS and mail gateways; request takedown from the registrar.
- Scope data pulled (SharePoint/OneDrive logs, Salesforce exports) and engage legal and privacy for notification; prepare for extortion contact.
- Review other accounts reset by the same help-desk agent or called from the same numbers.
- Alert the help desk to the active campaign and require callback to a known number for all resets.

## 10. Detection engineering follow-up
- Analytic rule: Q1 (new security info within 30 min of a new-IP sign-in), and Okta factor activation from `isProxy` true.
- Analytic rule: Q2 (admin reset followed by enrolment from a different IP within 60 min).
- Analytic rule: bulk download plus Sent Items deletion on the same account within 24 h.
- Alert on any newly registered domain with our brand strings (CT log monitoring).
- **Hardening:**
  - Move privileged and high-value users to FIDO2/passkeys; use Conditional Access to require phishing-resistant MFA, and restrict security-info registration to trusted locations or a TAP-gated flow.
  - Okta: authentication policy using device assurance and phishing-resistant factors; alert on `user.mfa.factor.activate`.
  - Help desk: live-video or manager-callback verification for resets, no resets for MFA by phone alone, and a rule that executives and IT admins need extra approval.
  - Disable user consent to unverified apps; enable the admin consent workflow.
  - Reduce SharePoint/OneDrive bulk-download ability for unmanaged devices; enable Salesforce connected-app restrictions.

## 11. References
- https://thehackernews.com/2026/01/mandiant-finds-shinyhunters-using.html
- https://helpnetsecurity.com/2026/01/23/okta-vishing-adaptable-phishing-kits
- https://bleepingcomputer.com/news/security/okta-sso-accounts-targeted-in-vishing-based-data-theft-attacks/
- https://microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse
- https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/
- Related hunt: H22 (device-code and OAuth consent phishing).
