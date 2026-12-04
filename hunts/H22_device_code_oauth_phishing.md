# H22 — Device-code, OAuth-consent and app-password phishing against Entra ID

| Field | Value |
|---|---|
| Hunt ID | H22 |
| Category | Identity |
| Priority | **P1** |
| Intel basis | EvilTokens PhaaS device-code campaign (Microsoft 2026-04-06; 340+ orgs from 2026-03-02; Mimecast 50k+ campaigns); "Salary Review" QR device-code wave vs law firms 2026-08-19/20 (Microsoft Q3 email report); APT29-linked UNC6293/UNC5976/UNC7005 OAuth, app-password and device-code phishing (GTIG 2026-08-20); CaptiveCrunch AiTM + device-code (Microsoft 2026-07-31). Refs: `research/05 §1.1, §1.7`, `research/03 §2.2, §3` |
| Intel confidence | High for EvilTokens (vendor page read); Medium for APT29 clusters (secondary) |
| Preconditions | Microsoft Entra ID / M365 tenant; device code flow not blocked by Conditional Access |
| Time window | 2026-02-15 → today (kit appeared mid-Feb 2026) |

## 1. Hypothesis
An adversary using a device-code phishing kit (EvilTokens-style) or an APT29-style OAuth/app-password lure has tricked one or more of our users into authorising the attacker's session at `microsoft.com/devicelogin` (or consenting to a malicious app). The attacker now holds valid refresh tokens, registers a device to obtain a Primary Refresh Token, reads mail via Graph and creates hidden inbox rules. This is visible as `deviceCode` sign-ins from hosting-provider IPs, followed by device registration and mailbox-rule changes for the same user.

## 2. Threat intel summary
- **EvilTokens** (sold on Telegram from mid-Feb 2026) generates the device code on demand when the victim clicks, which defeats the 15-minute code expiry. The backend polls every 3–5 s, and the page copies the code into the victim's clipboard.
- **Lures:** AI-personalised RFPs, invoices, e-signature requests and voicemails. Redirect chains run through Railway, Cloudflare `workers.dev`, Vercel, AWS Lambda and DigitalOcean.
- **Post-compromise:** Graph recon, device registration (PRT), inbox rules whose names are only special characters, and mail exfiltration.
- **Network IOCs** (Microsoft): Railway `162.220.232.0`, `162.220.234.0` and HZ Hosting `89.150.45.0`, `185.81.113.0` (published as prefixes; confirm the CIDR ranges); domains `graph-microsoft[.]com`, `portal-azure[.]com`, `office365-login[.]com`, `office-verify[.]net`; header `X-Antibot-Token` (64 hex chars) on POST to `/api/device/start/` and polling of `/state`.
- **Aug 2026 wave:** a DOCX with a QR code (`Your-Q3-Compensation-Summary.docx`), sent from `smtp@wekash[.]net` via Amazon SES, with the landing host `splace[.]co[.]za`.
- **APT29 clusters:** app-specific password phishing (State Dept impersonation), OAuth consent to per-domain cloud projects, and WhatsApp device-link QR abuse.
- **Response guidance (Microsoft):** revoke sessions **and** temporarily disable the account. Access tokens stay valid for up to ~1 h after revocation.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.002 Spearphishing Link / T1566.001 Attachment (QR in DOCX) | Email a tailored lure (invoice/RFP/compensation review) to finance, legal and executive staff |
| 2 | Credential Access | T1528 Steal Application Access Token | Victim enters the code at `microsoft.com/devicelogin`; the attacker's poller receives access and refresh tokens |
| 3 | Persistence | T1098.005 Device Registration | Register an attacker device in Entra to obtain a PRT that survives a password reset |
| 4 | Defense Evasion | T1550.001 Application Access Token | Replay tokens from a hosting-provider IP; MFA is already satisfied |
| 5 | Discovery | T1087.004 Cloud Account, T1069.003 Cloud Groups | Graph calls to `/users`, `/groups`, `/me/memberOf`, organisation info |
| 6 | Collection | T1114.002 Remote Email Collection | MailItemsAccessed bursts; download attachments via Graph |
| 7 | Defense Evasion / Collection | T1564.008 Email Hiding Rules, T1114.003 Email Forwarding Rule | Inbox rule named `.`, `..` or `,,,` that moves mail from IT/security/the bank to RSS Feeds or Archive |
| 8 | Lateral Movement / Impact | T1534 Internal Spearphishing → T1657 Financial Theft | Reply-chain hijack of invoice threads; phish internal users from the trusted mailbox |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Entra sign-in logs (interactive + non-interactive) | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 2, 4 |
| Entra audit logs | `AuditLogs` | 3, consent |
| Defender for Cloud Apps / M365 audit | `CloudAppEvents`, `OfficeActivity` | 6, 7 |
| Microsoft Graph activity logs | `MicrosoftGraphActivityLogs` | 5, 6 |
| Email | `EmailEvents`, `EmailUrlInfo`, `UrlClickEvents` | 1 |
| Proxy / DNS | Web proxy, `DeviceNetworkEvents` | 1 (landing domains) |
| Identity risk | `AADUserRiskEvents`, `AADRiskyUsers` | all |

## 5. What to look for (detailed)
**Step 2 — the device-code sign-in**
- `SigninLogs` where `AuthenticationProtocol == "deviceCode"` (some schemas expose `OriginalTransferMethod == "deviceCodeFlow"`).
- Baseline: legitimate device-code use is usually limited to Teams Rooms, Azure CLI/PowerShell on admin hosts, and smart TVs or conference devices. Anything from a normal knowledge worker is suspect.
- Sequence: `ResultType 50199` (user prompted for code confirmation), then `ResultType 0` for the same user within minutes.
- Source IP ASN is hosting/cloud (Railway, HZ Hosting, DigitalOcean, AWS, Vultr, Hetzner, OVH) rather than our egress IPs or an ISP.
- Correlate with `UrlClickEvents` for the same user from 2 min before to 7 min after the sign-in.
- `AppDisplayName` is "Microsoft Authentication Broker" (client ID `29d9ed98-a469-4536-ade2-f981bc1d605e`), Microsoft Office or Azure CLI, when the user is not a developer.

**Step 3 — device registration**
- `AuditLogs`: `OperationName == "Register device"` (initiated by Device Registration Service) or `"Add registered owner to device"` for the user within 60 min of a deviceCode sign-in.
- New device `DisplayName` patterns: random strings, `DESKTOP-XXXXXXX` with an OS that differs from our fleet, or OS "Windows" with no Intune compliance.
- Subsequent sign-ins with `DeviceDetail.deviceId` of the new device from hosting IPs.

**Step 4 — token replay**
- `AADNonInteractiveUserSignInLogs` for the user from the same hosting IP over the following days. Refresh-token use looks like steady non-interactive sign-ins with no interactive ones.
- The same session ID or `UniqueTokenIdentifier` used from two distinct ASNs.

**Step 5–6 — recon and mail theft**
- `MicrosoftGraphActivityLogs`: `/users?$top=999`, `/groups`, `/me/messages`, `/me/mailFolders/*/messages?$top=...`, `/me/drive/root/children` by the user's token from the attacker IP.
- `CloudAppEvents`/`OfficeActivity`: `MailItemsAccessed` with `IsThrottled` or large `OperationCount`, or flagged UncommonForUser.

**Step 7 — inbox rules**
- `New-InboxRule`, `Set-InboxRule` or `UpdateInboxRules` where the rule name is only punctuation, `MoveToFolder` is `RSS Feeds`, `Conversation History` or `Archive`, `MarkAsRead=True`, or the rule has keyword conditions (`invoice`, `payment`, `wire`, `bank`, `security`, `password`, `phish`, `hacked`).
- `Set-Mailbox -ForwardingSmtpAddress` to an external address.

**OAuth consent / app-password variants (APT29)**
- `AuditLogs`: `Consent to application` where the app is unverified, the publisher domain is new, the `ConsentType` is `Principal`, and scopes include `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All`, `offline_access`.
- `Add service principal`, then `Add delegated permission grant`.
- App passwords: the `Update user` audit with `StrongAuthenticationAppPasswords`, if legacy per-user MFA is still enabled. Legacy-auth sign-ins with `ClientAppUsed` in (`IMAP4`, `POP3`, `Exchange ActiveSync`, `Authenticated SMTP`).

**Step 1 — delivery**
- `EmailUrlInfo` domains on Railway (`*.up.railway.app`), `*.workers.dev`, `*.vercel.app`, `*.lambda-url.*.on.aws`, `*.ondigitalocean.app`, and the listed IOC domains.
- DOCX attachments containing a QR code where the user then hits `microsoft.com/devicelogin` from a phone (look for the sign-in user agent `Mobile`).
- Proxy logs: POST requests carrying the `X-Antibot-Token` header, or paths `/api/device/start`, `/start_`, `/state`.

## 6. Hunt queries
**Q1 — device-code sign-ins by non-allow-listed users (KQL / Sentinel)**
```kql
let lookback = 120d;
let allowedApps = dynamic(["Microsoft Teams Rooms","Azure CLI","Microsoft Azure PowerShell"]); // tune
let allowedUsers = dynamic([]); // admins / room accounts
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where AuthenticationProtocol =~ "deviceCode"
| where UserPrincipalName !in~ (allowedUsers)
| extend ASN = tostring(AutonomousSystemNumber), City = tostring(LocationDetails.city), Country = tostring(LocationDetails.countryOrRegion)
| summarize First=min(TimeGenerated), Last=max(TimeGenerated), Count=count(),
            IPs=make_set(IPAddress, 20), ASNs=make_set(ASN, 20), Apps=make_set(AppDisplayName, 10),
            Results=make_set(ResultType, 10) by UserPrincipalName
| order by First asc
```
How to read it: each row is a user who completed or attempted device-code auth. Anyone outside the expected population whose ASNs are hosting providers gets a full timeline (Q2–Q4).

**Q2 — 50199 → 0 sequence with URL click correlation (KQL / Defender XDR)**
```kql
let dc = AADSignInEventsBeta
| where Timestamp > ago(120d)
| where EndpointCall has "deviceCode" or AuthenticationRequirement =~ "deviceCode" // field differs by tenant; fall back to Q1 in Sentinel
| project SignInTime=Timestamp, AccountUpn, IPAddress, ErrorCode, Application;
let clicks = UrlClickEvents | where Timestamp > ago(120d) | project ClickTime=Timestamp, AccountUpn, Url;
dc | where ErrorCode == 0
| join kind=inner clicks on AccountUpn
| where ClickTime between ((SignInTime - 2m) .. (SignInTime + 7m))
| project AccountUpn, SignInTime, IPAddress, Application, ClickTime, Url
```

**Q3 — device registration within 60 min of device-code sign-in (Sentinel)**
```kql
let dcs = SigninLogs | where TimeGenerated > ago(120d) | where AuthenticationProtocol =~ "deviceCode" and ResultType == 0
| project DcTime=TimeGenerated, UPN=UserPrincipalName, DcIP=IPAddress;
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Register device","Add registered owner to device","Add device")
| extend UPN = tostring(InitiatedBy.user.userPrincipalName), Device = tostring(TargetResources[0].displayName)
| join kind=inner dcs on UPN
| where TimeGenerated between (DcTime .. (DcTime + 60m))
| project UPN, DcTime, DcIP, RegTime=TimeGenerated, OperationName, Device
```

**Q4 — suspicious inbox rules (Sentinel / OfficeActivity)**
```kql
OfficeActivity
| where TimeGenerated > ago(120d)
| where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")
| extend P = tostring(Parameters)
| extend RuleName = extract(@'"Name","Value":"([^"]*)"', 1, P)
| where RuleName matches regex @'^[\W_]{1,5}$'
     or P has_any ("RSS Feeds","Conversation History","ForwardingSmtpAddress","DeleteMessage")
     or P has_any ("invoice","payment","wire","bank","security","password","phish","hacked")
| project TimeGenerated, UserId, ClientIP, Operation, RuleName, P
```

**Q5 — risky OAuth consent (Sentinel)**
```kql
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Consent to application","Add delegated permission grant","Add app role assignment to service principal")
| extend App = tostring(TargetResources[0].displayName), Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Props = tostring(TargetResources[0].modifiedProperties)
| where Props has_any ("Mail.Read","Mail.ReadWrite","Files.Read.All","Sites.Read.All","offline_access","full_access_as_app")
| project TimeGenerated, Actor, App, OperationName, Props
```

**Q6 — Splunk equivalent of Q1 (Entra logs via the Microsoft Graph/Azure add-on)**
```spl
index=azure sourcetype="azure:aad:signin" properties.authenticationProtocol="deviceCode"
| stats min(_time) as first max(_time) as last values(properties.ipAddress) as ips values(properties.appDisplayName) as apps values(properties.status.errorCode) as codes count by properties.userPrincipalName
```

## 7. Checklist
**Scoping**
- [ ] Confirm whether Conditional Access already blocks device code flow (Entra → CA → Authentication flows). If yes, hunt for policy exclusions and pre-block activity only.
- [ ] Build the allow-list of legitimate device-code users and apps (Teams Rooms, admins using Azure CLI). Get IT sign-off.
- [ ] Confirm retention: `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, `MicrosoftGraphActivityLogs` (often not enabled — check diagnostic settings), `OfficeActivity` cover ≥ 120 days.

**Execution**
- [ ] Run Q1. Export every non-allow-listed user.
- [ ] For each hit: enrich the IP ASN (hosting vs ISP), country, and whether it matches the Railway/HZ Hosting IOC prefixes.
- [ ] Run Q2 (URL click → sign-in correlation) and Q3 (device registration within 60 min).
- [ ] Run Q4 across all mailboxes, not only Q1 hits. Inbox rules catch other token-theft vectors as well.
- [ ] Run Q5. Review every app consented since 2026-02-15 that has mail/files scopes and an unverified publisher.
- [ ] Search email for the IOC domains, `*.up.railway.app`, `*.workers.dev`, and QR-code DOCX attachments with compensation, salary or Q3 themes.
- [ ] Search proxy logs for the `X-Antibot-Token` header and the paths `/api/device/start`, `/state`.
- [ ] Check legacy-auth sign-ins and app-password creation (APT29 variant).
- [ ] For each confirmed user: list Graph calls and MailItemsAccessed from the attacker IP to scope data accessed.

**Close-out**
- [ ] Record: users affected, first/last attacker activity, devices registered, rules created, data accessed.
- [ ] Hand confirmed IOCs to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| deviceCode sign-in | User is an admin or developer on a corporate IP, app is Azure CLI or PowerShell | Non-technical user, hosting ASN, app is Auth Broker or Office, within 7 min of a URL click |
| Device registered | Matches an Intune-enrolled device with known hardware ID | Unknown OS/model, never becomes compliant, registered from a hosting IP |
| Inbox rule | Created from the Outlook client on a corporate IP, descriptive name | Punctuation name, moves to RSS or Archive, finance/security keywords, created from a hosting IP |
| OAuth consent | Verified publisher, IT-approved app | Unverified publisher, created in the last 30 days, mail/file scopes |

## 9. If confirmed (first response)
- Disable the account temporarily **and** `Revoke-MgUserSignInSession`. Access tokens last ~1 h, so keep it disabled for at least an hour.
- Delete attacker-registered devices; remove malicious inbox rules and forwarding.
- Revoke OAuth grants and remove the malicious service principal.
- Reset password and re-register MFA in person or over verified video.
- Scope mail and files accessed (Graph logs, MailItemsAccessed) for breach-notification assessment.
- Hunt for internal phishing sent from the account (`EmailEvents` with the account as SenderFromAddress after compromise time).
- Block IOC domains and IPs at the proxy and email gateway.

## 10. Detection engineering follow-up
- Analytic rule: Q1 with allow-list, near-real-time.
- Analytic rule: Q3 (deviceCode → device registration ≤ 60 min) — high fidelity.
- Analytic rule: Q4 regex for punctuation-only rule names.
- **Hardening:**
  - Conditional Access: block "Device code flow" for all users except a named group.
  - Restrict user consent to verified publishers with low-risk scopes; enable the admin consent workflow.
  - Disable legacy auth and app passwords.
  - Require compliant devices for M365.
  - Enable token protection where supported.
  - Enable `MicrosoftGraphActivityLogs` diagnostic export.

## 11. References
- https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-oauth-device-code-phishing-surge-20260405/
- https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html
- https://www.huntress.com/blog/tradecraft-tuesday-device-code-phishing-explained
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
- https://cloud.google.com/blog/topics/threat-intelligence/distinct-clusters-target-individuals-of-interest-to-russia
- https://thehackernews.com/2026/08/suspected-russian-hackers-abuse-google.html
