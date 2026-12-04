# H36 — BEC, M365 Direct Send spoofing and mailbox takeover

| Field | Value |
|---|---|
| Hunt ID | H36 |
| Category | Email |
| Priority | **P1** |
| Intel basis | Direct Send phishing: KnowBe4 counted 29,785 emails Jul-Aug 2026; earlier reports from Mimecast, Rapid7, Proofpoint, Talos, Abnormal (mostly 2025) (`research/05 §5`). Automated BEC campaign, 67,000 users / 42,000 orgs in under 3 h (Microsoft Q2 2026 email report, 2026-07-23, `research/05 §5`). Storm-0501 Teams extortion from compromised accounts (`research/05 §2.4, §5`). Microsoft Q3 2026 email report (2026-11-05): CAPTCHA-gated SVG phishing, QR phishing, Agent Tesla sender pattern, Tycoon2FA takedown (`research/03 §3`). Cross-ref H22 for device-code and OAuth token theft. |
| Intel confidence | Medium (Direct Send and BEC figures are from search snippets/secondary [S]; Microsoft Q3 report read [V]) |
| Preconditions | Exchange Online / M365 tenant. Any mail flow where our own domain is accepted from external IPs (MX points to EOP, or `*.mail.protection.outlook.com` reachable). Finance/AP staff who act on payment-detail emails. |
| Time window | 2026-01-01 → today for mailbox-level hunts; 90 days for Direct Send message trace (Defender `EmailEvents` retention is 30 days, Exchange message trace 90 days) |

## 1. Hypothesis
An adversary is sending phishing and payment-fraud email that appears to come from our own domain by submitting directly to our `*.mail.protection.outlook.com` endpoint (Direct Send, no connector, SPF fail), and/or has taken over one or more user mailboxes through AiTM, QR or CAPTCHA-gated SVG phishing. From the compromised mailbox they hide mail with inbox rules, forward mail externally, hijack invoice threads to change bank details, and message victims in Teams. This is visible as spoofed own-domain mail from external IPs, unusual inbox rules and forwarding, MailItemsAccessed bursts and replies in payment threads from new sign-in locations.

## 2. Threat intel summary
- **Direct Send abuse:** attackers connect to the tenant's smart host (`<tenant>.mail.protection.outlook.com`, SMTP/25) and submit mail with `MAIL FROM` and header From set to an internal address. No authentication or connector is required, so mail is treated as internal-looking and often skips spoof checks. KnowBe4 identified 29,785 such emails in Jul-Aug 2026, sent in business hours (`research/05 §5`) [S]. Control: `Set-OrganizationConfig -RejectDirectSend $true`.
- **Automated BEC at scale:** Microsoft Q2 2026 email report (2026-07-23) says BEC returned to normal after an April spike, and one automated BEC campaign hit 67,000 users in 42,000 orgs in under 3 hours [S].
- **Thread hijack / payment-detail change:** post-compromise, the actor reads mail (MailItemsAccessed), creates inbox rules, forwards mail via `Set-Mailbox ForwardingSmtpAddress`, and replies inside live invoice threads with new bank details (`research/05 §5`).
- **Teams extortion:** Storm-0501 uses compromised accounts to message victims in Teams [S]. About 141,000 malicious Teams call attempts were seen in Q3; Teams vishing shows ordinary personal names (88%) rather than "help desk" (Microsoft Q3 report, [V], `research/03 §3`).
- **Q3 2026 email trends [V]:** CAPTCHA-gated phishing rebounded through SVG attachments (65% of attacks in Aug); QR phishing was 12.1M messages (-67% QoQ); about 94-96% of payload attacks aim at credential theft.
- **Agent Tesla campaign (Sept 21) [V]:** Spanish-language PO/payroll lure, RAR named `.pdf.uu` → JS → `Lincoln.ps1` from Firebase Storage; sender `carloxmextos[.]org` passed SPF/DKIM/DMARC. Lesson: authentication pass does not mean benign.
- **Tycoon2FA takedown (2026-03-04):** Microsoft/Europol seized 330 domains; related phishing fell from 8.9M (Feb) to about 21,000 (Jul) [V]. Storm-1747 operated it; YAM Store / Storm-3119 is a kit marketplace [S]. Successor AiTM kits are not confirmed in the research, so treat any AiTM relay as in scope.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Resource Development | T1672 Email Spoofing | Direct Send to our `*.mail.protection.outlook.com` with an internal From (CFO, HR, IT) from an external IP |
| 2 | Initial Access | T1566.001 Spearphishing Attachment | SVG (CAPTCHA-gated), HTML or DOCX/PDF with QR code, or RAR `.pdf.uu` attachment sent to finance, HR and executives |
| 3 | Initial Access | T1566.002 Spearphishing Link | Link to a CAPTCHA page then an AiTM relay login page |
| 4 | Credential Access | T1539 Steal Web Session Cookie | AiTM kit relays MFA and captures the session cookie |
| 5 | Defense Evasion | T1550.004 Web Session Cookie | Replay cookie from a hosting-provider IP; MFA already satisfied |
| 6 | Collection | T1114.002 Remote Email Collection | Read mail via OWA/Graph; look for invoices, vendor and bank threads |
| 7 | Defense Evasion | T1564.008 Email Hiding Rules | Inbox rule moves mail containing vendor names, "invoice", "bank" or the CFO's name to RSS Feeds/Archive and marks as read |
| 8 | Collection / Exfiltration | T1114.003 Email Forwarding Rule | `Set-Mailbox -ForwardingSmtpAddress` or a transport/inbox forwarding rule to an external address |
| 9 | Lateral Movement | T1534 Internal Spearphishing | Send phishing from the compromised mailbox to internal and vendor contacts (these pass SPF/DKIM) |
| 10 | Impact | T1657 Financial Theft | Reply in an existing payment thread with changed bank details; Teams messages to pressure approval or extort |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Email events and headers | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `EmailPostDeliveryEvents` | 1-3, 9 |
| Exchange message trace | Exchange admin center / `Get-MessageTraceV2`, Sentinel `OfficeActivity` | 1, 8, 9 |
| Click telemetry | `UrlClickEvents` | 3 |
| Entra sign-in logs | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 4, 5 |
| M365 audit | `OfficeActivity`, `CloudAppEvents` (Exchange ops, MailItemsAccessed, Teams) | 6-9 |
| Entra audit | `AuditLogs` (MFA method registration, device registration) | persistence |
| Teams audit | `CloudAppEvents` (ChatCreated, MessageSent, external access) | 10 |
| Proxy / DNS | web proxy logs, `DeviceNetworkEvents` | 3 |
| Finance process records | AP change-of-bank tickets, payment run logs | 10 |

## 5. What to look for (detailed)
**Step 1 — Direct Send**
- `EmailEvents` where `SenderFromDomain` is one of our accepted domains AND `EmailDirection == "Inbound"` (or `Intra-org` with an external `SenderIPv4`). Direct Send mail often shows `DeliveryLocation == Inbox`, `AuthenticationDetails` with SPF `fail`/`softfail`/`none`, and no DKIM signature.
- Message headers: `Received:` first hop from an external IP (not our connectors, not EOP outbound ranges) into `*.mail.protection.outlook.com`; `X-MS-Exchange-Organization-AuthAs: Anonymous` (anonymous submission shown as internal-looking) and `X-MS-Exchange-Organization-AuthSource` pointing at the EOP host; empty `ConnectorId` in message trace.
- Also look for senders that are shared mailboxes or non-existent internal addresses, and subjects that mimic printers/scanners ("Scan from Xerox", "New voicemail"). Legitimate sources are printers, MFPs, line-of-business apps and scanners that send via Direct Send; inventory them first.
- Timing: KnowBe4 saw sends in business hours; do not filter to night time only.
- Control status: `Get-OrganizationConfig | fl RejectDirectSend`. If `False`, the whole tenant is exposed; if `True`, hunt for transport rules or connectors that re-allow the pattern (partner connectors with "IP only" validation and wide ranges).

**Steps 2-3 — delivery**
- Attachments with `FileType` `svg`, `html`, `htm`, `shtml`; SVG containing `<script>`, `foreignObject`, `window.location`, `atob(` or `data:text/html`. CAPTCHA-gated landing pages (Cloudflare Turnstile, hCaptcha) before the credential page.
- QR phishing: image or PDF/DOCX attachments with a QR code where the click happens on a mobile (`UrlClickEvents` has no URL, but sign-in shows a mobile user agent from a new IP minutes later).
- Agent Tesla pattern: RAR with double extension `.pdf.uu`, JS then `powershell.exe` fetching `Lincoln.ps1` from `firebasestorage.googleapis.com`. Sender domain `carloxmextos[.]org`. Note that SPF/DKIM/DMARC pass, so `AuthenticationDetails` alone must not clear a message.

**Steps 4-5 — mailbox takeover**
- `SigninLogs` success from a new ASN (hosting/VPN/residential proxy) within minutes after a `UrlClickEvents` hit for the same user; `AuthenticationRequirement == singleFactorAuthentication` is absent but `MfaDetail` shows MFA satisfied via token claim (AiTM). Session cookie replay: same `SessionId`/`UniqueTokenIdentifier` from two ASNs (`AADNonInteractiveUserSignInLogs`).
- `AuditLogs`: `User registered security info`, `Register device`, `Add registered owner to device` after a risky sign-in (attacker persistence). See H22 for device-code and OAuth variants; do not repeat that hunt here.
- Legacy protocols (`IMAP4`, `POP3`, `Authenticated SMTP`, `Exchange ActiveSync`) used after takeover to bypass CA.

**Steps 6-8 — mailbox actions**
- `OfficeActivity`/`CloudAppEvents` operations: `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox` (ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward), `New-TransportRule`, `Add-MailboxPermission`, `Add-RecipientPermission`, `Set-CASMailbox`.
- Rule parameters: `MoveToFolder` in `RSS Feeds`, `Conversation History`, `Archive`, `Deleted Items`; `MarkAsRead=True`; `DeleteMessage=True`; `ForwardTo`/`RedirectTo` external; conditions on `SubjectContainsWords`/`BodyContainsWords` with `invoice`, `payment`, `wire`, `bank`, `remittance`, `ACH`, `swift`, or a vendor name; rule name is punctuation only.
- `MailItemsAccessed` (Audit Premium/E5) with `OperationCount` spikes, `IsThrottled`, `ClientInfoString` of `Client=REST;Client=RESTSystem;` or Graph app, `Folders` Sent Items/Inbox.
- Forwarding: `Get-InboxRule` / `Get-Mailbox | where ForwardingSmtpAddress`. Also `Search-UnifiedAuditLog -Operations "Set-Mailbox"`.

**Step 9 — internal spearphishing**
- `EmailEvents` with `SenderFromAddress` of the compromised user, sent to many recipients (> 20 in 10 min) or to external partners with a URL, followed by a `Delete`/`HardDelete` in Sent Items (`FolderPath` `\Sent Items`, `Operation` `HardDelete` or `SoftDelete`) to hide traces.
- Mail from a legitimate vendor mailbox containing "updated bank details" (vendor account takeover on their side).

**Step 10 — payment fraud and Teams**
- Replies in existing threads (`In-Reply-To`/`References` header matching a prior message, but `Reply-To` header set to a lookalike domain or new address).
- Lookalike domains registered recently (typosquat of our domain or the vendor's) in `Reply-To`.
- Teams audit: `ChatCreated`, `MessageSent` with `CommunicationType` oneOnOne from external tenants or from a compromised internal account; `MeetingParticipantDetail`; external tenant `Tenant ID` not in the allowed list. Storm-0501-style messages ask for payment or threaten data release.
- Finance side: change-of-bank requests followed by a payment within days; bank account number changes approved only via email.

## 6. Hunt queries
**Q1 — Direct Send / own-domain spoof from external IPs (KQL / Defender XDR)**
```kql
let ourDomains = dynamic(["contoso.com","contoso.co.uk"]); // replace with accepted domains
let knownRelays = dynamic([]); // printer/MFP/app relay IPs you approved
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromDomain in~ (ourDomains)
| where isnotempty(SenderIPv4) and SenderIPv4 !in (knownRelays)
| extend Auth = parse_json(AuthenticationDetails)
| extend SPF = tostring(Auth.SPF), DKIM = tostring(Auth.DKIM), DMARC = tostring(Auth.DMARC)
| where SPF in~ ("fail","softfail","none","permerror") or DKIM in~ ("none","fail")
| summarize Msgs=count(), Recipients=dcount(RecipientEmailAddress), Subjects=make_set(Subject, 10),
            Delivered=countif(DeliveryAction=="Delivered"), First=min(Timestamp), Last=max(Timestamp)
            by SenderIPv4, SenderFromAddress, SPF, DKIM
| order by Msgs desc
```
How to read it: each row is an external IP sending mail whose From is our domain but fails SPF. Approved printer/app relays should be allow-listed and then connectors fixed. Everything else with delivered messages is a candidate Direct Send abuse; pivot on `NetworkMessageId` to attachments/URLs. If `SenderIPv4` is empty in your tenant, use message trace with the `ConnectorId` column.

**Q2 — Message trace for anonymous inbound to internal (Exchange Online PowerShell)**
```powershell
Get-MessageTraceV2 -StartDate (Get-Date).AddDays(-10) -EndDate (Get-Date) -Status Delivered |
  Where-Object { $_.SenderAddress -like "*@contoso.com" -and $_.FromIP -notin $approvedRelays } |
  Select Received,SenderAddress,RecipientAddress,Subject,FromIP,Size | Export-Csv directsend.csv
Get-OrganizationConfig | Format-List RejectDirectSend
```
How to read it: `FromIP` that is not one of our connectors or EOP is the signal. `RejectDirectSend = False` means the control is off. Run per 10-day window to cover 90 days.

**Q3 — Suspicious inbox rules and forwarding (Sentinel / OfficeActivity)**
```kql
OfficeActivity
| where TimeGenerated > ago(120d)
| where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox","New-TransportRule")
| extend P = tostring(Parameters)
| extend RuleName = extract(@'"Name","Value":"([^"]*)"', 1, P)
| where RuleName matches regex @'^[\W_]{1,5}$'
     or P has_any ("ForwardingSmtpAddress","ForwardTo","RedirectTo","ForwardAsAttachmentTo")
     or (P has_any ("RSS Feeds","Conversation History","Archive","DeleteMessage") and P has_any ("invoice","payment","wire","bank","remittance","ACH","swift"))
| project TimeGenerated, UserId, ClientIP, Operation, RuleName, P
| order by TimeGenerated desc
```
How to read it: forwarding to an external SMTP address that is not a known partner is high priority. Check `ClientIP` against the user's normal location; rules created from a hosting IP in the same session as a risky sign-in indicate takeover.

**Q4 — AiTM session replay: same session from two ASNs (Sentinel)**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d) and ResultType == 0
| extend ASN = tostring(AutonomousSystemNumber)
| summarize ASNs=make_set(ASN), IPs=make_set(IPAddress, 10), Apps=make_set(AppDisplayName, 10), Cnt=count()
            by UserPrincipalName, SessionId
| where array_length(ASNs) > 1
| order by Cnt desc
```
How to read it: one SessionId from two ASNs is cookie/token replay unless the user roams mobile to Wi-Fi. Exclude pairs where both ASNs are mobile carriers or our egress. Then join to `UrlClickEvents` for the user in the 10 minutes before the first foreign-ASN sign-in.

**Q5 — Spam burst from a compromised user then Sent Items deletion (Defender XDR)**
```kql
let sends = EmailEvents
| where Timestamp > ago(30d) and EmailDirection in ("Outbound","Intra-org")
| summarize Msgs=count(), Rcpts=dcount(RecipientEmailAddress), Urls=countif(UrlCount>0)
            by SenderFromAddress, bin(Timestamp, 10m)
| where Rcpts > 20 and Urls > 5;
let dels = CloudAppEvents
| where Timestamp > ago(30d) and ActionType in ("HardDelete","SoftDelete","MoveToDeletedItems")
| where tostring(RawEventData) has "Sent Items"
| summarize Deletes=count() by AccountObjectId, AccountDisplayName, bin(Timestamp, 30m);
sends | join kind=leftouter dels on $left.Timestamp == $right.Timestamp
| project Timestamp, SenderFromAddress, Msgs, Rcpts, Urls, Deletes
```
How to read it: internal users sending URL-bearing mail to many recipients is the T1534 pattern; a following delete from Sent Items confirms trace-hiding. Tune the join to match on user.

**Q6 — Teams contact from external tenants or by newly compromised accounts (Sentinel / CloudAppEvents)**
```kql
CloudAppEvents
| where Timestamp > ago(30d) and Application == "Microsoft Teams"
| where ActionType in ("ChatCreated","MessageSent","MemberAdded")
| extend Raw = parse_json(RawEventData)
| extend ExternalTenant = tostring(Raw.CommunicationType), Participants = tostring(Raw.Members)
| where Participants has "#EXT#" or tostring(Raw) has_any ("ExternalAccess","Federated")
| summarize Chats=count(), Targets=dcount(tostring(Raw.ChatThreadId)) by AccountDisplayName, IPAddress
| order by Chats desc
```
How to read it: one external or newly active account opening many one-to-one chats is vishing/extortion outreach. Compare with the user's sign-in anomaly times from Q4.

**Q7 — Splunk: external forwarding and rule creation (Office 365 Management Activity add-on)**
```spl
index=o365 sourcetype="o365:management:activity" Workload=Exchange (Operation="Set-Mailbox" OR Operation="New-InboxRule" OR Operation="Set-InboxRule" OR Operation="UpdateInboxRules")
| eval p=mvjoin('Parameters{}.Value'," ")
| where match(p,"(?i)ForwardingSmtpAddress|ForwardTo|RedirectTo") OR match(p,"(?i)RSS Feeds|Conversation History") 
| stats min(_time) as first max(_time) as last values(ClientIP) as ips values(Operation) as ops by UserId
```
How to read it: users with external forwarding/redirect or hiding folders; sort by `first` and check each against the sign-in anomaly list.

## 7. Checklist
**Scoping**
- [ ] Confirm `RejectDirectSend` state (`Get-OrganizationConfig`) and record it.
- [ ] Inventory legitimate devices and apps that rely on Direct Send (printers, MFPs, ERP) and their IPs, and get owners' sign-off.
- [ ] Confirm retention: `EmailEvents` (30 d), message trace (90 d), `OfficeActivity`/audit (≥ 180 d), `MailItemsAccessed` licensing (Audit Premium).
- [ ] Confirm Teams external access settings and which tenants are federated.
- [ ] Get a list of finance/AP staff and recent change-of-bank requests from the finance team.

**Execution**
- [ ] Run Q1 and Q2; list every external IP sending as our domain and classify as approved relay or unknown.
- [ ] For unknown senders, pull attachments and URLs for the same `NetworkMessageId`; look for SVG/HTML, QR codes, and `.pdf.uu` RAR files.
- [ ] Search email for `carloxmextos[.]org` and `Lincoln.ps1` fetches from `firebasestorage.googleapis.com` in proxy/Defender logs.
- [ ] Run Q3 across all mailboxes (not only users that clicked). Triage every external forward, every punctuation-only rule name.
- [ ] Run Q4; for each multi-ASN session, check `UrlClickEvents` and `AuditLogs` for MFA method or device registration changes.
- [ ] Run Q5 and Q7 for internal spam bursts and Sent Items deletions.
- [ ] Run Q6; review external Teams contacts and any Teams message mentioning payment, extortion or "IT support".
- [ ] Compare finance change-of-bank requests in the last 90 days with email threads: verify each by callback to the number on file.
- [ ] Check connectors and transport rules in Exchange admin center for permissive partner connectors or bypass-spam-filtering rules.

**Close-out**
- [ ] Record: spoofed sender addresses, source IPs, accounts taken over, rules/forwards found, payments affected.
- [ ] If `RejectDirectSend` was off and no legitimate dependency exists, raise change to enable it. If dependencies exist, schedule migration to a connector with certificate or IP restriction.
- [ ] Hand confirmed IOCs and detection logic to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Own-domain mail from external IP, SPF fail | IP is a known printer/MFP/ERP relay, subject matches the device template | Unknown IP, subject mimics voicemail/invoice/HR, goes to executives or finance, contains SVG/QR/link |
| Inbox rule with forwarding | Created by the user in Outlook from a corporate IP, forwards to a known partner or own personal address under policy | Created from a hosting/VPN IP, external recipient not in the vendor list, punctuation-only name, moves finance mail to RSS Feeds |
| Multi-ASN session | Mobile network hop, VPN split tunnel | One ASN is hosting provider and the second is the user's home; token replay after a URL click |
| Reply with new bank details | Verified by callback to a known number, vendor confirmed | `Reply-To` differs from `From`, recently registered lookalike domain, urgent tone, reply in thread from an unfamiliar IP |
| Teams message from external account | Known partner or vendor, matches a business context | Account new to us, asks to install remote tools or pay, or comes from a compromised internal user |
| Sent Items deletion after bulk send | User cleaning up a mistaken send | Deletion within minutes of a >20 recipient URL-bearing send |

## 9. If confirmed (first response)
- Enable `RejectDirectSend` (after checking dependencies), and block the abusing IPs and sender domains at EOP.
- Disable the compromised account **and** revoke sessions (`Revoke-MgUserSignInSession`); keep disabled at least 1 h because access tokens remain valid.
- Remove malicious inbox rules, forwarding addresses and delegates; remove registered MFA methods and devices added by the attacker (see H22 for device cleanup).
- Run a content search and purge (`New-ComplianceSearchAction -Purge`) for phishing messages and lookalike replies sent from or to the account.
- Notify finance: freeze payments to changed bank accounts; contact the bank for recall within the first hours; notify affected vendors.
- Reset password and re-register MFA with phishing-resistant methods; review for other mailboxes touched by the same IP.
- Report to law enforcement (IC3 or national equivalent) for payment fraud.

## 10. Detection engineering follow-up
- Analytic rule: Q1 (own-domain sender, SPF fail, external IP) with an approved-relay allow-list.
- Analytic rule: Q3 (external forwarding, punctuation-only names, finance keywords) near-real-time.
- Analytic rule: Q4 (session ID across ASNs) joined to `UrlClickEvents`.
- Analytic rule: Teams external chat burst (Q6).
- **Hardening:**
  - `Set-OrganizationConfig -RejectDirectSend $true`; move devices to authenticated SMTP submission or a locked-down connector.
  - Publish SPF `-all`, DKIM on all domains, DMARC `p=reject` and use mail flow rule "Authentication-Results fail from own domain".
  - Block external auto-forwarding (outbound spam policy "Off"), disable legacy authentication and app passwords.
  - Phishing-resistant MFA (FIDO2, passkeys), Conditional Access with compliant device and token protection, block anonymous proxy sign-ins.
  - Block or sandbox SVG, HTML and `.uu` attachments; enable Safe Links and QR-code detection.
  - Restrict Teams external access to allow-listed tenants; tune Quick Assist and remote-help blocking.
  - Finance process: out-of-band callback for any bank-detail change; dual approval.

## 11. References
- https://microsoft.com/en-us/security/blog/2026/07/23/email-threat-landscape-q2-2026-trends-and-insights
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
- https://blog.knowbe4.com/direct-send-how-attackers-weaponize-your-infrastructure-against-you
- https://www.rapid7.com/blog/post/dr-microsoft-365-direct-send-abuse/
- https://blogs.microsoft.com/on-the-issues/2026/03/04/how-a-global-coalition-disrupted-tycoon/
- https://securitylabs.datadoghq.com/articles/azure-blob-storage-ransomware-four-methods/ (cloud extortion context, `research/05 §2.4`)
