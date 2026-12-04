# H26 — Third-party SaaS integration / OAuth token theft and SaaS data exfiltration (Salesforce, Workspace, M365)

| Field | Value |
|---|---|
| Hunt ID | H26 |
| Category | Cloud / SaaS |
| Priority | **P1** |
| Intel basis | ShinyHunters Salesforce OAuth + vishing campaign (Microsoft 2026-07-13; fake "Data Loader" connected app, guest-user Aura abuse; upstream Salesloft Drift Aug 2025 and Gainsight Nov 2025); Klue integration compromise (Jun 11-12 2026; 195 orgs per CSA; Icarus claimed, Microsoft tracks Storm-3138; IP `138.226.246.94` used Jun 11; 8x8 8-K 2026-06-23); Context.ai Google Workspace OAuth to Vercel (Apr 2026); Instructure (May 2026); Amgen (8-K 2026-07-31) and iRhythm (8-K 2026-06-15) third-party cloud data theft. Refs: `research/04 §1a, §1b, §3, §5`, `research/05 §1.6` |
| Intel confidence | Medium-High for ShinyHunters/Klue (Microsoft, CSA, BleepingComputer); Low for Amgen/ShinyHunters link and Anodot/Snowflake (both unverified) |
| Preconditions | We run Salesforce (or another CRM/SaaS holding customer data) and/or Google Workspace, or have SaaS-to-SaaS integrations (sales-intelligence, support, analytics tools) authorised with OAuth. Entra SSO in front of SaaS apps. Skip the Salesforce parts if there is no Salesforce org; the Entra/M365 enterprise-app parts still apply |
| Time window | 2025-08-01 → today (Drift lineage) for connected-app inventory; 2026-01-01 → today for event hunts. Klue-specific window: 2026-06-01 → 2026-06-30 |

## 1. Hypothesis
An adversary (ShinyHunters-style vishing crew, or a compromised SaaS vendor such as Klue) holds valid OAuth tokens or a malicious connected app in one of our SaaS tenants and is bulk-exporting CRM, support or file data through the API, which would be visible as a new or lookalike connected app, consent shortly after a help-desk or phone contact, API/Bulk/ReportExport volume from an integration IP that differs from the vendor's usual ranges, and guest-user Aura calls.

## 2. Threat intel summary
- **ShinyHunters (Microsoft 2026-07-13):** vishing walks a user through authorising a fake connected app that looks like Salesforce "Data Loader"; also credential stuffing, AiTM, device-code phishing and guest-user Aura abuse on Experience Cloud sites. Claimed ~1,000 victim orgs is unconfirmed. Salesloft Drift (Aug 2025) and Gainsight (Nov 2025) were upstream token-theft events.
- **Klue (Jun 11-12 2026):** malicious code push harvested customers' OAuth tokens for Salesforce, HubSpot, SharePoint, Zoom, Gong, Chorus, Clari, Google Drive and Slack. 195 orgs exposed per CSA; confirmed victims include 8x8, Huntress, Gong. TechCrunch: a 2022 pilot credential was never decommissioned. Salesforce disabled the app. IP `138.226.246.94` used Jun 11.
- **Context.ai to Vercel (Feb-Apr 2026):** infostealer at Context.ai (unverified timeline), its Google Workspace OAuth app abused, a Vercel employee Workspace account taken over, env vars not marked sensitive read. Chrome extension pulled Mar 27.
- **Instructure (May 2026):** Salesforce tenant compromise, 30M+ per TechCrunch (275M figure unverified); initial vector sources conflict; TechCrunch says vishing.
- **Amgen (8-K 2026-07-31) and iRhythm (2026-06-15):** data in third-party-hosted cloud / business apps stolen; cause undisclosed. ShinyHunters link for Amgen is unverified.
- **Early 2026 vishing of SSO (Okta/Entra):** Charter, Carnival, Harvard, UPenn, Figure data theft per TechCrunch (`research/05 §1.6`).
- Anodot connector to Rockstar Snowflake (stolen connector tokens) is single-source and unverified; treat as a pattern only.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.004 Spearphishing Voice | Call a salesperson or admin posing as IT; direct them to the Salesforce/Entra connect-app page |
| 2 | Persistence | T1671 Cloud Application Integration | User approves a connected app named like "Data Loader" / "My Ticket Portal"; attacker gets a refresh token independent of the user's password |
| 3 | Credential Access | T1528 Steal Application Access Token | Alternatively steal tokens from a vendor integration (Klue-style) or Workspace OAuth grant (Context.ai-style) |
| 4 | Defense Evasion | T1550.001 Application Access Token | Replay tokens from VPS/proxy IPs; MFA never challenged because token auth |
| 5 | Initial Access / Discovery | T1078.004 Cloud Accounts | Guest-user Aura calls against Experience Cloud site; SSO sign-in as a phished user to enumerate SaaS apps |
| 6 | Collection | T1213.004 Customer Relationship Management Software | SOQL bulk queries, Bulk API jobs and report exports on Account, Contact, Opportunity, Case, User objects |
| 7 | Lateral Movement | T1199 Trusted Relationship | Pivot from the vendor's token pool into our tenant with the integration's legitimate scopes |
| 8 | Exfiltration | T1567 Exfiltration Over Web Service | Pull data over the SaaS API to attacker infrastructure; later extortion by leak site |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| Salesforce Event Monitoring | `LoginEvent`, `ApiEvent`, `ReportEvent`/`ReportExport`, `BulkApiResultEvent`, `LoginAsEvent`, `ConnectedApp` setup audit trail (`SetupAuditTrail`); Event Log Files | 2, 4-7 |
| Entra | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` (consent, service principal), `AADServicePrincipalSignInLogs` | 2-4 |
| Defender for Cloud Apps | `CloudAppEvents` (Salesforce connector), `OAuthAppInfo` | 2, 6 |
| Google Workspace | Admin audit `token` activity log, `login` log, Drive audit (via Sentinel/SIEM or API) | 3, 6 |
| Telephony / help desk | Ticketing and call logs | 1 |
| Proxy / DNS | Web proxy | 8 |

## 5. What to look for (detailed)
**Step 1-2 — vishing and consent**
- Salesforce `SetupAuditTrail`: `Section = "Connected Apps"` / `Action` like `createdConnectedApp`, `changedConnectedAppOAuthPolicy`, or a new `ConnectedApp` named "Data Loader", "Salesforce Data Loader", "DataLoader", "Data Import", "My Ticket Portal" or any app not in the approved inventory. The real Data Loader is a Salesforce-published client with a known consumer key; a custom app with the same display name is the tell.
- New OAuth consumer authorisation for a user who also opened a help-desk ticket or reported an unsolicited call in the same hour. Correlate user + minutes.
- `LoginEvent` with `LoginType = "Remote Access 2.0"` or `OAuth` for a user who never used API login before; `Application` field = the lookalike name.
- Entra `AuditLogs`: `Consent to application`, `Add service principal`, `Add delegated permission grant` for enterprise apps with scopes `api`, `refresh_token`, `offline_access`, `full`.
- SSO sign-ins to the Salesforce/Okta/Entra app by users with risk level high (Microsoft's guidance: risk score 90+ in `CloudAppEvents`).

**Step 3-4 — integration token theft (Klue/Drift/Gainsight class)**
- Integration user (the Salesforce user tied to the third-party connected app) with `ApiEvent.SourceIp` outside the vendor's documented ranges. Compare to 90-day baseline; `138.226.246.94` on 2026-06-11 is a specific IOC to search in all SaaS logs, not only Salesforce.
- Same connected app suddenly using more `Query`/`QueryMore`/`describe` calls than normal, with `Records` returned in the 100k+ range, or running outside the vendor's business-hours pattern.
- Vendor notified of an incident (Klue, Gainsight, Salesloft Drift) = all tokens for that vendor are suspect: check last use and revoke.
- Google Workspace token log: `authorize` events for third-party apps with scopes `drive`, `gmail`, `calendar`, `admin.directory`; app client IDs seen in the first 30 days; AI note-takers / research tools approved by individuals.
- M365: enterprise apps with application permissions `Mail.Read`, `Sites.Read.All`, `Files.Read.All`, owner outside tenant.

**Step 5 — Experience Cloud guest-user abuse**
- Salesforce Experience Cloud site URL paths `/s/sfsites/aura` with `aura.context` and `aura.token=undefined`; POST bursts of `getItems`, `getRecord`, `getObjectInfo`, `getListUi`, or `ApexActionController` from guest-user context (user type "Guest"); Event Log Files `ApiEvent`/`URI` with unauthenticated guest profile. Look for the Guest profile reading Contact/Account/Case or custom objects with record counts in the thousands, via sequential Id enumeration or scoped list views.
- Guest-user profile having "View All" or `Read` on standard objects, or guest sharing rules enabled.

**Step 6-8 — collection and exfil**
- `ReportEvent` / `ReportExport` with `ExportFileFormat` CSV/XLSX and large `RowsProcessed`; `BulkApiResultEvent` downloads by a user who has never run bulk jobs; `ApiEvent.Query` containing `SELECT ... FROM Contact/Account/Opportunity/User` with no `WHERE` and `LIMIT` absent.
- Bulk job followed by downloads from a VPS ASN. Data volumes: more than 10x the user's 30-day average rows.
- Slack/Gong/HubSpot/SharePoint: token-based API access from an IP never seen for that integration, including Drive file listing at scale from a Workspace OAuth grant.
- Extortion email to execs or a leak-site mention of the company; search email for "ShinyHunters" / "Icarus" names.

## 6. Hunt queries
**Q1 — new or lookalike OAuth app consents in Entra (KQL / Sentinel)**
```kql
AuditLogs
| where TimeGenerated > ago(120d)
| where OperationName in ("Consent to application","Add service principal","Add delegated permission grant","Add app role assignment to service principal")
| extend App = tostring(TargetResources[0].displayName), Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress)
| extend Props = tostring(TargetResources[0].modifiedProperties)
| where App matches regex @"(?i)(data ?loader|ticket|portal|import|sync|connector|assistant)" or Props has_any ("offline_access","full_access_as_app","Mail.Read","Files.Read.All","Sites.Read.All")
| summarize First=min(TimeGenerated), Ops=make_set(OperationName), IPs=make_set(ActorIP) by App, Actor
| order by First desc
```
How to read: list every app and user. Anything not in the approved app inventory, or created by a non-admin, goes to Q2 and the vendor/owner check.

**Q2 — Salesforce connected-app activity from CloudAppEvents (Defender XDR)**
```kql
CloudAppEvents
| where Timestamp > ago(90d)
| where Application has "Salesforce"
| where ActionType has_any ("ApiEvent","ReportExport","BulkApi","LoginEvent","Query","Export","Bulk")
| extend App = tostring(RawEventData.ConnectedAppName), Rows = toint(RawEventData.RowsProcessed)
| summarize Events=count(), Rows=sum(Rows), IPs=dcount(IPAddress), IPList=make_set(IPAddress, 15), First=min(Timestamp), Last=max(Timestamp) by AccountDisplayName, App
| where Events > 500 or Rows > 100000 or IPs >= 4
| order by Rows desc
```
How to read: high-volume integrations; compare each app's `IPList` with the vendor's published ranges. Field names depend on the connector version; confirm against a sample `RawEventData`.

**Q3 — IOC and rare-IP check across SaaS and sign-in telemetry (KQL)**
```kql
let iocs = dynamic(["138.226.246.94"]);
union isfuzzy=true
 (CloudAppEvents | where Timestamp > ago(180d) | where IPAddress in (iocs) | project Timestamp, Src="CloudApp", Account=AccountDisplayName, Application, ActionType, IPAddress),
 (SigninLogs | where TimeGenerated > ago(180d) | where IPAddress in (iocs) | project Timestamp=TimeGenerated, Src="Signin", Account=UserPrincipalName, Application=AppDisplayName, ActionType=tostring(ResultType), IPAddress),
 (AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(180d) | where IPAddress in (iocs) | project Timestamp=TimeGenerated, Src="NonInt", Account=UserPrincipalName, Application=AppDisplayName, ActionType=tostring(ResultType), IPAddress)
| order by Timestamp asc
```
How to read: any hit is a confirmed-contact lead (Klue, Jun 11). Zero hits does not clear you; the attacker used other IPs against other victims.

**Q4 — OAuth-token sign-ins from hosting ASNs for SaaS apps (Sentinel)**
```kql
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(90d)
| where ResultType == 0
| where AppDisplayName has_any ("Salesforce","Gong","Slack","HubSpot","Zoom","Klue","Clari","Chorus")
| extend ASN = tostring(AutonomousSystemNumber)
| summarize Count=count(), Countries=make_set(tostring(LocationDetails.countryOrRegion)), IPs=make_set(IPAddress, 15) by UserPrincipalName, AppDisplayName, ASN
| where Count > 50 and array_length(Countries) > 1
| order by Count desc
```
How to read: service-like accounts or users whose SaaS token traffic spans several countries/ASNs within 90 days.

**Q5 — Workspace token grants (Splunk SPL, Google Workspace add-on)**
```spl
index=gws sourcetype="gws:reports:token" "events{}.name"=authorize
| stats min(_time) as first dc(actor.email) as users values(actor.email) as who values("events{}.parameters{}.value") as scopes by "events{}.parameters{}.client_id", app_name
| where users>=1 AND match(scopes,"(drive|gmail|admin\.directory|calendar)")
| sort first
```
How to read: new client IDs with sensitive scopes since the Context.ai window (Feb 2026). Review each against the approved-apps list; unknown AI tools go to Q6 checklist item.

**Q6 — Salesforce Event Log File export (Splunk SPL)**
```spl
index=salesforce sourcetype="sfdc:eventlogfile" (EVENT_TYPE=API OR EVENT_TYPE=ReportExport OR EVENT_TYPE=BulkApi OR EVENT_TYPE=Login)
| eval rows=coalesce(ROWS_PROCESSED, ROWS_RETURNED, 0)
| stats sum(rows) as rows dc(CLIENT_IP) as ips values(CLIENT_IP) as src values(CONNECTED_APP_NAME) as apps by USER_ID, EVENT_TYPE
| where rows>100000 OR ips>=4
| sort -rows
```
How to read: users/integrations returning bulk rows. Field names vary by log type; confirm schema.

## 7. Checklist
**Scoping**
- [ ] List every SaaS holding customer or business data (Salesforce, HubSpot, Gong, Snowflake, Drive, Slack) and its owner.
- [ ] Export the inventory of connected apps / OAuth grants per SaaS and mark approved vs unknown (Salesforce Setup > Connected Apps OAuth Usage; Entra enterprise apps; Workspace third-party app access).
- [ ] Confirm Salesforce Event Monitoring (or Shield) licence and log retention; if missing, record as a data gap.
- [ ] Ask the vendor-management team which of our vendors are on the Klue, Gainsight, Salesloft Drift or Context.ai customer lists, and get any vendor IOC notices.
- [ ] Confirm retention for `AuditLogs`, `AADNonInteractiveUserSignInLogs`, `CloudAppEvents` of 120+ days.

**Execution**
- [ ] Run Q1 and review each non-approved consent; check publisher verification and creation date.
- [ ] Run Q3 for `138.226.246.94` across all logs and proxy/firewall; also search email gateway.
- [ ] Run Q2/Q6; for each high-volume integration compare IPs with vendor-documented ranges.
- [ ] Run Q4 for token-based sign-ins spanning countries.
- [ ] Salesforce: review `SetupAuditTrail` for new/changed connected apps and "Manage Connected Apps" permission grants since 2025-08-01.
- [ ] Experience Cloud: review guest-user profile object permissions and Aura request volumes in Event Log Files.
- [ ] Review help-desk/phone logs for unsolicited-call reports and password/MFA resets in the 24 h before any consent.
- [ ] Run Q5 on Google Workspace token log; list apps with Drive/Gmail scopes granted in 2026.
- [ ] For each lead, pull the full timeline: consent, first API call, rows exported, source IPs.

**Close-out**
- [ ] Revoke tokens of any unknown or unused app; document owners who have no business justification.
- [ ] Record: apps found, data objects touched, row counts, IPs, notification obligations.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| New connected app "Data Loader" | Official Salesforce Data Loader with the Salesforce-published consumer key, used by a known admin from corporate IP | Custom app with the same name, created/authorised by a sales user, authorised right after an inbound call |
| Integration API volume spike | Vendor sync after a contract change, source IP in the vendor's documented range | IP from VPS/proxy ASN, rows 10x baseline, queries without `WHERE`, outside vendor hours |
| OAuth grant with Drive/Mail scopes | Verified publisher, approved by IT, owner known | Unverified publisher, AI/"productivity" tool adopted by one user, no ticket |
| Guest-user Aura calls | Normal portal page loads, low volume | Sequential record enumeration or `getItems` for objects the site does not display |
| Report export | Finance/ops user exporting a known weekly report | New user, large `RowsProcessed`, export followed by sign-in from new ASN |

## 9. If confirmed (first response)
- Revoke the connected app/OAuth tokens (Salesforce: revoke OAuth usage and block the connected app; Entra: delete the service principal and revoke refresh tokens; Workspace: revoke token and disable the app).
- Reset the affected users, kill their sessions, rotate integration-user credentials and API keys stored in the SaaS.
- Preserve Event Log Files, SetupAuditTrail and Entra logs before retention expires.
- Quantify exported records by object and sensitivity for notification decisions (8-K triggers if public).
- Disable guest-user object access and sharing rules if Aura abuse is confirmed.
- Notify the vendor and ask for their IOC set; block `138.226.246.94` and any new IPs.
- Alert help desk to the vishing script and add call-back verification.
- Brief executives and legal on extortion contact.

## 10. Detection engineering follow-up
- Rule: new connected app / Entra consent with offline_access or full scopes by a non-admin (Q1).
- Rule: integration IP outside the allow-listed vendor ranges (Q2/Q4).
- Rule: Salesforce `ReportExport`/Bulk API above per-user baseline.
- Rule: guest-user Aura request rate and object variety.
- **Hardening:** restrict Salesforce connected app self-authorisation ("Admin approved users are pre-authorized"); IP allow-list integrations (Salesforce login IP ranges per connected app); require phishing-resistant MFA for SSO; disable user consent in Entra / Workspace; remove unused integrations and old pilot credentials (the Klue root cause); remove guest-user access to standard objects; call-back verification for help-desk MFA and consent requests.

## 11. References
- https://microsoft.com/en-us/security/blog/2026/07/13/defending-saas-based-applications-against-shinyhunters-oauth-abuse
- https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/
- https://bleepingcomputer.com/news/security/klue-oauth-breach-linked-to-icarus-salesforce-data-theft-attacks
- https://thehackernews.com/2026/06/salesforce-disables-klue-app.html
- https://vercel.com/kb/bulletin/vercel-april-2026-security-incident.md
- https://www.trendmicro.com/en_us/research/26/d/vercel-breach-oauth-supply-chain.html
- https://pushsecurity.com/blog/analyzing-the-instructure-breach
- https://bleepingcomputer.com/news/security/amgen-says-cloud-data-breach-exposed-patient-health-proprietary-info
- https://techcrunch.com/2026/09/15/the-worst-hacks-and-breaches-of-2026-so-far/
- https://helpnetsecurity.com/2026/01/23/okta-vishing-adaptable-phishing-kits
