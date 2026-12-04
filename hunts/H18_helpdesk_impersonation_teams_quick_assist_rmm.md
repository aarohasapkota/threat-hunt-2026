# H18 — Help-desk impersonation via Teams, Quick Assist and RMM abuse

| Field | Value |
|---|---|
| Hunt ID | H18 |
| Category | Endpoint |
| Priority | **P1** |
| Intel basis | Microsoft "Help on the line" Teams support-call compromise (2026-03-16) and "Impersonating IT support" (2026-09-02); Blumira (2026-06-05); Microsoft Q3 email report (2026-11-05: ~141,000 malicious Teams call attempts, 88% show ordinary personal names); GTIG ransomware TTPs (2026-03-16: UNC5833 helpdesk impersonation to Quick Assist then CLOP; RMM in ~24% of intrusions); Huntress and Red Canary RMM abuse reports; Sophos (RemSupp when Quick Assist is blocked). Refs: `research/05 §4.2–4.3`, `research/03 §1.2, §3` |
| Intel confidence | Medium to High: Microsoft posts are primary but were read via the research summary only [S]; Black Basta/Chaos links and the Zscaler Go backdoor are secondary. NetBird as an abused RMM has no source in the research (gap). |
| Preconditions | Microsoft Teams with external access (federation) enabled, or guest/unmanaged-tenant chat allowed; Quick Assist (Store app) or Teams "request control" not blocked; users able to install software or run an MSI; Defender XDR or Sysmon with command lines. |
| Time window | 2026-01-01 → today (Microsoft posts date from Mar 2026; GTIG describes 2025 intrusions). RMM inventory baseline: 180 days. |

## 1. Hypothesis
An adversary posing as our IT help desk has contacted one or more users from an external Microsoft 365 tenant (Teams chat or call), often after flooding the user's mailbox, and persuaded them to start Quick Assist or approve a Teams remote-control request. The adversary then installed one or more RMM tools (AnyDesk, ScreenConnect, Atera, RustDesk, Splashtop, MeshAgent, RemSupp) for persistence. This would be visible as an external-tenant Teams message or call shortly after an email flood, `QuickAssist.exe` or `RemoteHelp` activity on the user's device, then discovery commands and RMM installers within minutes.

## 2. Threat intel summary
- **Microsoft 2026-03-16 and 2026-09-02:** external-tenant Teams chats and voice calls impersonating IT support; victim is asked to launch Quick Assist or approve Teams request control; follow-on remote tooling gives enterprise-wide access (`research/05 §4.3`) [S].
- **Scale (Microsoft Q3 email report, 2026-11-05):** ~141,000 malicious Teams call attempts in Q3; 88% of the calling identities show ordinary personal names rather than "help desk". Do not hunt on the display name "IT" alone.
- **Email bombing first:** hundreds of messages per minute create the pretext ("we see your mailbox problem"). Blumira (2026-06-05) describes the same playbook [S].
- **Follow-on tools:** AnyDesk, ScreenConnect, a Go backdoor (Zscaler), Black Basta/Chaos ransomware ties (Sophos/BleepingComputer) [S]. UNC5833 helpdesk impersonation to Quick Assist led to CLOP (GTIG, 2025 intrusions).
- **RMM abuse trend (Huntress):** +277% YoY in 2025, about a quarter of incidents; Atera associated with ransomware in more than 50% of cases; RustDesk/Atera to ransomware in 1–2 hours [S]. Red Canary: four RMM tools on one host. Cato: multi-RMM persistence. ScreenConnect delayed use (a February click, a July login) [S].
- **Blocklist workaround:** Sophos reports RemSupp used when Quick Assist is blocked [S]. GTIG lists RMM in ~24% of ransomware intrusions (AnyDesk 10%, ScreenConnect, Splashtop, MeshAgent, RustDesk, Teramind, Time Doctor).
- **Not confirmed in the research:** specific attacker tenant names, domains or IPs. This hunt is behavioural.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1667 Email Bombing | Sign the target's address up to many lists; hundreds of messages per minute |
| 2 | Initial Access | T1566.003 Spearphishing via Service, T1656 Impersonation | Teams chat or call from an external tenant claiming to be IT/help desk, offering to fix the mail flood |
| 3 | Execution | T1204 User Execution | User opens Quick Assist (Store app) and reads out the code, or accepts a Teams "request control" |
| 4 | Command and Control | T1219 Remote Access Tools (Quick Assist) | Interactive remote session on the user's desktop |
| 5 | Execution | T1059.001 PowerShell | Attacker downloads and runs a script or MSI through the shared session |
| 6 | Persistence | T1219.002 Remote Desktop Software (RMM) | Install AnyDesk/ScreenConnect/Atera/RustDesk/Splashtop/MeshAgent/RemSupp; sometimes several on one host |
| 7 | Discovery | T1087.002 Domain Account, T1018 Remote System Discovery | `whoami /all`, `net group "domain admins" /domain`, `nltest /dclist`, `nslookup` |
| 8 | Exfiltration / Impact | T1567.002 Exfil to Cloud Storage, T1486 Data Encrypted for Impact | Rclone/MEGAsync exfil, then ransomware (Black Basta/Chaos/CLOP-linked) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Teams/M365 audit | `CloudAppEvents`, `OfficeActivity` (Teams ops: `ChatCreated`, `MessageSent`, `MemberAdded`, `TeamsSessionStarted`), Teams call logs | 2 |
| Defender for Office / mail | `EmailEvents` (counts per recipient per minute) | 1 |
| Endpoint process / network | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, Sysmon 1/3/11/22 | 3–8 |
| Services and tasks | System 7045, Security 4697, 4698 | 6 |
| Proxy / DNS | web proxy, `DeviceNetworkEvents` URL/domain fields | 4, 6 |
| Software inventory | MDE `DeviceTvmSoftwareInventory`, Intune, SCCM | 6 baseline |
| Help-desk ticketing | ITSM records of real remote-assist sessions | triage |

## 5. What to look for (detailed)
**Step 1 — email flood**
- `EmailEvents` with `RecipientEmailAddress` receiving more than 100 messages from at least 20 distinct sender domains within 10 minutes, mostly newsletters and sign-up confirmations (list subscription bombs). Subjects such as "Welcome", "Confirm your subscription", "Your order". Spam filtered to Junk still counts.
- Window: Teams contact normally follows within 5–60 minutes of the flood peak. This is the best join between steps 1 and 2.

**Step 2 — Teams contact from outside**
- Teams audit operations `ChatCreated`, `MessageSent`, `MemberAdded` (or `TeamsSessionStarted`/call records) where the participant's tenant ID differs from ours (`ParticipantInfo`, `CommunicationType` `OneOnOne`, `ExternalAccess` or `UserType` guest/external). Also first contact: the external user had no prior chats with anyone in our tenant.
- Display names look like ordinary people (88% in Microsoft's data). Names with "help", "support", "IT", "admin" are also still used; do not rely on either.
- Calls: external-tenant call to the user lasting 5–45 minutes, followed by endpoint activity (step 3) on the same user's device.
- A new federated tenant domain contacting several of our users within a day.

**Step 3–4 — Quick Assist and request control**
- Process `QuickAssist.exe` (Store app path under `C:\Program Files\WindowsApps\MicrosoftCorporationII.QuickAssist_*\`) or `quickassist.exe`/`RemoteHelp`/`quickassist://` URI launches. Child processes of the helper process: `cmd.exe`, `powershell.exe`, `msiexec.exe`, `curl.exe`, `bitsadmin.exe`.
- Network: connections to `remoteassistance.support.services.microsoft.com` and related Microsoft relay hosts from the user's device (research names this one). Compare to the baseline of IT-run sessions from known help-desk addresses.
- Teams: `ms-teams.exe` with screen sharing/remote control, Teams `request control` approved during an external call. Where the audit cannot show control, correlate call end time with `DeviceProcessEvents` on the user's device.
- If Quick Assist is blocked by policy, look for alternatives launched the same way: RemSupp, AnyDesk, "Remote Help", "Windows Remote Assistance" (`msra.exe`).

**Step 5–6 — RMM installation**
- Installers or portable EXEs from user-writable paths (`%TEMP%`, `Downloads`, `%APPDATA%`, `C:\Users\Public`) for: AnyDesk (`AnyDesk.exe`, service `AnyDesk`), ScreenConnect/ConnectWise Control (`ScreenConnect.ClientService.exe`, `ScreenConnect.WindowsClient.exe`, MSI with an instance-id-named service `ScreenConnect Client (<instance>)`), Atera (`AteraAgent.exe`, `AgentPackageWindowsInstaller`), RustDesk (`rustdesk.exe`), Splashtop (`SRService.exe`, `SRManager.exe`), MeshAgent (`MeshAgent.exe`), RemSupp, Teramind, Time Doctor, NetBird (no source for abuse, but include in the inventory).
- `msiexec /i http...` or `msiexec /i` with a URL, `/qn`, `/quiet`; or `curl -o ... .msi` then `msiexec`.
- Service creation (7045/4697) with RMM names; Run keys; scheduled tasks (4698) created by the RMM agent; Sysmon 22 DNS lookups for relay domains (`*.screenconnect.com` instance hosts, AnyDesk relay, `rustdesk` ID/relay servers, Atera `agent-api.atera.com`/`app.atera.com`).
- More than one RMM product on one host within a week (Red Canary: four on one host). Any RMM not in our approved list is a finding even if the vendor is "legitimate".
- RMM install outside change windows or on a host with no ITSM ticket; delayed use (install in one month, first connection weeks later) so keep a 180-day look-back on install events.

**Step 7–8 — hands-on-keyboard after remote session starts**
- Within 30–120 seconds of the session start: `cmd.exe`/`powershell.exe` running `whoami /all`, `net user`, `net group "Domain Admins" /domain`, `nltest /dclist:`, `ipconfig /all`, `nslookup`, `systeminfo`, `arp -a`. Discovery bursts of 5+ distinct commands in 5 minutes by a normal user.
- Credential and exfil tooling per GTIG: Mimikatz, `Veeam-Get-Creds.ps1`, Advanced IP Scanner/SoftPerfect/Angry IP, Rclone, MEGAsync, restic, WinSCP, AzCopy.
- New account creation (4720), tunnelers (cloudflared, SystemBC, chisel) and ransomware staging (see H17/H20 for pre-encryption signs).

## 6. Hunt queries
**Q1 — external-tenant Teams contact after an email flood (KQL / Sentinel + Defender)**
```kql
let flood = EmailEvents
| where Timestamp > ago(90d) and EmailDirection == "Inbound"
| summarize Msgs=count(), Senders=dcount(SenderFromDomain) by RecipientEmailAddress, bin(Timestamp, 10m)
| where Msgs >= 100 and Senders >= 20
| project FloodTime=Timestamp, User=tolower(RecipientEmailAddress), Msgs, Senders;
let teams = CloudAppEvents
| where Timestamp > ago(90d) and Application == "Microsoft Teams"
| where ActionType in ("ChatCreated","MessageSent","MemberAdded","TeamsSessionStarted")
| extend Raw = tostring(RawEventData)
| where Raw has "ExternalAccess" or Raw has "OtherTenant" or Raw has "Guest" or tostring(RawEventData.CommunicationType) in ("OneOnOne","GroupChat") and Raw !has tostring(RawEventData.OrganizationId)
| project TeamsTime=Timestamp, User=tolower(AccountDisplayName), AccountId, ActionType, IPAddress, Raw;
flood | join kind=inner teams on User
| where TeamsTime between (FloodTime .. (FloodTime + 2h))
| project User, FloodTime, Msgs, Senders, TeamsTime, ActionType, IPAddress
```
How to read: a user hit by 100+ messages from 20+ domains and then contacted via Teams from outside within 2 hours is a strong lead. The Teams filter depends on your audit schema (`UserKey`, `ParticipantInfo.HasForeignTenantUsers`, `ChatThreadId`); adjust the `where` to match the field that flags a foreign participant. `User` may need to be the UPN rather than a display name.

**Q2 — Quick Assist usage and its children (KQL / Defender XDR)**
```kql
let qa = DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName in~ ("quickassist.exe","msra.exe","RemoteHelp.exe") or FolderPath has "QuickAssist"
| project QaTime=Timestamp, DeviceName, AccountName, QaProc=FileName;
let kids = DeviceProcessEvents
| where Timestamp > ago(90d)
| where InitiatingProcessFileName in~ ("quickassist.exe","msra.exe") or InitiatingProcessFolderPath has "QuickAssist"
| project KidTime=Timestamp, DeviceName, Kid=FileName, KidCmd=ProcessCommandLine;
qa | join kind=leftouter kids on DeviceName
| where isempty(KidTime) or KidTime between (QaTime .. (QaTime + 60m))
| summarize Kids=make_set(Kid, 20), Cmds=make_set(KidCmd, 10), First=min(QaTime) by DeviceName, AccountName
| order by First asc
```
How to read: every row is a Quick Assist session. Match against the help-desk's ticket list; IT-run sessions come from known staff and usually run no `curl`/`msiexec`/`powershell -enc`. Sessions with kids such as `powershell`, `msiexec`, `curl` are escalations. If Quick Assist is blocked at policy level, expect zero rows and switch to Q3.

**Q3 — RMM product inventory, new installs and multi-RMM hosts (KQL / Defender XDR)**
```kql
let rmm = dynamic(["anydesk","screenconnect","connectwise","atera","rustdesk","splashtop","srservice","meshagent","remsupp","netbird","teramind","timedoctor","time doctor","action1","level.io","tacticalrmm","dwservice","supremo","ammyy","teamviewer"]);
let approved = dynamic([]); // fill with our approved RMM product keywords
let hits = union
 (DeviceProcessEvents | where Timestamp > ago(180d) | where tolower(FileName) has_any (rmm) or tolower(ProcessCommandLine) has_any (rmm) or tolower(InitiatingProcessFileName) has_any (rmm) | extend Prod=FileName),
 (DeviceFileEvents | where Timestamp > ago(180d) and ActionType == "FileCreated" | where tolower(FileName) has_any (rmm) | extend Prod=FileName);
hits
| extend Product = case(tolower(Prod) has "anydesk","AnyDesk", tolower(Prod) has "screenconnect","ScreenConnect", tolower(Prod) has "atera","Atera", tolower(Prod) has "rustdesk","RustDesk", tolower(Prod) has "splashtop" or tolower(Prod) has "sr","Splashtop", tolower(Prod) has "mesh","MeshAgent", tolower(Prod) has "remsupp","RemSupp", "Other")
| where Product !in (approved)
| summarize Products=dcount(Product), List=make_set(Product), First=min(Timestamp), Folders=make_set(FolderPath, 5) by DeviceName
| order by Products desc, First asc
```
How to read: hosts with `Products` of 2 or more are priority (multi-RMM persistence). Single-product hosts need a ticket check. Folders under `Users\...\Downloads`, `Temp` or `AppData` suggest an ad-hoc install. The case() on `has "sr"` is loose; review the list before action.

**Q4 — remote session followed by discovery burst (KQL / Defender XDR)**
```kql
let sessions = DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName in~ ("quickassist.exe","AnyDesk.exe","ScreenConnect.ClientService.exe","ScreenConnect.WindowsClient.exe","rustdesk.exe","AteraAgent.exe","SRService.exe","MeshAgent.exe")
| summarize Start=min(Timestamp) by DeviceName, FileName;
let disc = DeviceProcessEvents
| where Timestamp > ago(90d)
| where ProcessCommandLine has_any ("whoami /all","whoami /groups","net group","net user","net localgroup","nltest","dsquery","ipconfig /all","systeminfo","arp -a","nslookup","net view","tasklist /v","Get-ADUser","Get-ADComputer")
| project DT=Timestamp, DeviceName, ProcessCommandLine, InitiatingProcessFileName;
sessions | join kind=inner disc on DeviceName
| where DT between (Start .. (Start + 15m))
| summarize Cmds=dcount(ProcessCommandLine), Sample=make_set(ProcessCommandLine, 8) by DeviceName, FileName, Start
| where Cmds >= 4
```
How to read: four or more distinct recon commands within 15 minutes of a remote-access tool starting. Genuine IT sessions run a few of these but rarely `nltest`/AD enumeration from a user's device. The research suggests 30–120 s from session start to first discovery.

**Q5 — msiexec/curl installing from the internet (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where (FileName =~ "msiexec.exe" and ProcessCommandLine matches regex @"(?i)/i\s+\"?https?://")
   or (FileName in~ ("curl.exe","bitsadmin.exe","certutil.exe") and ProcessCommandLine has_any (".msi",".exe") and ProcessCommandLine has_any ("http://","https://"))
| where InitiatingProcessFileName in~ ("quickassist.exe","cmd.exe","powershell.exe","ms-teams.exe","explorer.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp asc
```
How to read: pair with Q3 to find the payload being installed. A user context launching `msiexec /i https://...` is rare in managed environments.

**Q6 — Splunk: new services/tasks for RMM products**
```spl
index=wineventlog (EventCode=7045 OR EventCode=4697 OR EventCode=4698)
  (Service_Name="*AnyDesk*" OR Service_Name="*ScreenConnect*" OR Service_Name="*Atera*" OR Service_Name="*RustDesk*" OR Service_Name="*Splashtop*" OR Service_Name="*Mesh*" OR Service_Name="*RemSupp*" OR Service_File_Name="*AnyDesk*" OR Service_File_Name="*ScreenConnect*")
| stats earliest(_time) as first values(Service_Name) as svc values(Service_File_Name) as path count by host
| eventstats dc(svc) as distinct_services by host
| convert ctime(first)
| sort - distinct_services
```
How to read: hosts with RMM service installs; check the user and time against tickets. Multiple distinct RMM services per host is the multi-RMM persistence pattern.

## 7. Checklist
**Scoping**
- [ ] Confirm Teams external access/federation settings (Teams admin centre, "External access" and "Guest access") and whether specific tenants are allow-listed.
- [ ] Confirm whether Quick Assist and Teams "give/request control" are blocked or restricted by policy.
- [ ] Obtain the list of approved RMM/remote-support products and the help-desk team roster and ticketing export for the window.
- [ ] Confirm Teams audit (CloudAppEvents/OfficeActivity) is on and retained 90 days; confirm mail flow telemetry in `EmailEvents`.
- [ ] Confirm process/command-line telemetry on user endpoints.

**Execution**
- [ ] Run Q1; list users with flood plus external Teams contact.
- [ ] Separately list all external tenants that contacted two or more of our users (first-contact analysis), regardless of flood.
- [ ] Run Q2; reconcile each Quick Assist session to a help-desk ticket.
- [ ] Run Q3 across 180 days; flag every non-approved RMM and every host with 2+ RMM products.
- [ ] Run Q4 and Q5; review each match with the user's timeline (email, Teams, process).
- [ ] Review network telemetry to the Quick Assist relay (`remoteassistance.support.services.microsoft.com`) outside IT sessions.
- [ ] Check for delayed-use RMM: installs older than 30 days whose first outbound relay connection is recent.
- [ ] Interview the users on any hit; ask whether a caller or Teams contact asked them to start a session (do this before changing the machine state).
- [ ] Search for rclone/MEGAsync/WinSCP/AzCopy and Mimikatz/Veeam-Get-Creds artefacts on hit hosts.

**Close-out**
- [ ] Record per hit: user, external tenant, flood volume, session type, RMM tools installed, follow-on activity.
- [ ] Hand external-tenant IDs/domains and RMM instance names to detection engineering and the Teams admins for blocking.
- [ ] Log hunt outcome: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| External Teams chat/call | Known partner/vendor tenant, pre-arranged | New tenant, first contact, ordinary personal name, contact follows an email flood |
| Quick Assist session | Help-desk ticket with matching user, time and technician | No ticket, user states a caller/Teams contact asked for it, `curl`/`msiexec`/PowerShell children |
| RMM installed | Product on the approved list, deployed by SCCM/Intune, change ticket | Not approved, installed from user path, second or third RMM on the host |
| Email flood | Newsletter sign-up or marketing campaign to one person | 100+ messages from 20+ domains in 10 min, followed by external Teams contact |
| Discovery commands | Admin or IT staff on an admin workstation | Normal user, `nltest`/AD enumeration within 15 min of a remote session |

## 9. If confirmed (first response)
- Isolate the endpoint; end all remote sessions; do not wipe before collecting RMM config, installer, logs and memory.
- Remove all unapproved RMM products (check services, scheduled tasks, Run keys, `%ProgramData%` and `%APPDATA%` copies); identify the RMM account/instance ID for takedown requests to the vendor.
- Reset the user's password and revoke sessions; reset credentials of any account that logged on to the device after the session began.
- Block the external tenant (Teams external access allow-list or block list) and the sender domains of the flood; purge flood mail.
- Search the whole estate for the same RMM instance IDs and relay domains; check domain controllers and backup servers first.
- Hunt for exfiltration (rclone, MEGAsync, WinSCP, AzCopy) and ransomware precursors (VSS deletion, EDR kill, see H17/H20).
- Notify the help desk and users with the real contact procedure; add a call-back rule for support contacts.

## 10. Detection engineering follow-up
- Analytic rule: external-tenant Teams contact with first-contact logic joined to Q1 mail-flood thresholds.
- Analytic rule: any `QuickAssist.exe` launch outside the help-desk group, and Quick Assist child process spawn of `powershell`/`msiexec`/`curl`.
- Analytic rule: non-approved RMM install or service creation; alert on 2+ RMM products per host.
- Analytic rule: Q4 (remote session plus discovery burst).
- **Hardening:**
  - Restrict Teams external access to an allow-list of partner tenants; block unmanaged external chat where possible.
  - Disable or uninstall Quick Assist where unused; use an approved remote-support tool only; block the rest with App Control for Business/AppLocker and by DNS/proxy category.
  - Disable Teams "request control" for external participants.
  - Mail-flow rules or Defender for Office 365 settings to catch subscription bombs.
  - User awareness: help desk never contacts users first via Teams; verify with a call-back to a known number.
  - Prevent standard users from running MSI installs from the internet.

## 11. References
- https://microsoft.com/en-us/security/blog/2026/03/16/help-on-the-line-how-a-microsoft-teams-support-call-led-to-compromise
- https://microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
- https://www.huntress.com/blog/rmm-abuse-trusted-tools-untrusted-hands
- https://redcanary.com/threat-detection-report/trends/rmm-abuse/
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
