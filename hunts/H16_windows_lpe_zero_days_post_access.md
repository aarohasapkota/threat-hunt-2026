# H16 — Windows local privilege-escalation zero-days used after initial access

| Field | Value |
|---|---|
| Hunt ID | H16 |
| Category | Endpoint |
| Priority | **P1** |
| Intel basis | Exploited LPEs: DWM CVE-2026-20805 (ASLR leak, Jan PT) and CVE-2026-21519 (Feb PT); RDS CVE-2026-21533 (exploit adds a new user to Administrators, Feb PT); AFD.sys CVE-2026-68820 (Aug PT; Check Point ties it to Lazarus, FudModule kernel rootkit, Operation Dream Job); Windows Update Stack CVE-2026-81963 and ALPC CVE-2026-85880 (Sep PT). Public-PoC-only: CTFMON "GreenPlasma" CVE-2026-45586 (Jun), Defender CVE-2026-33825 (Apr) and "ShieldBreak" CVE-2026-69414 (Sep), User Profile "LegacyHive" CVE-2026-62832 (Aug), Cloud Files Mini Filter (CVE-2020-17103 "Mini-Plasma" Jun; CVE-2026-80093 Sep). Refs: `research/01` (Jan, Feb, Apr, Jun, Aug, Sep sections) |
| Intel confidence | High that the exploited CVEs are real (Microsoft-labelled exploited). Medium for the Lazarus link (Check Point via secondary coverage). Low for actor use of the public PoCs (disclosed only; in-the-wild status of ShieldBreak is unverified). KEV status for CVE-2026-20805 and CVE-2026-68820 is unverified in the research. |
| Preconditions | Windows 10/11 and Server 2012–2025 endpoints or servers where a low-privilege foothold is plausible (phished user, web shell, stolen VPN/RDP credentials). Process telemetry (Defender for Endpoint or Sysmon) on those hosts. Patch level known per host. |
| Time window | 2026-01-13 (first exploited LPE patch) → today. Prioritise the window between each CVE's disclosure and the date the host was patched. |

## 1. Hypothesis
An adversary who already has a low- or medium-integrity foothold on one of our Windows hosts has used a patched-after-exploitation local privilege-escalation bug (DWM, RDS, AFD.sys, Windows Update Stack, ALPC) or a public PoC (GreenPlasma, Defender, LegacyHive, Cloud Files) to reach SYSTEM. This would be visible as a non-elevated user process spawning a SYSTEM child, a new local Administrators member (4732) with no change ticket, token or kernel-callback tampering, or a crash of `dwm.exe`, `ctfmon.exe` or a Defender component just before the escalation.

## 2. Threat intel summary
- **January 2026:** CVE-2026-20805 in Desktop Window Manager leaks a remote ALPC port section address (user-mode memory). It was exploited and found by MSTIC/MSRC; it is used to defeat ASLR as one step in a chain (`research/01`). KEV status is unverified.
- **February 2026:** CVE-2026-21519 (DWM EoP, exploited) and CVE-2026-21533 (Remote Desktop Services EoP, exploited, credited to CrowdStrike; the exploit adds a new user to the Administrators group). No actor named.
- **August 2026:** CVE-2026-68820 in AFD.sys (use-after-free, race), local, low privilege, no user interaction. Check Point ties it to **Lazarus** deploying a new **FudModule** kernel rootkit in **Operation Dream Job**. Exploit maturity is rated "Unproven" in the CVSS temporal score.
- **September 2026:** CVE-2026-81963 (Windows Update Stack, link resolution plus access control, Win11/Server 2025, reported by MSTIC) and CVE-2026-85880 (ALPC heap overflow, Win10 and Server 2012–2022, reported by Proofpoint), both exploited to SYSTEM.
- **Public PoCs from the researcher alias "Nightmare-Eclipse" (June and August):** CTFMON GreenPlasma (CVE-2026-45586, CVSS 7.8), Cloud Files Mini Filter "Mini-Plasma" (CVE-2020-17103), User Profile Service "LegacyHive" link-following (CVE-2026-62832). Defender EoP CVE-2026-33825 was fixed in platform 4.18.26030.3011 (April). ShieldBreak CVE-2026-69414 has a PoC "ShieldCrash" that reportedly bypasses the patch (unverified).
- Pattern across all of them: the bug is a post-access step. The first stage is phishing, a web shell or stolen credentials; these bugs convert that into SYSTEM, then credential theft, EDR tampering and ransomware.
- Nothing in the research gives exploit IOCs (hashes, file names, mutexes) for any of these CVEs. This hunt is therefore behavioural.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Execution | T1059.001 PowerShell | Foothold user (phished, web-shell service account, VPN user) runs a dropped exploit binary or a PowerShell loader from `%TEMP%`, `%APPDATA%` or `C:\Users\Public` |
| 2 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | Run the LPE (AFD.sys race, DWM ASLR leak plus second bug, ALPC heap overflow, Update Stack link abuse, CTFMON, LegacyHive link following) |
| 3 | Privilege Escalation | T1134.001 Token Impersonation/Theft | Exploit duplicates a SYSTEM token and spawns `cmd.exe`/`powershell.exe` as `NT AUTHORITY\SYSTEM` from a low-integrity parent |
| 4 | Persistence | T1136.001 Local Account, T1098 Account Manipulation | CVE-2026-21533 style: create a local user and add it to Administrators (4720, 4732) |
| 5 | Defense Evasion | T1562.001 Disable or Modify Tools | As SYSTEM, disable Defender (`Set-MpPreference`, registry), or clear kernel notification callbacks (FudModule behaviour) |
| 6 | Defense Evasion | T1014 Rootkit | Lazarus FudModule-style kernel rootkit loaded after AFD.sys exploitation; EDR sensor goes quiet or loses kernel telemetry |
| 7 | Credential Access | T1003.001 LSASS Memory | SYSTEM dumps LSASS or SAM/SECURITY hives for domain credentials and moves laterally |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| Defender XDR process telemetry | `DeviceProcessEvents` (has `ProcessIntegrityLevel`, `InitiatingProcessIntegrityLevel`, `AccountName`) | 1–3 |
| Defender XDR other | `DeviceEvents` (ActionType `ProcessPrimaryTokenModified`, `ExploitGuardNetworkProtectionBlocked`, `AntivirusDetection`, `ServiceInstalled`), `DeviceFileEvents`, `DeviceImageLoadEvents` | 2, 3, 5, 6 |
| Windows Security log | `SecurityEvent` / Splunk `WinEventLog:Security`: 4688, 4720, 4722, 4728, 4732, 4672, 4703 | 3, 4 |
| Sysmon (servers) | Event 1, 6, 7, 10, 11, 13; `Microsoft-Windows-Sysmon/Operational` | 1–6 |
| Windows Error Reporting / Application log | Event 1000 (Application Error), 1001 (WER) for `dwm.exe`, `ctfmon.exe`, `svchost.exe` | 2 |
| Vulnerability / patch data | `DeviceTvmSoftwareVulnerabilities`, WSUS/Intune patch state | scoping |
| Kernel integrity | Microsoft-Windows-CodeIntegrity/Operational, Defender tamper alerts | 5, 6 |

## 5. What to look for (detailed)
**Step 2–3 — escalation by integrity-level jump**
- `DeviceProcessEvents` where `InitiatingProcessIntegrityLevel` in (`Low`,`Medium`) and `ProcessIntegrityLevel == "System"` or `AccountName` in (`system`) while the initiating process is a user-session binary (not `services.exe`, `wininit.exe`, `svchost.exe -k netsvcs`, `MsMpEng.exe`, `TrustedInstaller.exe`, `msiexec.exe` /V service). The key signal is a user-profile EXE (`%LOCALAPPDATA%`, `%TEMP%`, `Downloads`, `C:\Users\Public`, `C:\ProgramData`) whose child runs as SYSTEM within seconds.
- Event 4688 with `SubjectUserName` = a normal user and `NewProcessName` = `cmd.exe`, `powershell.exe`, `wmic.exe` or `net.exe`, `TokenElevationType` `%%1936` (full token) while `SubjectLogonId` belongs to a non-admin account. Sysmon 1: `User` field `NT AUTHORITY\SYSTEM` with `ParentUser` a regular user.
- `DeviceEvents` `ProcessPrimaryTokenModified`: the initiating process changed its own primary token (token swap). Filter out `winlogon`, `LogonUI`, `consent.exe`, installers.
- Crash precursors: Application log 1000/1001 for `dwm.exe`, `ctfmon.exe` (GreenPlasma) or `svchost.exe` hosting AFD/Update Orchestrator within a minute before the SYSTEM child. Exploits built on races and UAFs often crash a few times first.
- Component-specific parents or children to examine: `TiWorker.exe`, `usoclient.exe`, `UsoSvc`, `wuauclt.exe` (Update Stack, CVE-2026-81963) spawning `cmd.exe`/`powershell.exe`; `ProfSvc` (User Profile service, LegacyHive) writing under `\Users\*\NTUSER.DAT` junction targets; `ctfmon.exe` launched outside the normal winlogon chain; `MsMpEng.exe`/`MpCmdRun.exe` children (`cmd.exe`) for the Defender PoCs.
- Junction and symlink setup, typical for link-following bugs (LegacyHive, Update Stack, Cloud Files): Sysmon 11/`DeviceFileEvents` creating reparse points in `%TEMP%` or `C:\Users\*\AppData`, `DeviceProcessEvents` of `cmd /c mklink /j`, or API-based `CreateMountPoint` from unknown binaries (EDR file events with `FileOriginUrl` empty and a short-lived EXE).
- Cloud Files Mini Filter (`cldflt.sys`): look for unexpected processes calling `CfRegisterSyncRoot` equivalents, or OneDrive-like placeholder activity from hosts where OneDrive is not deployed.

**Step 4 — admin group add (CVE-2026-21533 pattern)**
- 4720 (user created) then 4732 (member added to local `Administrators`, SID `S-1-5-32-544`) by `SYSTEM` or by a user who is not an admin, on a workstation or member server. Include 4728/4756 for domain groups on DCs.
- Account name patterns: short random names, `support`, `admin1`, `helpdesk`, `test`. Also `net localgroup administrators <user> /add` and `net user <u> <p> /add` in command lines.
- The parent of the `net.exe`/`net1.exe` process should be the escalated child of step 3. A 4732 within 60 s of a SYSTEM shell from a user-profile binary is high fidelity.

**Step 5–6 — callback removal and kernel rootkit (FudModule class)**
- Sysmon 6 or `DeviceEvents` `DriverLoad` of a vulnerable or unsigned driver minutes after an AFD.sys-related crash. FudModule-style data-only attacks need no driver, so absence of a driver load does not clear a host.
- EDR sensor health: sudden loss of telemetry from one host while the machine stays online (heartbeat in `DeviceInfo` continues but `DeviceProcessEvents` stops). Compare `DeviceInfo` last-seen against last process event.
- Defender tamper/disable: Defender event 5001, 5007 (config change), 5010, 5012 in `Microsoft-Windows-Windows Defender/Operational`; registry writes to `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`, `...\Real-Time Protection\DisableRealtimeMonitoring` by a SYSTEM process with a user-profile parent.
- Lazarus context: Dream Job lures are job-offer documents or trojanised developer tools. Check developer, engineering and recruiting staff first.

**Step 7 — post-escalation actions**
- SYSTEM-level `procdump`, `comsvcs.dll MiniDump`, `reg save HKLM\SAM|SECURITY|SYSTEM` from the same lineage; Sysmon 10 with `TargetImage` `lsass.exe` and `GrantedAccess` `0x1010`/`0x1fffff`.

**Exposure triage (do this first)**
- Patch gap list: hosts missing the Jan, Feb, Aug and Sep 2026 cumulative updates. Hunt these hosts first and for the full window.

## 6. Hunt queries
**Q1 — SYSTEM child launched from a low/medium-integrity user-profile parent (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where InitiatingProcessIntegrityLevel in~ ("Low","Medium")
| where ProcessIntegrityLevel =~ "System" or AccountName =~ "system"
| where InitiatingProcessFolderPath matches regex @"(?i)\\(users\\[^\\]+\\(appdata|downloads|desktop|documents)|users\\public|programdata|windows\\temp|temp)\\"
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","net.exe","net1.exe","whoami.exe","wmic.exe","rundll32.exe","mshta.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256, InitiatingProcessIntegrityLevel, FileName, ProcessCommandLine, AccountName
| order by Timestamp asc
```
How to read: each row is an unelevated user-path binary that produced a SYSTEM shell. Real service installers and Store apps are rare in these paths. Send `InitiatingProcessSHA256` to your TI/VT check and pull the file. Rows with `whoami` first (checking the result) are typical for PoC testing.

**Q2 — new local admin, correlated to a SYSTEM shell on the same host (Sentinel / SecurityEvent)**
```kql
let adds = SecurityEvent
| where TimeGenerated > ago(90d)
| where EventID == 4732 and TargetSid == "S-1-5-32-544"
| project AddTime=TimeGenerated, Computer, MemberSid, MemberName, SubjectUserName, SubjectUserSid;
let created = SecurityEvent
| where TimeGenerated > ago(90d) and EventID == 4720
| project CreateTime=TimeGenerated, Computer, NewUser=TargetUserName, Creator=SubjectUserName;
adds
| join kind=leftouter created on Computer
| where isempty(CreateTime) or AddTime between (CreateTime .. (CreateTime + 10m))
| where SubjectUserName !endswith "$" or SubjectUserSid == "S-1-5-18"
| project AddTime, Computer, MemberName, SubjectUserName, NewUser, Creator
| order by AddTime asc
```
How to read: compare each add against change tickets and your PAM/LAPS tooling. An account created and added to Administrators within 10 minutes by SYSTEM or by a non-admin is the CVE-2026-21533 behaviour. Anything on a DC needs 4728/4756 added to the same logic.

**Q3 — token modification and crash precursors on the same device (KQL / Defender XDR)**
```kql
let tok = DeviceEvents
| where Timestamp > ago(90d) and ActionType == "ProcessPrimaryTokenModified"
| where InitiatingProcessFolderPath !startswith @"c:\windows\system32" and InitiatingProcessFolderPath !startswith @"c:\program files"
| project TokTime=Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256, InitiatingProcessAccountName, AdditionalFields;
let crash = DeviceEvents
| where Timestamp > ago(90d) and ActionType in ("ProcessCrashed","AppCrash","WerReportCreated")
| where FileName in~ ("dwm.exe","ctfmon.exe","svchost.exe","MsMpEng.exe","TiWorker.exe")
| project CrashTime=Timestamp, DeviceName, CrashProc=FileName;
tok | join kind=leftouter crash on DeviceName
| where isempty(CrashTime) or CrashTime between ((TokTime - 5m) .. TokTime)
| project TokTime, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256, CrashProc, CrashTime
```
How to read: rows with a crash in the 5 minutes before the token change are the strongest. `ActionType` names for crashes differ per tenant; if empty, use the Application log 1000/1001 (Q5). Add an allow-list for your known security and remote-support tools after review.

**Q4 — escalation to Defender tampering from a SYSTEM shell (KQL / Defender XDR)**
```kql
DeviceRegistryEvents
| where Timestamp > ago(90d)
| where RegistryKey has @"Windows Defender" and RegistryValueName in~ ("DisableAntiSpyware","DisableAntiVirus","DisableRealtimeMonitoring","DisableBehaviorMonitoring","TamperProtection")
| where RegistryValueData in ("1","0x1") or RegistryValueName =~ "TamperProtection"
| join kind=inner (DeviceProcessEvents | where Timestamp > ago(90d) | where ProcessIntegrityLevel =~ "System" and InitiatingProcessIntegrityLevel in~ ("Low","Medium") | project DeviceName, EscTime=Timestamp, EscProc=FileName, EscParent=InitiatingProcessFileName) on DeviceName
| where Timestamp between (EscTime .. (EscTime + 30m))
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, EscParent, EscProc
```
How to read: a Defender-disable write within 30 min of an integrity-level jump on the same host is a likely post-exploitation sequence. Also review `Set-MpPreference -DisableRealtimeMonitoring` in `DeviceProcessEvents`.

**Q5 — crash precursors from the Application log (Sentinel / Event table)**
```kql
Event
| where TimeGenerated > ago(90d) and EventLog == "Application" and EventID in (1000,1001)
| where RenderedDescription has_any ("dwm.exe","ctfmon.exe","MsMpEng.exe","TiWorker.exe","UsoSvc","ProfSvc")
| summarize Crashes=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by Computer
| where Crashes >= 3
| order by Crashes desc
```
How to read: three or more crashes of the same component in a short window on a single host, then run Q1 on those hosts. Repeated `dwm.exe` crashes also come from bad GPU drivers, so confirm with Q1/Q2 results.

**Q6 — Splunk: SYSTEM child of user-path parent (Sysmon) and admin-group adds**
```spl
index=sysmon EventCode=1 User="NT AUTHORITY\\SYSTEM"
  (ParentImage="*\\Users\\*" OR ParentImage="*\\ProgramData\\*" OR ParentImage="*\\Temp\\*")
  (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe")
| stats min(_time) as first values(CommandLine) as cmds values(ParentCommandLine) as parent_cmd count by host ParentImage ParentUser
| convert ctime(first)
```
```spl
index=wineventlog EventCode=4732 Group_Name="Administrators"
| eval actor=coalesce(Subject_Account_Name,SubjectUserName)
| stats count values(Member_Name) as added by host actor
```
How to read: the first search lists user-path parents with SYSTEM children (Sysmon `ParentUser` must be a non-system account). The second lists who adds local admins per host; rank rare hosts and actors.

## 7. Checklist
**Scoping**
- [ ] Export patch state for all Windows hosts; list those missing the Jan, Feb, Aug and Sep 2026 cumulative updates (and the Defender platform 4.18.26030.3011 or later).
- [ ] Confirm `ProcessIntegrityLevel` is populated in `DeviceProcessEvents` in our tenant and that Sysmon covers servers.
- [ ] Confirm 4688 with command line, 4720/4732 and Application log 1000/1001 are collected and retained 90 days.
- [ ] Build an allow-list of legitimate SYSTEM-spawning installers and remote-support tools, with IT sign-off.
- [ ] Identify high-value user groups for Lazarus Dream Job themes (developers, engineers, recruiters, crypto/finance staff).

**Execution**
- [ ] Run Q1 across all devices; triage every row with a user-profile parent and unsigned initiator.
- [ ] Run Q2 and review every Administrators add since 2026-01-13 against change tickets.
- [ ] Run Q3 and Q5; list hosts with repeated `dwm.exe`/`ctfmon.exe` crashes.
- [ ] Run Q4 for Defender disablement after an integrity jump.
- [ ] For each hit: collect the initiating binary, its hash, parent chain, logon session and the user's prior 24 h of process, file and network activity.
- [ ] Check EDR health: list devices that stopped sending process events while still reporting in `DeviceInfo`.
- [ ] Check LSASS access and SAM/SECURITY hive export on the same hosts (step 7).
- [ ] Look for junction/mklink activity preceding SYSTEM shells for the link-following bugs (Update Stack, LegacyHive, Cloud Files).
- [ ] For hosts in the patch-gap list with any hit, take memory and disk images before remediation.

**Close-out**
- [ ] Record per hit: host, CVE suspected (if identifiable), initial foothold, accounts created, tools dropped.
- [ ] Hand confirmed hashes and behaviours to detection engineering (section 10).
- [ ] Log hunt outcome: Confirmed compromise / No evidence / Data gap (list gaps, for example missing integrity-level data).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| SYSTEM child of a user-path process | Signed installer or remote-support tool from IT, matches change window | Unsigned or recently created EXE, `whoami` or `net` follows, no software deployment record |
| New Administrators member (4732) | Added by LAPS/PAM/deployment tooling or a named admin with a ticket | Added by SYSTEM or by a non-admin on a workstation; account created seconds earlier |
| Repeated `dwm.exe`/`ctfmon.exe` crashes | Driver update, GPU fault, crash stops after a driver fix | Crashes precede an integrity jump or a user-path EXE launch on the same host |
| Defender setting disabled | Authorised change by security team, tamper protection off by policy | SYSTEM process with user-profile parent made the change; EDR telemetry then drops |
| Token modification | Known remote-support or security tool | Unsigned initiator in a user path |

## 9. If confirmed (first response)
- Isolate the host with EDR network containment; do not reboot (a kernel rootkit or memory-only implant is lost on reboot). Acquire memory first.
- Reset credentials of every account that logged on to the host since the escalation, including cached domain credentials; treat LSASS as dumped.
- Remove attacker-created local accounts and Administrators group entries; check for services, scheduled tasks and Run keys created as SYSTEM.
- Apply the matching cumulative update and the Defender platform update; reimage the host if a kernel rootkit (FudModule) is suspected.
- Hunt laterally from the host: 4624 type 3/10 logons from it, new services (7045) on peers, and EDR tamper on other hosts.
- For the Lazarus case, preserve lure documents and delivery emails and brief the legal/IR lead about state-actor handling.

## 10. Detection engineering follow-up
- Analytic rule: Q1 (low/medium-integrity user-path parent with SYSTEM child), with an allow-list.
- Analytic rule: Q2 (4732 to Administrators by non-admin or SYSTEM within 10 min of 4720).
- Analytic rule: Q4 (Defender disable after an integrity jump).
- Alert on EDR sensor silence versus heartbeat.
- **Hardening:** patch within the exploited-CVE SLA (days, not weeks); enable Defender tamper protection, attack surface reduction rules, HVCI/Memory integrity and the Microsoft vulnerable driver blocklist; remove local admin rights; keep Defender platform updates automatic; restrict `cldflt`-dependent features where OneDrive/Cloud Files is not used (verify before acting).

## 11. References
- https://tenable.com/blog/microsofts-january-2026-patch-tuesday-addresses-113-cves-cve-2026-20805
- https://www.bleepingcomputer.com/news/microsoft/microsoft-april-2026-patch-tuesday-fixes-167-flaws-2-zero-days/
- https://helpnetsecurity.com/2026/08/12/august-2026-patch-tuesday-cve-2026-68820
- https://www.helpnetsecurity.com/2026/09/09/september-2026-patch-tuesday/
- https://www.tenable.com/blog/microsofts-september-2026-patch-tuesday-addresses-964-cves-cve-2026-81963-cve-2026-85880
- Full list of monthly Patch Tuesday sources: `research/01_microsoft_patch_tuesday_2026.md`
