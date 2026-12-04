# H17 — BYOVD and EDR killers used to blind endpoint security before ransomware

| Field | Value |
|---|---|
| Hunt ID | H17 |
| Category | Endpoint |
| Priority | **P1** |
| Intel basis | ESET EDR-killer deep dive (Mar 2026: ~90 EDR killers, 54 use BYOVD across 35 vulnerable drivers, EDR-killer-as-a-service emerging); NSecKrnl.sys (NSecsoft, CVE-2025-68947) used by Warlock and Reynolds (kills 30+ security processes) and by Qilin/Warlock per Talos (Apr 2026); GentleKiller in The Gentlemen RaaS (in-house framework, signed flawed driver); revoked EnCase forensic driver after SonicWall SSL VPN credential compromise (Huntress, early 2026); TERMINATOR, WATCHDOGKILLER, WARCLAW (GTIG/Mandiant, 2026-03-16); Defender-disable registry commands (GTIG verbatim). Refs: `research/05 §4.1`, `research/03 §1.2, §1.3` |
| Intel confidence | Medium. Most BYOVD items are secondary-source [S] in the research. GTIG artefacts (driver names TERMINATOR, WATCHDOGKILLER, WARCLAW and the registry commands) are from a verified primary report. GentleKiller details come from secondary sources only. |
| Preconditions | Windows endpoints/servers with an EDR or AV agent; ability to see driver loads (Sysmon 6 or Defender `DriverLoad`), service installs (7045/4697) and kernel code-integrity events. HVCI and the Microsoft vulnerable driver blocklist state known. |
| Time window | 2026-01-01 → today. EDR-silence analysis: 30 days. |

## 1. Hypothesis
A ransomware affiliate with administrator rights on one or more of our Windows hosts (reached through a stolen VPN credential, an exposed edge device or an LPE) has dropped a signed-but-vulnerable kernel driver, registered it as a kernel service, and used it to terminate or blind our EDR/AV before encrypting. This would be visible as a new kernel-type service or driver load from a user-writable path, a known-bad driver hash or name, security-process termination, Defender being disabled by registry or `Set-MpPreference`, and EDR telemetry gaps on the same host.

## 2. Threat intel summary
- **Scale (ESET, Mar 2026):** about 90 EDR killers tracked; 54 abuse BYOVD with 35 different vulnerable drivers. EDR-killer-as-a-service is emerging, so affiliates no longer write their own tool (`research/05 §4.1`) [S].
- **NSecKrnl.sys** (vendor NSecsoft, CVE-2025-68947): used by Warlock and Reynolds ransomware (kills 30+ security processes) and linked to Qilin/Warlock in Talos reporting (Apr 2026) [S].
- **GentleKiller:** in-house EDR-killer framework of The Gentlemen RaaS, built around a signed vulnerable driver [S]. The research also mentions a Go backdoor and a suspected zero-day for the same group, from secondary sources only [S/U].
- **EnCase driver:** a revoked EnCase forensic-tool driver was abused as an EDR killer after SonicWall SSL VPN credentials were compromised (Huntress, early 2026) [S]. A revoked certificate does not stop Windows loading an old signed driver unless the blocklist or a WDAC policy covers it.
- **GTIG/Mandiant 2026-03-16:** BYOVD EDR killers named TERMINATOR, WATCHDOGKILLER and WARCLAW in ransomware intrusions; Defender disabled with `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f` and `...\Real-Time Protection /v DisableRealtimeMonitoring ...`; log clearing with `wevtutil`; VSS and backup deletion afterwards.
- **Operational pattern [S]:** the operator installs the driver and confirms it loaded, then runs the killer as a separate step. The two steps may be minutes or hours apart, which gives a correlation window.
- The research gives no hashes or file names for these drivers beyond the names above. Use LOLDrivers or vendor blocklists for hashes; do not treat names alone as proof.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1078 Valid Accounts | Log in over VPN/RDP with stolen credentials (SonicWall SSL VPN pattern) and reach a server with admin rights |
| 2 | Command and Control | T1105 Ingress Tool Transfer | Download the driver (`.sys`) and killer EXE to `C:\Windows\Temp`, `C:\ProgramData`, `C:\Users\Public` or a user profile |
| 3 | Persistence / Privilege Escalation | T1543.003 Windows Service | `sc create <name> type= kernel binPath= <path>.sys` and `sc start`; or load through an API without creating a service |
| 4 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | Use the vulnerable driver's IOCTL to get kernel read/write and terminate protected processes |
| 5 | Defense Evasion | T1562.001 Disable or Modify Tools | Killer terminates EDR/AV processes and services; Defender policy keys set to disabled |
| 6 | Defense Evasion | T1112 Modify Registry | `DisableAntiVirus`, `DisableRealtimeMonitoring`, `DisableAntiSpyware` set via reg.exe or PowerShell |
| 7 | Impact | T1489 Service Stop | Stop backup, database and security services before encryption |
| 8 | Impact | T1486 Data Encrypted for Impact | Ransomware encryptor runs on a host that no longer reports telemetry |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| Driver loads | Sysmon 6; `DeviceEvents` ActionType `DriverLoad`; `DeviceImageLoadEvents` for `.sys` | 3, 4 |
| Service installs | Windows System 7045, Security 4697; `DeviceEvents` `ServiceInstalled`; `DeviceRegistryEvents` under `HKLM\SYSTEM\CurrentControlSet\Services` | 3 |
| Process telemetry | `DeviceProcessEvents`, Sysmon 1, Security 4688 | 2–7 |
| Process termination | Sysmon 5, `DeviceEvents` process-terminated and sensor-tamper alerts, Defender XDR alerts | 5 |
| Code integrity | `Microsoft-Windows-CodeIntegrity/Operational` 3023, 3033, 3076, 3077 (blocklist, WDAC) | 3, 4 |
| Defender operational | `Microsoft-Windows-Windows Defender/Operational` 5001, 5007, 5010, 5012, 5013 | 5, 6 |
| File events | `DeviceFileEvents`, Sysmon 11/15 (new `.sys` files) | 2 |
| Device health | `DeviceInfo`, `DeviceTvmSecureConfigurationAssessment` (HVCI, blocklist state) | scoping, 5 |
| VPN/identity | VPN logs, `IdentityLogonEvents`, 4624 types 3/10 | 1 |

## 5. What to look for (detailed)
**Step 2 — driver files arriving**
- New `.sys` files in `C:\Windows\Temp`, `C:\ProgramData`, `C:\Users\Public`, `%APPDATA%`, `%TEMP%`, `C:\PerfLogs`, `C:\Recycle.Bin`, or anywhere other than `C:\Windows\System32\drivers`, written by `cmd.exe`, `powershell.exe`, `curl.exe`, `certutil.exe`, `bitsadmin.exe`, `7z.exe` or a remote-admin process. Sysmon 11 `TargetFilename` ending `.sys`.
- Driver file name used by the research: `NSecKrnl.sys`. Look for the same name and for random or mimicked names (for example a driver renamed to look like a vendor driver) with a different hash than the signed original.
- EnCase pattern: a forensic-tool driver on a server where no forensic tool is installed. Compare to the install inventory.

**Step 3 — kernel service creation**
- Security 4697 / System 7045: `ServiceType` `kernel mode driver` (0x1) and `ImagePath` outside `\SystemRoot\System32\drivers\`, or a path with `\Temp\`, `\ProgramData\`, `\Users\`. `StartType` demand or manual. Service names that are random 6–10 letters or that imitate a legitimate name.
- Command lines: `sc create <name> type= kernel binPath= ...`, `sc start <name>`, `sc config ... start= demand`, `New-Service`, `pnputil /add-driver`, `fltmc load`, `rundll32 setupapi,InstallHinfSection`. Registry writes (Sysmon 13) to `HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath` with `Type=1`.
- Sysmon 6 `Signed`/`SignatureStatus`: valid-but-revoked, expired or unusual signer (e.g. a Chinese vendor driver on a US corporate server) and `Hashes` matching LOLDrivers. Driver loaded and then unloaded within minutes: look for the service being deleted (`sc delete`) afterwards (anti-forensics).
- Code Integrity: 3023/3033/3076/3077 events show blocked or audit-only loads of listed drivers. Blocklist hits in audit mode are early warning even when the load was allowed.

**Step 4–5 — process kill and tamper**
- Security tool processes terminating abnormally: `MsMpEng.exe`, `MsSense.exe`, `SenseIR.exe`, `SenseCncProxy.exe`, `NisSrv.exe`, plus your third-party agent (CrowdStrike, SentinelOne, Sophos, etc.). Sysmon 5 or EDR service stop events within seconds of a driver load by a non-system process.
- A short-lived EXE from a user-writable path whose `InitiatingProcessFileName` is the same one that loaded the driver, followed by a burst of `taskkill /f /im` or `Stop-Process -Name` against security process names. Killers often iterate 30+ names (Reynolds with NSecKrnl).
- Sensor silence: a device that still appears in `DeviceInfo` or heartbeats but has no `DeviceProcessEvents` for more than 30 min during working hours, especially a server. Treat as host-level tampering until proven otherwise.
- Defender tamper alerts and 5001 (real-time protection disabled), 5007 (config changed), 5010/5012 (scanning disabled).

**Step 6 — Defender disable commands (GTIG verbatim)**
- `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f`
- `reg add "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f`
- Related generic variants: `DisableAntiSpyware`, `DisableBehaviorMonitoring`, `DisableOnAccessProtection`, `Set-MpPreference -DisableRealtimeMonitoring $true`, `Add-MpPreference -ExclusionPath`, `sc stop WinDefend`, `sc config WinDefend start= disabled`.

**Step 7–8 — pre-encryption**
- `vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, `bcdedit /set {default} recoveryenabled no`, `wevtutil cl` (GTIG anti-recovery list), mass service stops (`net stop`) for backup/SQL services. These happen on the same host within minutes of the tamper.

**Correlation window**
- Driver load → process kills → Defender registry change → telemetry gap → shadow-copy deletion. Any two of these on one host within 60 minutes is enough to escalate.

## 6. Hunt queries
**Q1 — kernel driver files and driver loads from non-standard paths (KQL / Defender XDR)**
```kql
let knownBad = dynamic(["nseckrnl.sys"]); // add names from LOLDrivers / vendor advisories; research gives only this one
DeviceEvents
| where Timestamp > ago(90d) and ActionType == "DriverLoad"
| extend Path = tostring(parse_json(AdditionalFields).FileName), Signer = tostring(parse_json(AdditionalFields).Signer)
| where FolderPath !startswith @"c:\windows\system32\drivers" and FolderPath !startswith @"c:\windows\system32\driverstore"
   or tolower(FileName) in (knownBad)
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, Signer, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp asc
```
How to read: any driver loaded from `Temp`, `ProgramData`, `Users` or a random folder is suspicious. Check the `SHA256` against LOLDrivers/VirusTotal and check the signer. Field names inside `AdditionalFields` vary; if empty, use `DeviceImageLoadEvents` where `FileName endswith ".sys"`.

**Q2 — kernel service installs outside the drivers folder (Sentinel / SecurityEvent and System log)**
```kql
union
 (SecurityEvent | where EventID == 4697 | project TimeGenerated, Computer, ServiceName, ServiceFileName, ServiceType, SubjectUserName),
 (Event | where EventLog == "System" and EventID == 7045
   | extend ServiceName=tostring(EventData.ServiceName), ServiceFileName=tostring(EventData.ImagePath), ServiceType=tostring(EventData.ServiceType), SubjectUserName=UserName
   | project TimeGenerated, Computer, ServiceName, ServiceFileName, ServiceType, SubjectUserName)
| where TimeGenerated > ago(90d)
| where ServiceType has_any ("kernel","0x1","Kernel Mode Driver") or ServiceFileName endswith ".sys"
| where ServiceFileName !has @"\System32\drivers\" and ServiceFileName !has @"\DriverStore\"
| project TimeGenerated, Computer, ServiceName, ServiceFileName, ServiceType, SubjectUserName
```
How to read: legitimate driver installs usually come from DriverStore or `System32\drivers`. Anything else is a candidate; pull the file hash from `DeviceFileEvents` with the same `FolderPath`/`FileName`. Check whether the service was deleted later.

**Q3 — Defender disable via registry or PowerShell (KQL / Defender XDR)**
```kql
let reg = DeviceRegistryEvents
| where Timestamp > ago(90d)
| where RegistryKey has @"Microsoft\Windows Defender" and RegistryValueName in~ ("DisableAntiVirus","DisableAntiSpyware","DisableRealtimeMonitoring","DisableBehaviorMonitoring","DisableOnAccessProtection")
| where RegistryValueData in ("1","0x1")
| project Timestamp, DeviceName, How="registry", Detail=strcat(RegistryValueName,"=",RegistryValueData), InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName;
let ps = DeviceProcessEvents
| where Timestamp > ago(90d)
| where ProcessCommandLine has_any ("DisableRealtimeMonitoring","DisableAntiVirus","DisableAntiSpyware","Add-MpPreference -ExclusionPath","sc config WinDefend","sc stop WinDefend","Set-MpPreference")
| project Timestamp, DeviceName, How="cmdline", Detail=ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName;
union reg, ps | order by Timestamp asc
```
How to read: authorised changes come from your GPO/Intune/MDE tooling. Anything from `reg.exe`, `powershell.exe` or `cmd.exe` launched by a remote-admin tool, a user shell or `wmiprvse.exe` is a finding. Tamper protection should block these; a success means tamper protection was off or bypassed.

**Q4 — driver load followed by security-process kills and sensor silence (KQL / Defender XDR)**
```kql
let drv = DeviceEvents
| where Timestamp > ago(30d) and ActionType == "DriverLoad"
| where FolderPath !startswith @"c:\windows\system32\drivers" and FolderPath !startswith @"c:\windows\system32\driverstore"
| project DrvTime=Timestamp, DeviceName, DrvFile=FileName, DrvSha=SHA256;
let kills = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any ("taskkill","Stop-Process","net stop","sc stop","sc delete")
| where ProcessCommandLine has_any ("MsMpEng","MsSense","Sense","WinDefend","Sophos","CrowdStrike","csagent","SentinelAgent","SentinelOne","cb.exe","CarbonBlack","Cylance","edr","antivirus","defender")
| project KillTime=Timestamp, DeviceName, KillCmd=ProcessCommandLine, KillProc=InitiatingProcessFileName;
drv | join kind=inner kills on DeviceName
| where KillTime between (DrvTime .. (DrvTime + 60m))
| project DeviceName, DrvTime, DrvFile, DrvSha, KillTime, KillProc, KillCmd
```
How to read: a driver from a non-standard path followed within an hour by service/process stops targeting security products is the core BYOVD sequence. Tune the vendor names to the agent we actually run.

**Q5 — devices that went quiet (KQL / Defender XDR)**
```kql
let active = DeviceProcessEvents | where Timestamp between (ago(24h) .. ago(30m)) | summarize LastProc=max(Timestamp) by DeviceId, DeviceName;
let recent = DeviceProcessEvents | where Timestamp > ago(30m) | distinct DeviceId;
active
| join kind=leftanti recent on DeviceId
| join kind=inner (DeviceNetworkEvents | where Timestamp > ago(30m) | summarize NetSeen=max(Timestamp) by DeviceId) on DeviceId
| project DeviceName, LastProc, NetSeen
```
How to read: hosts that still show network events (or heartbeat) but no process events in 30 minutes. Servers at night are noisy; exclude hosts that were shut down. Confirm via the EDR console health state and the Defender 5001/5007 events.

**Q6 — Splunk: kernel service installs and Sysmon driver loads**
```spl
(index=wineventlog (EventCode=7045 OR EventCode=4697) (Service_Type="*kernel*" OR Service_Type="0x1" OR Service_File_Name="*.sys*") NOT Service_File_Name="*\\System32\\drivers\\*" NOT Service_File_Name="*\\DriverStore\\*")
OR (index=sysmon EventCode=6 NOT ImageLoaded="C:\\Windows\\System32\\drivers\\*" NOT ImageLoaded="C:\\Windows\\System32\\DriverStore\\*")
| eval path=coalesce(Service_File_Name, ImageLoaded)
| stats min(_time) as first values(path) as path values(Hashes) as hashes values(Signature) as signer values(SignatureStatus) as sigstatus count by host
| convert ctime(first)
```
How to read: list of hosts with driver activity from non-standard locations. Check `signer` and `sigstatus` ("Valid" but unexpected vendor, or "Revoked"/"Expired"). Join to `EventCode=5` or EDR stop events for the same host.

## 7. Checklist
**Scoping**
- [ ] Confirm which EDR/AV agents run and their exact process and service names for the Q4 filter.
- [ ] Check HVCI (Memory integrity), the Microsoft vulnerable driver blocklist (`HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable`) and any WDAC policy; record hosts where they are off.
- [ ] Confirm Sysmon 6/5/13 coverage on servers and that `DeviceEvents` DriverLoad is populated.
- [ ] Pull a current driver blocklist (LOLDrivers, Microsoft recommended block rules) and load the hashes for matching.
- [ ] Confirm Defender tamper protection state per device.

**Execution**
- [ ] Run Q1 and Q2; reconcile every non-standard-path driver against software inventory.
- [ ] Hash-match all driver files found against LOLDrivers/VirusTotal; search for `NSecKrnl.sys` and EnCase driver names across all hosts.
- [ ] Run Q3 for every Defender disable/exclusion since 2026-01-01.
- [ ] Run Q4 to correlate driver load with security-process kills.
- [ ] Run Q5 and compare to the EDR console health list; investigate any silent host.
- [ ] Review Code Integrity 3023/3033/3076/3077 events for audit-mode blocklist hits.
- [ ] For SonicWall/VPN-reachable estates, correlate hits with VPN logins from new geographies in the prior 7 days.
- [ ] On any hit, check for shadow-copy deletion, `wevtutil cl` and backup-service stops within 60 min.

**Close-out**
- [ ] Record per hit: host, driver name/hash/signer, loader process, time gap to kill/disable, outcome.
- [ ] Add all confirmed hashes to the EDR block list and the WDAC deny list.
- [ ] Log hunt outcome: Confirmed compromise / No evidence / Data gap (state which sources were missing).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Driver loaded from a non-standard path | Signed vendor tool run by IT (imaging, disk, hardware diagnostics), hash matches the vendor release | Unknown vendor, loaded from `Temp`/`ProgramData`/`Users`, hash on LOLDrivers, service deleted afterwards |
| Kernel service created (7045/4697) | Installed by a software deployment tool in a change window | Created by `sc.exe`/PowerShell from a user or remote session, random service name |
| Defender setting disabled | Security team test, tamper protection managed centrally | `reg.exe` or PowerShell from a non-IT account, near a driver load, no ticket |
| Security process stopped | Planned upgrade by the agent itself | Terminated by a user-path EXE, many products at once, followed by silence |
| Sensor silent | Host powered off, network issue, agent upgrade | Host online, last event shortly after a driver load, no EDR service running |

## 9. If confirmed (first response)
- Isolate the host at the network layer (VLAN/firewall), since the EDR agent may no longer respond; do not rely on EDR isolation alone.
- Capture memory and the driver file, the killer binary and the service registry key before reboot.
- Assume ransomware is imminent: check other hosts for the same driver/hash and for the same VPN/RDP account, and disable that account.
- Reset credentials used on the host; look for AD recon, Mimikatz (~18% of intrusions per GTIG) and rclone/MEGAsync exfiltration.
- Block the driver hash via WDAC deny rule and the vulnerable driver blocklist; enable HVCI where compatible.
- Restore EDR on the host only after reimage; do not reuse the system.
- Preserve offline backups; verify they are not reachable from the affected hosts.

## 10. Detection engineering follow-up
- Analytic rule: Q2 (kernel service with image path outside drivers directories), high severity.
- Analytic rule: Q3 (Defender disable/exclusion outside managed tooling) and Q4 (driver load then security-process kill).
- Analytic rule: Q5 (sensor silence on servers) with a maintenance-window suppression list.
- **Hardening:**
  - Enable the Microsoft vulnerable driver blocklist, HVCI/Memory integrity and a WDAC policy that blocks known-bad drivers.
  - Enable Defender tamper protection everywhere; manage exclusions centrally.
  - Remove local admin rights; use tiered admin accounts; require MFA on VPN (SonicWall OTP accounts were targeted in related campaigns).
  - Monitor for the research-named drivers and keep a LOLDrivers feed ingested.
  - Review EDR vendor "driver tamper protection" and "prevent unsigned driver" settings.

## 11. References
- https://www.eset.com/us/about/newsroom/research/eset-research-deep-dive-edr-killers-ransomware/
- https://thehackernews.com/2026/04/qilin-and-warlock-ransomware-use.html
- https://www.huntress.com/blog/encase-byovd-edr-killer
- https://infosecurity-magazine.com/news/gentlekiller-gentlemen-ransomware
- https://www.sentinelone.com/blog/bring-your-own-vulnerable-driver-how-edr-killing-became-an-industry/
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor
