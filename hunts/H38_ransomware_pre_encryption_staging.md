# H38 — Ransomware pre-encryption staging (the 2-24 hours before encryption)

| Field | Value |
|---|---|
| Hunt ID | H38 |
| Category | Actor/Ransomware |
| Priority | **P1** |
| Intel basis | GTIG/Mandiant "Ransomware Under Pressure" (2026-03-16; Mandiant IR in 2025) (`research/03 §1.2`); Microsoft on The Gentlemen (2026-05-28) (`research/03 §1.3`); Check Point Q1 2026 landscape (`research/03 §1.1, §1.9`); Gunra AA26-222A (2026-08-10) and SafePay AA26-293A (2026-10-20) (`research/03 §1.6-1.7`, [S]); Akira SonicWall activity (`research/03 §1.5`); ESET/Talos EDR-killers (`research/05 §4.1`); RMM abuse and Qilin WSL encryptors (`research/05 §4.2, §4.4`). |
| Intel confidence | High for GTIG and Microsoft Gentlemen artifacts [V]; Medium for CISA advisories and Akira/Qilin [S] |
| Preconditions | Windows AD domain with file servers, hypervisors (ESXi/Hyper-V) and backups (Veeam or similar). Edge VPN/firewall exposure or RDP. Command-line process auditing (Defender for Endpoint, Sysmon 1, or 4688 with command line). |
| Time window | 30 days for staging indicators (hunts run before an incident); extend to 90 days to catch dwell. For active alerts, look at the 24 h before the first encryption event. |

## 1. Hypothesis
An ransomware affiliate (Qilin, Akira, The Gentlemen, LockBit 5.0, DragonForce, Play, Gunra, SafePay, Interlock or similar) already has a foothold in our network and is in the 2-24 hour staging phase: scanning the network, harvesting credentials, installing RMM/tunnelers, exfiltrating data with Rclone/MEGAsync/WinSCP, disabling Defender, deleting backups and distributing the encryptor. The staging is visible as a cluster of low-signal LOLBin and admin-tool events on one or a few hosts, which individually look benign but together form the pre-encryption pattern.

## 2. Threat intel summary
- **Landscape (Check Point Q1 2026):** 2,122 leak-site victims; Qilin 338 (#1), The Gentlemen 166 (+315%), LockBit 5.0 163, Play 121, DragonForce 101, Akira top 10. Edge devices (Fortinet, SonicWall, PAN, Citrix, SharePoint) are the dominant entry; ~1/3 of Mandiant IR cases were exploitation, ~21% stolen credentials (`research/03 §1.1-1.2`).
- **GTIG stats on staging behavior:** exfiltration in ~77% of intrusions (up from 57%); virtualization targeted in ~43%; RDP used for lateral movement in ~85%; Mimikatz ~18%, Veeam-Get-Creds.ps1 ~10%; scanners (Advanced IP Scanner, SoftPerfect, Angry IP) ~50%; Rclone ~23-28%, plus MEGAsync, restic, WinSCP, AzCopy; RMM ~24% (AnyDesk 10%, ScreenConnect, Splashtop, MeshAgent, RustDesk); C2: AdaptixC2 ~8%, Cobalt Strike ~2%, Mythic, Metasploit, Havoc; tunnelers cloudflared 8%, SystemBC ~6%, chisel, rpivot, revsocks; BYOVD EDR killers TERMINATOR, WATCHDOGKILLER, WARCLAW; BitLocker abuse for encryption.
- **GTIG verbatim artifacts:** Defender policy `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f` and `...\Real-Time Protection /v DisableRealtimeMonitoring`; tunneler task `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system`; AD exports to `C:\Users\Public\Music\users.csv` and `AllWindows.csv`; scheduled tasks mimicking `\Microsoft\Update`; renamed binaries ("rsync", "filerw"); ESXi `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`.
- **The Gentlemen (Storm-2697, Microsoft 2026-05-28) [V]:** Go/Garble encryptor, self-propagating; extension `.umc16h`, note `README-GENTLEMEN.txt`; tasks `gentlemen_system`, `UpdateSystem`, `UpdateUser`, `DefU`, `UpdateGU`, `UpdateGU2`; Run values `GupdateS` (HKLM) / `GupdateU` (HKCU); services `DefSvc`, `UpdateSvc`, `UpdateSvc2`; hidden share `share$` with anonymous access; `C:\Temp\psexec.exe -h -c -f`; copies to `C$\Temp`; Defender exclusion `C:\`; SMB1 enabled remotely; enabling `fdrespub`, `fdPHost`, `SSDPSRV`, `upnphost`; `%TEMP%\gentlemen.bmp`; self-deleting .bat; `wipefile.tmp`; encryptor SHA-256 `22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67`. Flags: `--password`, `--spread`, `--full`, `--system`, `--shares`, `--wipe`. Initial access reported as FortiGate (CVE-2024-55591) pre-exploited stockpile and brute-forced VPN creds (Check Point).
- **Advisories:** Gunra (AA26-222A, healthcare heavy): OpenSSH tunnels, 7-Zip, Rclone, FileZilla, collects SharePoint/OneDrive/DB/email, deletes logs and VSS [S]. SafePay (AA26-293A): stolen creds, VPN/firewall CVEs, RDP lateral movement, credential hunting [S]. Interlock via WinRM (UNC5774). Akira: Datto RMM on a DC, new admin accounts, exfil in ~2 hours in some cases [S]. Qilin runs Linux encryptors via WSL [S].
- **Anti-recovery:** VM shutdown, snapshot/VSS deletion, backup volume deletion, `wevtutil` clearing (GTIG).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application / T1078 Valid Accounts | Edge VPN/firewall exploit or stolen VPN/RDP credentials (see edge hunts) |
| 2 | Discovery | T1046 Network Service Discovery / T1018 Remote System Discovery | Advanced IP Scanner, SoftPerfect Network Scanner, Angry IP; `net view`, `nltest /dclist` |
| 3 | Discovery | T1087.002 Domain Account / T1069.002 Domain Groups | AD exports to `C:\Users\Public\Music\users.csv`; `net group "domain admins" /domain` |
| 4 | Credential Access | T1003.001 LSASS Memory / T1003.003 NTDS | Mimikatz, comsvcs MiniDump, ntdsutil IFM; Veeam-Get-Creds.ps1 (T1555) |
| 5 | Command and Control | T1219 Remote Access Software / T1572 Protocol Tunneling | AnyDesk/ScreenConnect/Splashtop/RustDesk/MeshAgent; cloudflared, SystemBC, chisel, rpivot, revsocks; AdaptixC2/Mythic/Havoc beacons |
| 6 | Persistence | T1053.005 Scheduled Task / T1543.003 Windows Service / T1547.001 Registry Run Keys | Tasks `UpdateSystem`/`UpdateUser`, `schtasks ... red.dll`, Run `GupdateS`/`GupdateU`, services `UpdateSvc` |
| 7 | Lateral Movement | T1021.001 RDP / T1021.002 SMB Admin Shares / T1021.006 WinRM / T1569.002 Service Execution | RDP (85%), `C:\Temp\psexec.exe -h -c -f`, WinRM (Interlock), copies to `C$\Temp`, `share$` |
| 8 | Defense Evasion | T1562.001 Disable or Modify Tools / T1562.004 Disable Firewall | Defender policy keys, `Add-MpPreference -ExclusionPath C:\`, BYOVD EDR killer, ESXi firewall off |
| 9 | Collection / Exfiltration | T1560.001 Archive via Utility / T1567.002 Exfil to Cloud Storage / T1048 | 7-Zip/WinRAR staging, Rclone to MEGA/S3/SFTP, MEGAsync, restic, WinSCP, AzCopy, FileZilla |
| 10 | Impact | T1490 Inhibit System Recovery / T1489 Service Stop | `vssadmin delete shadows`, `wmic shadowcopy delete`, backup volume deletion, `bcdedit`, stop SQL/backup services, VM shutdown |
| 11 | Defense Evasion | T1070.001 Clear Windows Event Logs | `wevtutil cl Security/System/Application` |
| 12 | Impact | T1486 Data Encrypted for Impact | Encryptor push via GPO/PsExec/scheduled tasks; `.umc16h`, `README-GENTLEMEN.txt`; BitLocker abuse; ESXi encryptors |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint process, file, registry, network | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents` | 2-12 |
| Windows security | `SecurityEvent` (4624/4625/4648/4672/4688/4697/4698/4720/4728/4732/5140/5145/1102) | 3, 6, 7 |
| System / service | `Event` 7045, 7036; PowerShell 4104; Sysmon 1/3/7/11/12/13/22 | 4, 6, 8 |
| Domain controller | `SecurityEvent` 4662, 4768/4769/4776, 4799, `IdentityLogonEvents` | 3, 4 |
| Firewall / proxy / DNS | `CommonSecurityLog`, DNS logs | 5, 9 |
| Backup / hypervisor | Veeam logs (Event IDs 190/... service logs), vCenter/ESXi `Syslog` (`shell.log`, `hostd.log`) | 4, 10 |
| EDR sensor health | `DeviceEvents` (`TamperingAttempt`, AV exclusion), `Heartbeat` | 8 |
| Network flow | NetFlow / `DeviceNetworkEvents` volume by host | 9 |

## 5. What to look for (detailed)
**Step 2-3 — discovery**
- Process names: `advanced_ip_scanner.exe`, `advanced_ip_scanner_console.exe`, `netscan.exe` (SoftPerfect), `ipscan.exe` (Angry IP). Command lines: `nltest /dclist:`, `nltest /domain_trusts`, `net group "Domain Admins" /domain`, `net view /all`, `AdFind.exe -f`, `dsquery`, `Get-ADComputer -Filter *`, `Get-ADUser -Filter *`.
- AD exports to public/unusual paths: `C:\Users\Public\Music\users.csv`, `AllWindows.csv` (GTIG). Any CSV/TXT from `Export-Csv` in `C:\Users\Public\*`.
- One host connecting to TCP 445/135/3389/22/5985 on > 100 distinct internal IPs in 10 min (`DeviceNetworkEvents` fan-out).

**Step 4 — credential access**
- LSASS access: Sysmon 10 `TargetImage` `lsass.exe` with `GrantedAccess` `0x1010`/`0x1410`/`0x1fffff` from non-AV processes; `rundll32 comsvcs.dll, MiniDump`; `procdump -ma lsass`; Mimikatz strings `sekurlsa::logonpasswords`, `lsadump::dcsync`.
- DCSync: DC event 4662 with `Properties` GUIDs `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`, `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` from a non-DC account. `ntdsutil "ac i ntds" "ifm" "create full"`; `vssadmin create shadow` + copy of `ntds.dit`.
- Veeam: `Veeam-Get-Creds.ps1`, queries to the VeeamBackup SQL database (`[VeeamBackup].[dbo].[Credentials]`), `sqlcmd` run from non-Veeam hosts.
- Browser credential and password manager dumps (`Login Data` reads).

**Step 5 — C2, RMM, tunnels**
- RMM installers and services outside change window: `AnyDesk.exe --install`, `ScreenConnect.ClientService.exe`, `SplashtopStreamer.exe`, `rustdesk.exe --install`, `meshagent.exe`, `Atera`, `Datto RMM` (`AEMAgent`), `Teramind`, `Time Doctor`; `msiexec /i http...` for RMM MSIs; two or more RMM products on one host.
- Tunnelers: `cloudflared.exe tunnel run --token`, `chisel.exe client`, `rpivot`, `revsocks`, SystemBC beacons (SOCKS5 over TCP 4001/80/443 to a fixed IP), OpenSSH reverse tunnels `ssh -R`/`-D` on Windows (`ssh.exe -N -R`), `plink.exe`.
- C2: AdaptixC2 / Mythic / Havoc agents appear as unsigned DLL/EXE with `rundll32` launches, named-pipe patterns and regular HTTP(S) beacons with fixed intervals/jitter. Beacon detection: connection intervals with low variance to the same IP from non-browser process.
- Tunneler persistence: `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system` (GTIG). A DLL in `C:\Windows\System32\config\` is anomalous.

**Step 6 — persistence and Gentlemen artifacts**
- Scheduled tasks 4698 / `TaskName` in {`gentlemen_system`, `UpdateSystem`, `UpdateUser`, `DefU`, `UpdateGU`, `UpdateGU2`} or names mimicking `\Microsoft\Update`, `\Microsoft\Windows\Update`; task running as SYSTEM from `C:\Temp` or `%PROGRAMDATA%`.
- Run values `GupdateS` (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`) and `GupdateU` (`HKCU\...\Run`).
- Services (7045/4697): `DefSvc`, `UpdateSvc`, `UpdateSvc2`; `ImagePath` pointing to `C:\Temp\*` or ADMIN$ copies; PsExec-style `PSEXESVC` created from non-admin workstations.
- Hidden share `share$` with anonymous access: 5142 (share created), `net share share$=`; SMB1 enablement: `Set-SmbServerConfiguration -EnableSMB1Protocol $true`, `sc config mrxsmb10 start= auto`, registry `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1=1`; enabling `fdrespub`, `fdPHost`, `SSDPSRV`, `upnphost` (`sc config ... start= auto`, `sc start`) for network discovery.
- Files: `C:\Temp\psexec.exe`, `\\*\C$\Temp\*`, `%TEMP%\gentlemen.bmp`, `README-GENTLEMEN.txt`, `wipefile.tmp`, extension `.umc16h`; SHA-256 `22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67`. `takeown /f` and `icacls ... /grant Everyone:F` across shares.

**Step 7 — lateral movement**
- RDP: 4624 LogonType 10 (and 7 for reconnect) or `TerminalServices-RemoteConnectionManager` 1149; one account hopping across many hosts in a short time; RDP from servers to servers (not from jump hosts); `mstsc.exe` launched on servers; RDP over tunnels (source `127.0.0.1`).
- PsExec: `psexec.exe -h -c -f \\host` (the `-c` copies, `-f` forces overwrite, `-h` elevated); 7045 service `PSEXESVC`; 5145 write to `ADMIN$` and `C$\Temp`.
- WinRM (Interlock/UNC5774): `wsmprovhost.exe` as parent on targets; 4624 type 3 + `Microsoft-Windows-WinRM/Operational` 91; `Enter-PSSession`/`Invoke-Command`. WMI: `WmiPrvSE.exe` spawning `cmd.exe`/`powershell.exe`; `wmic /node:`; SMBExec (service with `%COMSPEC% /Q /c echo ... > \\127.0.0.1\C$\__output`).
- New admin accounts: 4720 followed by 4728/4732 to Domain Admins/Administrators within minutes (Akira pattern); account created by a non-IAM operator.

**Step 8 — defense evasion**
- `reg add "HKLM\Software\Policies\Microsoft\Windows Defender" /v DisableAntiVirus /t REG_DWORD /d 1 /f`; `...\Real-Time Protection /v DisableRealtimeMonitoring`; `Set-MpPreference -DisableRealtimeMonitoring $true`; `Add-MpPreference -ExclusionPath C:\` (event 5007 Defender config change, `Microsoft-Windows-Windows Defender/Operational` 5007 / 5001 / 5010).
- BYOVD: Sysmon 6 or `DeviceEvents` `DriverLoad` with known vulnerable drivers (NSecKrnl.sys, EnCase driver, etc.) from user-writable paths; `sc create ... type= kernel`; service stop of EDR sensors; names TERMINATOR, WATCHDOGKILLER, WARCLAW, GentleKiller [S].
- ESXi: `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`; SSH enabled via vCenter; firewall disabled; `vim-cmd vmsvc/power.off`; kill VM processes (`esxcli vm process kill`).
- Firewall: `netsh advfirewall set allprofiles state off`.

**Step 9 — exfiltration**
- `rclone.exe` or renamed ("rsync", "filerw") with `copy`/`sync` and remote types `mega:`, `s3:`, `sftp:`, `webdav:`; flags `--transfers`, `--config`, `rclone.conf` in odd locations; `MEGAsync.exe`, `restic.exe backup`, `winscp.com /script`, `azcopy.exe copy ... sas`, `FileZilla`, 7-Zip/WinRAR archives >1 GB in `C:\Users\Public`, `C:\Temp`, `C:\PerfLogs`.
- Network: single host sending > 5-10 GB to one external IP/domain (mega.nz / `*.mega.io`, Backblaze, Wasabi, S3 buckets, `file.io`, `transfer.sh`) in the hours before encryption; file servers and DCs doing outbound uploads. SQL Import/Export Wizard (`DTSWizard.exe`) exfil (UNC6098).

**Step 10-12 — anti-recovery and encryption**
- `vssadmin delete shadows /all /quiet`, `vssadmin resize shadowstorage`, `wmic shadowcopy delete`, `Get-WmiObject Win32_Shadowcopy | Remove`, `bcdedit /set {default} recoveryenabled no`, `wbadmin delete catalog -quiet`, `diskshadow`, backup volume deletion; stopping backup/SQL services (`net stop`, `sc stop` for `Veeam*`, `MSSQL*`, `vss`, `sophos`).
- `wevtutil cl Security|System|Application`, 1102 and 104 events; `Clear-EventLog`.
- Encryption markers: mass file renames to new extension (`.umc16h`, 16-char random for LockBit 5.0), ransom note dropped across directories (`README-GENTLEMEN.txt`), wallpaper change, high file-write rate by a single process (`DeviceFileEvents` thousands per minute), BitLocker abuse (`manage-bde -on`, `manage-bde -protectors -delete`), WSL execution of Linux encryptors (Qilin): `wsl.exe`, `bash.exe`.
- Timing: encryption often starts at night or weekends; shadow-copy deletion and log clearing are within minutes of the encryptor.

## 6. Hunt queries
**Q1 — Staging cluster: scanners, AD exports, credential tools by host in 24 h (KQL / Defender XDR)**
```kql
let scanners = dynamic(["advanced_ip_scanner.exe","advanced_ip_scanner_console.exe","netscan.exe","ipscan.exe","softperfect"]);
let creds = dynamic(["sekurlsa","lsadump","comsvcs.dll","MiniDump","ntdsutil","Veeam-Get-Creds","procdump"]);
let exfil = dynamic(["rclone","megasync","restic","winscp.com","azcopy"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| extend Cat = case(
    FileName has_any (scanners) or ProcessCommandLine has_any (scanners), "scan",
    ProcessCommandLine has_any (creds), "cred",
    FileName has_any (exfil) or ProcessCommandLine has_any (exfil), "exfil",
    ProcessCommandLine has_any ("nltest /dclist","nltest /domain_trusts","net group \"domain admins\"","AdFind","Get-ADComputer -Filter","Get-ADUser -Filter"), "adrecon",
    ProcessCommandLine has_any ("vssadmin delete","wmic shadowcopy delete","wbadmin delete","bcdedit /set {default} recoveryenabled no","wevtutil cl"), "antirecovery",
    "")
| where Cat != ""
| summarize Cats=make_set(Cat), CatCount=dcount(Cat), First=min(Timestamp), Last=max(Timestamp), Cmds=make_set(ProcessCommandLine, 8) by DeviceName, bin(Timestamp, 24h)
| where CatCount >= 2
| order by CatCount desc, First asc
```
How to read it: a host showing two or more categories in one day is the pre-encryption pattern. IT admins use scanners alone; credential tooling plus exfil or anti-recovery should never co-occur. Escalate any host with `antirecovery` plus any other category immediately.

**Q2 — The Gentlemen artifacts: tasks, services, Run keys, files (KQL / Defender XDR)**
```kql
let names = dynamic(["gentlemen_system","UpdateSystem","UpdateUser","DefU","UpdateGU","UpdateGU2","DefSvc","UpdateSvc","UpdateSvc2","GupdateS","GupdateU"]);
union
 (DeviceProcessEvents | where Timestamp > ago(90d)
   | where (FileName in~ ("schtasks.exe","sc.exe") and ProcessCommandLine has_any (names))
      or ProcessCommandLine has "C:\\Temp\\psexec.exe"
      or ProcessCommandLine has_all ("psexec","-h","-c","-f")
      or ProcessCommandLine has_any ("fdrespub","fdPHost","SSDPSRV","upnphost") and ProcessCommandLine has_any ("config","start")
      or ProcessCommandLine has "EnableSMB1Protocol"
      or ProcessCommandLine has "ExclusionPath" and ProcessCommandLine has "C:\\"
   | project Timestamp, DeviceName, Kind="proc", Detail=ProcessCommandLine, Account=AccountName),
 (DeviceRegistryEvents | where Timestamp > ago(90d)
   | where RegistryValueName in~ ("GupdateS","GupdateU")
   | project Timestamp, DeviceName, Kind="reg", Detail=strcat(RegistryKey," ",RegistryValueName," ",RegistryValueData), Account=InitiatingProcessAccountName),
 (DeviceFileEvents | where Timestamp > ago(90d)
   | where FileName in~ ("README-GENTLEMEN.txt","gentlemen.bmp","wipefile.tmp") or FileName endswith ".umc16h"
      or SHA256 == "22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67"
   | project Timestamp, DeviceName, Kind="file", Detail=strcat(FolderPath,"\\",FileName), Account=InitiatingProcessAccountName)
| order by Timestamp asc
```
How to read it: any hit is high-fidelity (names are from Microsoft's analysis [V]); note that `UpdateSystem`, `UpdateUser` and `DefU` are generic and may collide with legitimate names, so check the task action path (`C:\Temp`, `%PROGRAMDATA%`) and creator. `psexec -h -c -f` from `C:\Temp` outside IT tooling is a strong signal.

**Q3 — Defender tampering and AV exclusions (KQL / Defender XDR)**
```kql
union
 (DeviceRegistryEvents | where Timestamp > ago(30d)
   | where RegistryKey has @"Policies\Microsoft\Windows Defender"
   | where RegistryValueName in~ ("DisableAntiVirus","DisableRealtimeMonitoring","DisableAntiSpyware","DisableBehaviorMonitoring")
   | where RegistryValueData == "1"
   | project Timestamp, DeviceName, What="policy", Detail=strcat(RegistryValueName,"=",RegistryValueData), By=InitiatingProcessFileName, Cmd=InitiatingProcessCommandLine),
 (DeviceProcessEvents | where Timestamp > ago(30d)
   | where ProcessCommandLine has_any ("Add-MpPreference","Set-MpPreference")
   | where ProcessCommandLine has_any ("ExclusionPath","ExclusionProcess","DisableRealtimeMonitoring")
   | project Timestamp, DeviceName, What="mppref", Detail=ProcessCommandLine, By=FileName, Cmd=InitiatingProcessCommandLine),
 (DeviceEvents | where Timestamp > ago(30d) and ActionType in ("TamperingAttempt","AntivirusExclusionAdded")
   | project Timestamp, DeviceName, What=ActionType, Detail=tostring(AdditionalFields), By=InitiatingProcessFileName, Cmd=InitiatingProcessCommandLine)
| order by Timestamp asc
```
How to read it: legitimate exclusions come from Intune/GPO or SCCM service accounts, usually for specific paths. `ExclusionPath C:\` or a drive-wide exclusion, or the policy key being set by `reg.exe`/`powershell.exe` from an interactive admin session, is staging. Group by device and see Q1.

**Q4 — Exfiltration volume and tooling (KQL / Defender XDR)**
```kql
let tools = dynamic(["rclone.exe","megasync.exe","restic.exe","winscp.exe","winscp.com","azcopy.exe","filezilla.exe","pscp.exe"]);
let byTool = DeviceProcessEvents | where Timestamp > ago(30d)
  | where FileName in~ (tools) or ProcessCommandLine has_any ("rclone","mega.nz"," copy ","--transfers") and ProcessCommandLine has_any ("mega:","s3:","sftp:","webdav:","remote:")
  | project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName;
let bigUploads = DeviceNetworkEvents | where Timestamp > ago(30d) and ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
  | where InitiatingProcessFileName !in~ ("chrome.exe","msedge.exe","firefox.exe","OneDrive.exe","Teams.exe")
  | summarize Conns=count(), Hosts=make_set(RemoteUrl, 5) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1h)
  | where Conns > 500;
byTool | join kind=leftouter bigUploads on DeviceName
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName, BigProc=InitiatingProcessFileName, Hosts
```
How to read it: Rclone/WinSCP/AzCopy run on servers by non-IT accounts is the signal. Connection counts are a proxy; for bytes, use firewall `SentBytes`/NetFlow (see Q8). Renamed binaries ("rsync", "filerw") will not match `FileName`; add a check on `OriginalFileName`/`ProcessVersionInfoOriginalFileName` equal to `rclone.exe`.

**Q5 — Lateral movement: PsExec/service creation and new local admin (Sentinel / SecurityEvent)**
```kql
let svc = SecurityEvent | where TimeGenerated > ago(30d) and EventID in (4697, 7045)
  | extend SvcName = coalesce(tostring(EventData.ServiceName), ServiceName), Img = coalesce(tostring(EventData.ImagePath), ServiceFileName)
  | where Img has_any ("\\Temp\\","ADMIN$","\\PerfLogs\\","\\Users\\Public\\","%COMSPEC%") or SvcName in~ ("PSEXESVC","DefSvc","UpdateSvc","UpdateSvc2")
  | project TimeGenerated, Computer, SvcName, Img;
let adm = SecurityEvent | where TimeGenerated > ago(30d) and EventID in (4720, 4728, 4732)
  | project TimeGenerated, Computer, EventID, SubjectUserName, TargetUserName, MemberName;
union svc, adm | order by TimeGenerated asc
```
How to read it: services with image paths in `\Temp\` or `ADMIN$` created on multiple hosts within minutes are PsExec-style distribution. A 4720 followed by 4728/4732 into admin groups, created by a non-IAM account, is the Akira-style persistence.

**Q6 — RDP fan-out (Sentinel / SecurityEvent)**
```kql
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4624 and LogonType in (10, 7)
| summarize Hosts=dcount(Computer), HostList=make_set(Computer, 20), Srcs=make_set(IpAddress, 5), First=min(TimeGenerated), Last=max(TimeGenerated) by TargetUserName, bin(TimeGenerated, 1h)
| where Hosts >= 5
| order by Hosts desc
```
How to read it: one account RDPing to five or more hosts in an hour is lateral movement unless it is a known admin or jump-host. Source `127.0.0.1`/`::1` indicates RDP through a tunnel. Compare with 4625 spray bursts earlier.

**Q7 — Shadow copy/backup deletion and log clearing (Sentinel / SecurityEvent)**
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where (EventID == 4688 and CommandLine has_any ("vssadmin delete shadows","vssadmin resize shadowstorage","wmic shadowcopy delete","wbadmin delete","bcdedit","wevtutil cl","diskshadow","manage-bde"))
     or EventID == 1102
| project TimeGenerated, Computer, Account, EventID, CommandLine, ParentProcessName
| order by TimeGenerated asc
```
How to read it: anti-recovery is the last step before encryption (minutes). Treat as active incident if `vssadmin delete shadows` appears on a server or if several hosts show it within an hour.

**Q8 — Splunk: Rclone/MEGA/WinSCP and large outbound (Sysmon + firewall)**
```spl
(index=sysmon EventCode=1 (Image="*\\rclone.exe" OR Image="*\\megasync.exe" OR Image="*\\restic.exe" OR Image="*\\winscp.*" OR Image="*\\azcopy.exe" OR OriginalFileName="rclone.exe"))
| stats count min(_time) as first values(CommandLine) as cmds by host User
| join type=left host [ search index=firewall action=allowed dest_zone=untrust | stats sum(bytes_out) as bytes_out by src_ip | eval GB=round(bytes_out/1073741824,2) | where GB>5 | rename src_ip as host ]
```
How to read it: server hosts running these tools plus >5 GB outbound. Map `src_ip` to hostname in your environment; thresholds are starting points.

**Q9 — Splunk: Defender tampering / PsExec / Gentlemen tasks (Windows event logs)**
```spl
index=wineventlog ((EventCode=4698 TaskName IN ("*gentlemen_system*","*UpdateSystem*","*UpdateUser*","*DefU*","*UpdateGU*")) OR (EventCode=7045 Service_Name IN ("DefSvc","UpdateSvc","UpdateSvc2","PSEXESVC")) OR (EventCode=5007 source="Microsoft-Windows-Windows Defender" "Exclusions") )
| stats count min(_time) as first values(EventCode) as codes values(Service_Name) as svcs by host
```
How to read it: use as an alerting query; any result needs triage against change records.

## 7. Checklist
**Scoping**
- [ ] Confirm which endpoint telemetry exists on servers (EDR coverage %, Sysmon, 4688 with command line, PowerShell 4104).
- [ ] List known admin tools in use (scanners, RMM, Rclone, WinSCP, PsExec) and owners, to build allow-lists.
- [ ] Identify crown-jewel servers: DCs, file servers, backup servers (Veeam), hypervisors, SQL, and their expected outbound destinations.
- [ ] Confirm backup immutability and whether the backup console is domain-joined (credential theft target).
- [ ] Confirm retention: process events ≥ 30 days; Security log forwarding from DCs and file servers; firewall bytes-out.

**Execution**
- [ ] Run Q1 and triage every host with ≥ 2 categories.
- [ ] Run Q2 across 90 days; any Gentlemen hit is an incident, no matter the date.
- [ ] Run Q3; list every Defender exclusion and policy override with the account that made it.
- [ ] Run Q4 and Q8; confirm Rclone/MEGAsync/restic/WinSCP/AzCopy usage against the allow-list; check outbound volume per host.
- [ ] Run Q5 and Q6 for services in `\Temp\`, new admin accounts, and RDP fan-out.
- [ ] Run Q7 and check for vssadmin/wbadmin/wevtutil on servers.
- [ ] Search for the GTIG artifacts: `red.dll` in `C:\windows\system32\config\`, tasks named `Reg`, files in `C:\Users\Public\Music\`, tasks mimicking `\Microsoft\Update`.
- [ ] Search for RMM and tunneler installs (AnyDesk, ScreenConnect, Splashtop, RustDesk, MeshAgent, Atera/Datto, cloudflared, chisel, SystemBC) outside change records.
- [ ] Check for LSASS access, DCSync (4662 with replication GUIDs) and Veeam credential access from non-backup hosts.
- [ ] On ESXi/vCenter, check `shell.log`, SSH enablement and `execInstalledOnly` changes.
- [ ] Check for BYOVD driver loads (Sysmon 6) with known vulnerable drivers.
- [ ] Check edge device logs for anomalous VPN logins (see edge hunts); correlate first VPN login with first staging event.

**Close-out**
- [ ] Record per host: first and last staging indicator, tools seen, accounts used, destination of exfil.
- [ ] If any staging cluster is confirmed, move to incident response immediately; do not wait for encryption.
- [ ] Hand queries and allow-lists to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed staging / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Advanced IP Scanner / SoftPerfect | Run by network team from an admin workstation, ticket exists | Run on a server or by a non-IT account, followed by credential or RDP activity within hours |
| Rclone / WinSCP / AzCopy | Approved backup/migration job from known host and account | Run on file server/DC by an interactive admin, remote is MEGA/unknown S3, renamed binary, >5 GB out |
| Defender exclusion | Pushed by Intune/GPO for a specific path | `C:\` exclusion, or policy key set by `reg.exe`/PowerShell interactive, several hosts in an hour |
| PsExec | IT tool used with a ticket from a known jump host | `-h -c -f` from `C:\Temp`, service `PSEXESVC`/`DefSvc` on many hosts quickly |
| New admin account | Created by IAM workflow | Created by a service/other account, added to Domain Admins within minutes, logon from VPN |
| `vssadmin delete shadows` | Backup software maintenance with change record | Any server, any non-backup process, followed by log clearing |
| RMM install | IT-deployed with approved tenant/ID | Installed by user context, unknown tenant, second RMM on same host |

## 9. If confirmed (first response)
- Do not reboot affected hosts (memory evidence); isolate by EDR network containment and block the attacker's VPN account and edge session.
- Disable and reset credentials of every account seen on the staging hosts; reset `krbtgt` twice if DCSync/NTDS theft is confirmed; rotate Veeam/service credentials.
- Take backups offline: disconnect backup servers and hypervisor management networks; verify immutable copies are intact before any restore decision.
- Block the exfil destinations and tunneler/RMM relays at the firewall; remove attacker RMM, tasks, services and Run keys.
- Preserve evidence: disk images, EDR timeline, event logs (before they are cleared), VPN and firewall logs.
- Treat as a data breach: determine what was uploaded (Rclone configs, firewall bytes) and start legal and notification assessment.
- Engage IR retainer and law enforcement; report to CISA/FBI for the advisory IOCs (Gunra AA26-222A, SafePay AA26-293A).
- Patch or isolate the edge device used for entry.

## 10. Detection engineering follow-up
- Analytic rule: Q1 correlation (≥ 2 staging categories on a host within 24 h) at high severity.
- Analytic rule: Q2 as exact-match IOC rule for The Gentlemen artifacts (task, service, Run value, file names, hash).
- Analytic rule: Q3 for Defender policy/exclusion changes by non-managed identities.
- Analytic rule: vssadmin/wbadmin/bcdedit/wevtutil on servers (Q7), and 1102/104.
- Analytic rule: LSASS access by non-AV processes; DCSync 4662 from non-DC.
- Analytic rule: RMM installer execution outside change windows, plus >1 RMM per host.
- **Hardening:**
  - Tamper protection on; ASR rules (block credential stealing from LSASS, block process creation from PSExec/WMI where feasible, block persistence through WMI).
  - Microsoft vulnerable driver blocklist, HVCI, WDAC to stop BYOVD.
  - Restrict RDP to jump hosts, block server-to-server RDP, use LAPS, tiered admin model and Protected Users.
  - Disable SMB1; block anonymous shares; require SMB signing.
  - Application allow-list for RMM tools; egress filtering for file servers/DCs; block MEGA and similar from servers.
  - Immutable, off-domain backups; MFA on backup console; store Veeam credentials in a vault; patch edge devices (Fortinet, SonicWall, PAN, Citrix) and enforce MFA on VPN.
  - ESXi: disable SSH, enforce `execInstalledOnly`, lockdown mode.

## 11. References
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor
- https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/
- https://www.ic3.gov/CSA/2026/260810.pdf (Gunra AA26-222A)
- https://www.cybersecuritydive.com/news/fbi-cisa-warn-safepay-ransomware-threat-critical-infrastructure/833589/ (SafePay AA26-293A)
- https://www.cynet.com/blog/2026-1h-echo-insights-the-anatomy-of-an-akira-intrusion/
- https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4258863 (Medusa update)
- https://thehackernews.com/2026/04/qilin-and-warlock-ransomware-use.html
- https://www.huntress.com/blog/encase-byovd-edr-killer
- https://www.eset.com/us/about/newsroom/research/eset-research-deep-dive-edr-killers-ransomware/
- https://www.bleepingcomputer.com/news/security/qilin-ransomware-abuses-wsl-to-run-linux-encryptors-in-windows/
- https://www.huntress.com/blog/rmm-abuse-trusted-tools-untrusted-hands
