# H20 — Living-off-the-land binaries and WSL abuse on Windows endpoints

| Field | Value |
|---|---|
| Hunt ID | H20 |
| Category | Endpoint |
| Priority | **P2** |
| Intel basis | Qilin ransomware running Linux encryptors through WSL (Trend Micro via BleepingComputer, ~early 2026); SANS ISC "WSL in the Malware Ecosystem" (2026-02-11); Malwarebytes (Jan 2026) RAT chain using forfiles, mshta, curl, tar, reg, expand; Tengu ransomware LOLBins (SOC Prime, Jun 2026); Axios npm compromise (Microsoft 2026-04-01, Sapphire Sleet) with `%PROGRAMDATA%\wt.exe` as renamed PowerShell; GTIG ransomware TTPs (2026-03-16) rundll32 scheduled-task tunneler, renamed binaries, tasks mimicking `\Microsoft\Update`. Refs: `research/05 §4.4`, `research/03 §1.2, §2.3` |
| Intel confidence | Medium. The GTIG artefacts and the Axios paths are from verified primary reports. Qilin/WSL, SANS, Malwarebytes and Tengu items are secondary [S]. Windows Sandbox and App-V abuse: nothing found in the research (gap). |
| Preconditions | Windows endpoints or servers with command-line process telemetry; whether WSL/Hyper-V/VirtualMachinePlatform is permitted on our hosts must be known (most servers and many user workstations should not have it). |
| Time window | 2026-01-01 → today; WSL feature-enable events and rootfs creation: 180 days. |

## 1. Hypothesis
An adversary with admin access on our Windows hosts is evading EDR by running tooling inside WSL (Linux ELF payloads, including a Linux ransomware encryptor, against mounted Windows drives), by chaining built-in Windows binaries (`forfiles`, `mshta`, `curl`, `tar`, `reg`, `expand`, `rundll32`) and by renaming trusted binaries (for example PowerShell copied to `%PROGRAMDATA%\wt.exe`). This would be visible as WSL being installed or a distro imported on a host that has no developer use, ELF files under `%LOCALAPPDATA%\Packages\*\LocalState\rootfs`, `wsl.exe` running commands that touch `/mnt/c`, LOLBin chains with URL or archive arguments, and PE files whose original file name does not match the on-disk name.

## 2. Threat intel summary
- **Qilin + WSL** (Trend Micro, ~early 2026) [S]: the affiliate enables WSL and runs the Linux encryptor on Windows hosts so Windows-focused EDR sees only `wsl.exe`/`wslhost.exe`. SANS ISC (2026-02-11) documents WSL as a LOLBin and malware host [S].
- **Malwarebytes (Jan 2026)** [S]: a RAT chain built from `forfiles`, `mshta`, `curl`, `tar`, `reg` and `expand`, all native binaries, so there is no dropped EXE until late in the chain.
- **Tengu ransomware** (SOC Prime, Jun 2026) [S]: LOLBin-heavy intrusion; the research gives no command lines.
- **Axios npm compromise** (2026-03-31; Microsoft 2026-04-01 attributes to Sapphire Sleet [V]; Google GTIG attributes to UNC1069 per `research/04`): Windows artefacts include `%TEMP%\6202033.vbs`/`.ps1`, **`%PROGRAMDATA%\wt.exe` (a renamed PowerShell)**, `system.bat` and a Run key `MicrosoftUpdate`. C2 `sfrclak[.]com:8000` (142.11.206[.]73). Treat as a renamed-binary example, not as proof of the same actor in our estate.
- **GTIG verbatim artefact (2026-03-16):** `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system` for tunneler persistence; scheduled tasks mimicking `\Microsoft\Update`; renamed binaries ("rsync", "filerw"); AD exports to `C:\Users\Public\Music\users.csv`/`AllWindows.csv`; RDP in ~85% of intrusions; PsExec/WinRM/WMIC/SMBExec; tunnelers cloudflared (8%), SystemBC (~6%), chisel, rpivot, revsocks; anti-recovery with VSS deletion and `wevtutil` log clearing.
- GTIG also notes virtualization/hypervisor targeting rose to ~43% of intrusions, so native Linux tooling on Windows hosts fits the same direction (inference, not stated in the research).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Execution | T1202 Indirect Command Execution | `forfiles /p c:\windows\system32 /m notepad.exe /c "<cmd>"` to launch commands from a trusted parent |
| 2 | Execution | T1218.005 Mshta | `mshta <url>` or inline VBScript to fetch the next stage |
| 3 | Command and Control | T1105 Ingress Tool Transfer | `curl.exe -o` / `expand` / `tar -xf` to pull and unpack payloads without an installer |
| 4 | Defense Evasion | T1036.003 Rename System Utilities | Copy `powershell.exe` to `C:\ProgramData\wt.exe`, or rename tunnelers/tools to look like tools in use |
| 5 | Defense Evasion | T1564.006 Run Virtual Instance | `wsl --install`, `wsl --import <name> <dir> <rootfs.tar>`, enable `Microsoft-Windows-Subsystem-Linux` / `VirtualMachinePlatform` with DISM; run ELF payloads in the distro |
| 6 | Persistence | T1053.005 Scheduled Task, T1112 Modify Registry | `schtasks /Create` for a rundll32 tunneler as SYSTEM; Run key `MicrosoftUpdate`; `reg add` to set run keys and disable tools |
| 7 | Defense Evasion | T1218.011 Rundll32 | `rundll32.exe <dll> Test` loads an attacker DLL (tunneler) from `System32\config` |
| 8 | Impact | T1486 Data Encrypted for Impact | Qilin Linux encryptor run via `wsl` against `/mnt/c`, `/mnt/d` and network shares |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Process telemetry | `DeviceProcessEvents`, Sysmon 1, Security 4688 (command-line auditing on) | 1–8 |
| File events | `DeviceFileEvents`, Sysmon 11/23 | 4, 5, 8 |
| Registry | `DeviceRegistryEvents`, Sysmon 12/13 | 5, 6 |
| Optional features / servicing | `Microsoft-Windows-Servicing` 2, `DISM` logs (`C:\Windows\Logs\DISM\dism.log`), `DeviceEvents` | 5 |
| Scheduled tasks / services | Security 4698/4699/4702, `Microsoft-Windows-TaskScheduler/Operational` 106/140/141, System 7045 | 6 |
| Image loads | `DeviceImageLoadEvents`, Sysmon 7 (`wslservice.dll`, `lxss*.dll`) | 5 |
| Network | `DeviceNetworkEvents`, Sysmon 3 (curl, wsl, mshta) | 2, 3 |
| PE metadata | `DeviceProcessEvents.ProcessVersionInfoOriginalFileName`, Sysmon 1 `OriginalFileName` | 4 |
| Inventory | list of developer/IT hosts approved for WSL | triage |

## 5. What to look for (detailed)
**Step 5 — WSL on hosts that should not have it**
- Feature enable: `dism /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux`, `/featurename:VirtualMachinePlatform`, `/all /norestart`; PowerShell `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux`; `wsl --install`, `wsl --install -d <distro>`, `wsl --update`, `wsl --set-default-version 2`, `bcdedit /set hypervisorlaunchtype auto`. Servers and non-developer workstations are the priority.
- Import of an attacker-supplied root filesystem: `wsl --import <name> <install_dir> <file.tar|file.tar.gz|file.vhdx>`, `wsl --import-in-place`, `wsl.exe -d <name> -u root`, `wsl --distribution`, `wsl -e`, `wsl.exe --exec`, `bash.exe -c`.
- Files: `ext4.vhdx` created in an unusual folder, or `rootfs` content under `%LOCALAPPDATA%\Packages\<CanonicalGroupLimited...|distro>\LocalState\` that is not a Store-installed distro; ELF files (magic bytes `7F 45 4C 46`) written there by Windows processes; `.tar` rootfs archives in `%TEMP%`/`Downloads`.
- Process pattern: `wsl.exe` → `wslhost.exe`/`wslservice.exe` with arguments touching `/mnt/c`, `/mnt/d`, `-u root`, `chmod +x`, `./encryptor`, `nohup`; a user or service account running `wsl.exe` that has never done so. Linux processes inside WSL are generally invisible to Windows EDR, so the evidence is the `wsl.exe` command line and the file/disk activity of `vmmem`/`wslhost`/the WSL VM.
- Ransomware tell: heavy file renames/writes across many `\\wsl$\` and `C:\` paths with no matching Windows process other than `wsl.exe`/`vmmem`; shares being encrypted via `/mnt/` mounts or `\\wsl.localhost\`.
- Registry: `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` (distro entries `BasePath`, `DistributionName`, `State`); a new distro key on a non-developer host.

**Step 1–3 — LOLBin chains (Malwarebytes pattern)**
- `forfiles /p <dir> /m <file> /c "cmd /c ..."` or `forfiles ... /c "mshta ..."`, any `forfiles` outside admin scripts; `forfiles` with `http`, `powershell`, `curl`, `mshta`, `wscript` in `/c`.
- `mshta.exe` with `http(s)://`, `vbscript:`, `javascript:` or a path under `%TEMP%`/`%APPDATA%`; `mshta` child of `cmd.exe`, `wscript`, `explorer` or `forfiles`.
- `curl.exe -o`/`-O`/`--output` writing `.exe`, `.dll`, `.zip`, `.tar`, `.cab`, `.msi`, `.ps1` to `%TEMP%`/`%PROGRAMDATA%`/`Users\Public`; `curl` with `-k`/`--insecure`, `-A` custom user agent or an IP literal.
- `tar.exe -xf <archive> -C <dir>` from a user path on a host where users do not extract archives; `tar -xf` as a child of `cmd.exe`/`mshta`; `expand.exe <cab> -F:* <dir>` or `expand -r`.
- `reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (persistence), `reg add ... Windows Defender` (see H17), `reg save HKLM\SAM`, `reg query` for security products.
- Chain timing: three or more of these distinct LOLBins from the same parent within 2 minutes is a stronger signal than any single one.

**Step 4 — renamed binaries**
- Name/original-file-name mismatch: Sysmon 1 / MDE `ProcessVersionInfoOriginalFileName` is `PowerShell.EXE`, `pwsh.dll`, `cmd.exe`, `rundll32.exe`, `mshta.exe`, `wscript.exe`, `certutil.exe`, `rclone.exe`, `PsExec.exe` while `FileName` is something else (for example `wt.exe`, `rsync`, `filerw`, `svchost.exe` outside System32). Legitimate `wt.exe` is Windows Terminal under `%LOCALAPPDATA%\Microsoft\WindowsApps\` or `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_*`; a `wt.exe` at `C:\ProgramData\wt.exe` is the Axios artefact.
- Same SHA256 as a known system binary but in a path like `C:\ProgramData`, `C:\Users\Public`, `%TEMP%`, `C:\Windows\Tasks`.
- Related Axios host artefacts: `%TEMP%\6202033.vbs`/`.ps1`, `%PROGRAMDATA%\system.bat`, Run key `MicrosoftUpdate`, network to `sfrclak[.]com:8000`/`142.11.206[.]73`.

**Step 6–7 — rundll32 scheduled-task tunneler (GTIG)**
- `schtasks /Create /SC MINUTE /MO 720 /TN Reg /TR "C:\Windows\System32\rundll32.exe C:\windows\system32\config\red.dll Test" /ru system`: search for task name `Reg`, `rundll32.exe` loading a DLL from `C:\Windows\System32\config\` (a SAM/registry-hive directory, not a normal DLL location), export name `Test`, `/ru system`, `/SC MINUTE /MO 720`.
- Scheduled tasks under `\Microsoft\Update` or other names mimicking Microsoft tasks but created by `cmd.exe`/`schtasks.exe` in a remote or hands-on session; task actions that point to `rundll32`, a renamed EXE or a user-path file; 4698 `TaskContent` with `<RunLevel>HighestAvailable` and `System`.
- Tunneler binaries: `cloudflared`, `chisel`, `rpivot`, `revsocks`, SystemBC; `rundll32` with persistent outbound connections.
- AD exports to `C:\Users\Public\Music\users.csv`, `AllWindows.csv`.

## 6. Hunt queries
**Q1 — WSL installation, enable-feature and import (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(180d)
| where (FileName =~ "wsl.exe" and ProcessCommandLine has_any ("--install","--import","--import-in-place","--set-default-version","--update","--unregister","-u root"))
   or (FileName in~ ("dism.exe","powershell.exe","pwsh.exe") and ProcessCommandLine has_any ("Microsoft-Windows-Subsystem-Linux","VirtualMachinePlatform"))
   or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "hypervisorlaunchtype")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| join kind=leftouter (DeviceInfo | summarize arg_max(Timestamp, DeviceType, OSPlatform, MachineGroup) by DeviceName) on DeviceName
| project-away DeviceName1
| order by Timestamp asc
```
How to read: list WSL enable/import events by host. Developer workstations produce legitimate rows; any row on a server, a finance/HR workstation or a host in `MachineGroup` that is not engineering is a priority. `wsl --import` of a `.tar` from `Downloads`/`Temp` is more suspicious than `wsl --install`.

**Q2 — WSL command execution touching Windows drives, and ELF files in WSL package paths (KQL / Defender XDR)**
```kql
let wslrun = DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName in~ ("wsl.exe","bash.exe","wslhost.exe") 
| where ProcessCommandLine has_any ("/mnt/","chmod +x","nohup","-u root","--exec","-e ","./")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine;
let rootfs = DeviceFileEvents
| where Timestamp > ago(90d)
| where ActionType in ("FileCreated","FileModified")
| where FolderPath has @"\Packages\" and FolderPath has @"\LocalState\" and (FolderPath has "rootfs" or FileName =~ "ext4.vhdx")
| where InitiatingProcessFileName !in~ ("wsl.exe","wslservice.exe","WindowsPackageManagerServer.exe","svchost.exe","explorer.exe","StoreExperienceHost.exe")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine;
union (wslrun | extend Kind="wsl-exec"), (rootfs | extend Kind="rootfs-write")
| order by Timestamp asc
```
How to read: `wsl-exec` rows with `/mnt/` and `chmod +x` plus a binary path mean a Windows user is running an ELF against Windows drives. `rootfs-write` rows from a non-WSL process mean someone is planting a filesystem or files inside the distro folder. Cross-check hosts against Q1.

**Q3 — LOLBin chain per parent within 2 minutes (KQL / Defender XDR)**
```kql
let lol = dynamic(["forfiles.exe","mshta.exe","curl.exe","tar.exe","reg.exe","expand.exe","certutil.exe","bitsadmin.exe","rundll32.exe","regsvr32.exe","wscript.exe","cscript.exe"]);
DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName in~ (lol)
| where not(InitiatingProcessFileName in~ ("msiexec.exe","TiWorker.exe","MsMpEng.exe") )
| summarize Bins=dcount(FileName), List=make_set(FileName), Cmds=make_set(ProcessCommandLine,10), First=min(Timestamp) by DeviceName, AccountName, InitiatingProcessId, InitiatingProcessFileName, bin(Timestamp, 2m)
| where Bins >= 3
| where tostring(Cmds) has_any ("http","/c","-o ","-xf","-F:","/i ")
| order by First asc
```
How to read: three or more distinct LOLBins launched by the same parent process in two minutes (for example `cmd.exe` running `forfiles`, `curl`, `tar`, `reg`, `expand`). Software installers and admin scripts are the main noise; add allow-listed parent command lines. Then pull the full chain for the hit.

**Q4 — renamed system binaries and `wt.exe` artefact (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(180d)
| where isnotempty(ProcessVersionInfoOriginalFileName)
| where tolower(FileName) != tolower(ProcessVersionInfoOriginalFileName)
| where ProcessVersionInfoOriginalFileName in~ ("PowerShell.EXE","pwsh.dll","Cmd.Exe","RUNDLL32.EXE","MSHTA.EXE","WScript.exe","CScript.exe","CertUtil.exe","regsvr32.exe","rclone.exe","cloudflared.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessVersionInfoOriginalFileName, SHA256, ProcessCommandLine, InitiatingProcessFileName
| union (DeviceProcessEvents | where Timestamp > ago(180d) and FolderPath =~ @"c:\programdata\wt.exe" | project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessVersionInfoOriginalFileName, SHA256, ProcessCommandLine, InitiatingProcessFileName)
| order by Timestamp asc
```
How to read: every row is a binary running under a name different from its embedded original name. The `wt.exe` in `C:\ProgramData` is the Axios example from the research. Allow-list known software (some vendors rename their tools). A PowerShell or cmd copy in a user path is a high-confidence finding.

**Q5 — rundll32 scheduled tasks and System32\config DLLs (KQL / Defender XDR + Sentinel)**
```kql
let tasks = DeviceProcessEvents
| where Timestamp > ago(180d)
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| where ProcessCommandLine has_any ("rundll32","\\config\\",".dll","/ru system","/RU SYSTEM","\\Microsoft\\Update","/SC MINUTE","/sc minute")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine;
let rdll = DeviceProcessEvents
| where Timestamp > ago(180d)
| where FileName =~ "rundll32.exe" and ProcessCommandLine has_any (@"\system32\config\",@"\Users\Public\",@"\ProgramData\",@"\Temp\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine;
union tasks, rdll | order by Timestamp asc
```
How to read: the GTIG example uses `/TN Reg`, `/SC MINUTE /MO 720`, `rundll32.exe C:\windows\system32\config\red.dll Test`. `System32\config` should never hold a loadable DLL. Rows from a hands-on session (initiating `cmd.exe`, `psexec`, `wmiprvse`) are the strongest. Complement with Security 4698/Task Scheduler 106 to catch creation by API.

**Q6 — Splunk: WSL, forfiles/mshta chains and renamed binaries (Sysmon)**
```spl
index=sysmon EventCode=1
  ((Image="*\\wsl.exe" (CommandLine="*--import*" OR CommandLine="*--install*" OR CommandLine="*/mnt/*" OR CommandLine="*chmod +x*"))
   OR (Image="*\\dism.exe" CommandLine="*Subsystem-Linux*")
   OR (Image="*\\forfiles.exe" CommandLine="*/c*")
   OR (Image="*\\mshta.exe" CommandLine="*http*"))
| stats count min(_time) as first values(CommandLine) as cmds values(ParentImage) as parent by host User Image
| convert ctime(first)
```
```spl
index=sysmon EventCode=1 NOT [| inputlookup lolbin_allow.csv | fields OriginalFileName]
| where lower(mvindex(split(Image,"\\"),-1)) != lower(OriginalFileName) AND match(OriginalFileName,"(?i)^(powershell|cmd|rundll32|mshta|wscript|certutil)")
| stats count values(Image) as images values(CommandLine) as cmds by host User OriginalFileName
```
How to read: first search lists WSL/LOLBin activity per host; the second finds renamed copies via `OriginalFileName` (Sysmon 1 field). `lolbin_allow.csv` is a lookup you create to hold approved renames.

## 7. Checklist
**Scoping**
- [ ] Obtain the list of hosts and users approved for WSL/Hyper-V (developers, IT); confirm whether WSL is blocked by policy elsewhere.
- [ ] Confirm command-line auditing (4688 with command line), Sysmon 1 `OriginalFileName` and `DeviceFileEvents` coverage on servers and workstations.
- [ ] Confirm `ProcessVersionInfoOriginalFileName` is populated in the tenant's `DeviceProcessEvents`.
- [ ] List approved uses of `forfiles`, `mshta`, `curl`, `tar`, `expand` in admin scripts and software deployments.
- [ ] Check retention for process and scheduled-task events: 180 days.

**Execution**
- [ ] Run Q1; reconcile every WSL install/import with the approved list; list servers with WSL features enabled.
- [ ] Run Q2; search for `wsl.exe` command lines touching `/mnt/`, `chmod +x`, `-u root`; look for rootfs/ELF files written by non-WSL processes.
- [ ] For hosts with unexpected WSL, inspect the distro folder for ELF binaries (file magic) and shell history inside the distro; take a disk image first if compromise is suspected.
- [ ] Run Q3 and review each LOLBin chain; fetch the full process tree and any URL contacted.
- [ ] Run Q4; hash every renamed binary; search estate-wide for `C:\ProgramData\wt.exe` and the Axios artefacts (`%TEMP%\6202033.vbs`, `system.bat`, Run key `MicrosoftUpdate`).
- [ ] Run Q5; search for the GTIG task string (`/TN Reg`, `red.dll Test`) and any `rundll32` load from `System32\config`.
- [ ] Search network telemetry for `sfrclak[.]com:8000` and `142.11.206[.]73` (Axios C2 from research).
- [ ] Check for tunnelers (cloudflared, chisel, rpivot, revsocks, SystemBC) on servers.
- [ ] Look for pre-encryption signs on hits: VSS deletion, `wevtutil cl`, EDR tamper (see H17).

**Close-out**
- [ ] Record per hit: host, user, technique observed, payload hash, whether WSL was approved.
- [ ] Hand confirmed command-line patterns and renamed-binary hashes to detection engineering.
- [ ] Log hunt outcome: Confirmed compromise / No evidence / Data gap (note that Linux-side activity inside WSL is not visible to most Windows EDR).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `wsl --install` / DISM feature enable | Developer workstation on the approved list, change request | Server, non-developer host, run from an admin remote session or with other LOLBins |
| `wsl --import` of a tar/vhdx | Developer importing a team image from an internal share | Archive from `Downloads`/`Temp`/internet, imported by SYSTEM or a service account |
| `wsl.exe` command touching `/mnt/c` | Developer running build/test tools | `chmod +x` + unknown binary, `-u root`, heavy file I/O across drives and shares |
| `forfiles`/`mshta`/`curl`/`tar`/`expand` chain | Known deployment or backup script, signed parent | Three or more in 2 min, URL or `-o` to user path, parent is `cmd.exe` from a user session |
| Renamed binary | Vendor-renamed tool with known hash | `powershell`/`cmd`/`rundll32` copy in `ProgramData`/`Users\Public`/`Temp`, `wt.exe` in `ProgramData` |
| Scheduled task using `rundll32` | Software vendor task with a signed DLL in its own folder | DLL in `System32\config`, `/ru system`, `/SC MINUTE`, name mimicking Microsoft |

## 9. If confirmed (first response)
- Isolate the host; for WSL suspicion, collect the distro files (`ext4.vhdx` or `rootfs`) and `wsl --export` output before changing anything.
- Disable WSL and Hyper-V features on affected hosts (`dism /online /disable-feature`) only after imaging.
- Kill and remove scheduled tasks, Run keys and renamed binaries; block the hashes in EDR and App Control.
- Reset credentials used on the host; hunt laterally for the same task name, DLL, tunneler or `wt.exe`.
- Block identified C2 (for the Axios case `sfrclak[.]com`, 142.11.206[.]73) at proxy/DNS/firewall.
- If a Linux encryptor ran, identify mounted shares and encrypted volumes; invoke ransomware IR and restore from offline backups.

## 10. Detection engineering follow-up
- Analytic rule: WSL install/import on hosts outside the approved group (Q1), high severity on servers.
- Analytic rule: `wsl.exe` with `/mnt/` + `chmod +x`/`-u root` (Q2).
- Analytic rule: LOLBin cluster (Q3) with parent allow-list; rename detection by original file name (Q4).
- Analytic rule: `rundll32` task creation and any rundll32 load from `System32\config` (Q5).
- **Hardening:**
  - Block or remove WSL/VirtualMachinePlatform on servers and non-developer endpoints (Windows optional-feature policy, App Control, Intune); require approval for developer machines.
  - Use App Control for Business/AppLocker to block `mshta.exe`, `forfiles.exe` and `bitsadmin.exe` for standard users where unused; restrict `curl.exe`/`tar.exe` outbound to approved destinations.
  - Attack Surface Reduction rules for script and Office child processes; enable PowerShell script block logging and 4688 command-line auditing.
  - Enable file/hash allow-listing for `rundll32` targets in monitored folders; alert on DLLs in `System32\config`.
  - Confirm your EDR vendor has WSL-aware visibility (some can see inside WSL2 via an agent); otherwise add network and file-share monitoring.

## 11. References
- https://www.bleepingcomputer.com/news/security/qilin-ransomware-abuses-wsl-to-run-linux-encryptors-in-windows/
- https://isc.sans.edu/diary/WSL+in+the+Malware+Ecosystem/32704
- https://www.malwarebytes.com/blog/news/2026/01/can-you-use-too-many-lolbins-to-drop-some-rats
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios
- https://www.bleepingcomputer.com/news/security/axios-npm-hack-used-fake-teams-error-fix-to-hijack-maintainer-account/
- Tengu ransomware (SOC Prime, Jun 2026): cited in `research/05 §4.4`, no URL in the research
