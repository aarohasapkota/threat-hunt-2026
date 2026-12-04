# H14 — Malicious documents and Windows security-feature-bypass phishing chains

| Field | Value |
|---|---|
| Hunt ID | H14 |
| Category | Endpoint |
| Priority | **P1** |
| Intel basis | Office OLE mitigation bypass CVE-2026-21509 (OOB 2026-01-27, KEV; APT28 per Zscaler/CERT-UA, delivers COVENANT); Feb 2026 zero-days Windows Shell CVE-2026-21510, MSHTML CVE-2026-21513, Word CVE-2026-21514 (exploited + public, all added to KEV); Oct 2026 Windows Shell SFB CVE-2026-96951 (KEV 2026-10-13, CVSS 8.8); preview-pane Office RCEs CVE-2026-26110/-26113 (Mar), Word CVE-2026-33114/-33115 (Apr/May class); APT28 "Swallowtail"/HOOKEDGE (Symantec 2026-10-20; Recorded Future); APT29 cluster UNC5976 HEADRUSH (GTIG 2026-08-20); Agent Tesla RAR `.pdf.uu` chain (Microsoft Q3 email report 2026-11-05). Refs: `research/01 Jan, Feb, Mar, Oct`, `research/03 §2.2, §3` |
| Intel confidence | High that the CVEs were exploited (MSRC/KEV); Medium for APT28/APT29 chains (secondary summaries); the mechanism of CVE-2026-21510, -96951 is unverified in research |
| Preconditions | Users open Office documents and attachments from email on Windows; Microsoft Defender XDR or Sysmon on endpoints; Office/Windows patched or not for the listed CVEs (unpatched hosts raise priority). |
| Time window | 2026-01-01 → today (Office OLE bypass exploited before 2026-01-27 fix; use from 2026-01-01) |

## 1. Hypothesis
An adversary (APT28, APT29-linked clusters or commodity actors such as the Agent Tesla operators) has delivered a document or archive that abuses a security-feature bypass (OLE, MSHTML, Shell/SmartScreen, Word) or a macro/add-in to run code on a user endpoint without a normal Mark-of-the-Web prompt. This would be visible as Office, `explorer.exe` or archive tools spawning script hosts, HTA, batch files or PowerShell, followed by outbound C2 to unusual or legitimate-cloud hosts.

## 2. Threat intel summary
- **CVE-2026-21509** (Office OLE mitigation SFB): emergency OOB fix 2026-01-27, KEV. Requires the user to open a malicious Office file (Preview Pane not a vector). APT28 (Fancy Bear) exploited it against Ukraine; payload **COVENANT** per CERT-UA (`research/03 §2.2`). Office 2021+ gets a service-side fix needing app restart; 2016/2019 need an installed update.
- **Feb 2026 Patch Tuesday:** six exploited zero-days incl. Shell CVE-2026-21510 (SmartScreen/Shell prompt bypass; mechanism unverified), MSHTML CVE-2026-21513, Word CVE-2026-21514. Credit includes MSTIC, MSRC, Office PG, Google TIG; same-campaign link not stated (likely related, unverified). No actor named.
- **Oct 2026:** Windows Shell SFB CVE-2026-96951 exploited (KEV 2026-10-13); month is lowest-confidence in research; no actor named.
- **Preview-pane RCEs:** CVE-2026-26110, CVE-2026-26113 (March), Word CVE-2026-33114 / -33115 (preview-pane class), CVE-2026-20944 (Word, Jan critical). Exploitation not stated for these.
- **APT28 HOOKEDGE** (Symantec via THN 2026-10-20; Recorded Future): macro-enabled Word spear-phish; HOOKEDGE is a **batch-script backdoor** overlapping HEADLACE; reflective loader `ld.exe`; C2 tasking through a **hidden, off-screen Microsoft Edge** instance; early variants used `webhook[.]site`, later `185.82.218[.]119:443`. Victims: law enforcement, naval shipbuilder and aircraft-engine maker in NATO states (Jul–Sep 2026); Romania, Spain, Turkey also targeted.
- **APT29 UNC5976 HEADRUSH** (GTIG, April 2026): rogue Excel add-in plugin → HTA; targets Ukraine/Armenia, DIB, NGOs.
- **Agent Tesla** (Microsoft Q3 report, Sept 21): Spanish-language PO/payroll lure; RAR named with double extension `.pdf.uu` → JS → PowerShell `Lincoln.ps1` fetched from **Firebase Storage**; sender `carloxmextos[.]org` passes SPF/DKIM/DMARC.
- Other email trends: SVG attachments used for CAPTCHA-gated phishing (65% of attacks in Aug); QR-code DOCX.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.001 Spearphishing Attachment | Email DOCX/XLSM/RAR/SVG to defence-adjacent, government-facing, finance or procurement staff |
| 2 | Execution | T1204.002 Malicious File | User opens document; OLE/Word/MSHTML/Shell flaw bypasses the Protected View/MOTW/SmartScreen prompt |
| 3 | Defense Evasion | T1553.005 Mark-of-the-Web Bypass, T1218.005 Mshta | Payload without MOTW; HTA launched with `mshta.exe` (HEADRUSH) |
| 4 | Execution | T1059.005 Visual Basic (macro), T1059.007 JavaScript, T1059.003 Windows Command Shell, T1059.001 PowerShell | Macro writes and runs a `.bat` (HOOKEDGE); JS then PowerShell `Lincoln.ps1` (Agent Tesla) |
| 5 | Persistence | T1547.001 Registry Run Keys, T1137.006 Add-ins | Run key or scheduled task; rogue Excel add-in (`.xll`/`.xlam`) in `%APPDATA%\Microsoft\AddIns` |
| 6 | Defense Evasion | T1620 Reflective Code Loading | `ld.exe` reflective loader executes payload in memory |
| 7 | Command and Control | T1071.001 Web Protocols, T1102 Web Service | Hidden off-screen Edge for tasking; `webhook.site`; Firebase Storage fetch |
| 8 | Credential Access | T1187 Forced Authentication | PowerShell loopback listener coercing NTLM (see H15) |
| 9 | Collection / Exfiltration | T1005, T1041 | Stage and send documents and credentials over the C2 channel |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint process/file/network | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceRegistryEvents`, `DeviceEvents` | 2–9 |
| Email | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `UrlClickEvents` | 1 |
| Sysmon | 1, 3, 11, 13, 22, 15 (ADS / MOTW stream) | 2–7 |
| Windows Security | 4688 with command line | 4 |
| Proxy/DNS | web proxy, `DnsEvents` | 7 |
| Office telemetry | `DeviceEvents` ActionType `Office*`, Defender ASR audit events | 2 |

## 5. What to look for (detailed)
**Step 1 — delivery**
- Attachments: `.docx/.docm/.xlsm/.xll/.xlam/.rtf/.lnk/.rar/.uu/.svg` where the extension chain has a document-looking name in front (`*.pdf.uu`, `*.pdf.rar`); RAR/UU compressed files from senders passing SPF/DKIM/DMARC with lookalike or new domains (e.g. `carloxmextos[.]org` for the Agent Tesla wave).
- DOCX with embedded OLE objects, external relationships (`.rels` with `TargetMode="External"` pointing at `http`/`\\` paths), or macros; spear-phish themes tied to defence, shipbuilding, aerospace, law enforcement (APT28 victims).
- Uncommon sender with Spanish payroll/PO themes (Agent Tesla).

**Step 2–3 — exploitation and bypass**
- `WINWORD.EXE`/`EXCEL.EXE` opening a file from the Downloads/Outlook cache (`%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook\`) and soon after spawning a child. Office spawning `cmd.exe`, `powershell.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `msiexec.exe`, `curl.exe`, `certutil.exe`.
- Office loading `mshtml.dll`/`ieframe.dll`/`urlmon.dll` unexpectedly (Sysmon 7, `DeviceImageLoadEvents`) — MSHTML SFB class (CVE-2026-21513).
- Files without the `Zone.Identifier` alternate stream (Sysmon 15 not present) that arrived via email/download and are then executed — MOTW bypass signal. Defender `DeviceFileEvents` field `FileOriginUrl`/`FileOriginReferrerUrl` empty on a file in Downloads.
- `explorer.exe` launching a `.lnk`/`.url` or executable straight from an archive extraction folder (`%TEMP%\Rar$*`, `%USERPROFILE%\Downloads\*\`) without SmartScreen prompt (Shell SFB CVE-2026-21510/-96951 class; exact trigger unverified).
- Office crash/relaunch events (Event ID 1000/1001 in Application log, `WerFault.exe` for `WINWORD.EXE`) followed by a child process within a minute.
- Hosts where January/Feb/Oct updates are missing (check Office build and the Windows KB for each CVE).

**Step 4 — macro and script stages**
- APT28 HOOKEDGE: Word macro creates a `.bat` in `%TEMP%`, `%APPDATA%`, `%PUBLIC%` or `ProgramData`, then `cmd.exe /c <file>.bat`; batch uses `curl`, `findstr`, loops reading C2 responses; `ld.exe` (reflective loader) dropped via `curl`; an `msedge.exe` process with `--window-position=-32000` / `--headless`/`--app=` or parameters that keep it off-screen and no visible window, with parent `cmd.exe`/script host. Confirm exact flags from vendor reports (not in research).
- HEADRUSH: Excel loads an add-in (`.xll`/`.xlam`/`.xla`) from `%APPDATA%\Microsoft\AddIns\` or a UNC/web path; then `mshta.exe <url or .hta>`; registry `HKCU\Software\Microsoft\Office\<ver>\Excel\Options\OPEN*` entries (add-in autoload).
- Agent Tesla: RAR extracted from `.pdf.uu`, `wscript.exe`/`cscript.exe` running a `.js` from `%TEMP%`, PowerShell with `-nop -w hidden`/`IEX`/`DownloadString` retrieving `Lincoln.ps1` from `firebasestorage.googleapis.com` or `*.firebaseapp.com`/`storage.googleapis.com`.

**Step 5–7 — persistence and C2**
- Run key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`), scheduled task created by script host or batch, startup folder entries after Office activity.
- `msedge.exe`/`webview2` connecting to `webhook.site`, raw IP:443 `185.82.218[.]119`, or `*.firebasestorage.googleapis.com` while there is no visible browsing session.
- For CERT-UA's COVENANT chain: .NET assembly loaded in-memory by `powershell.exe`/`rundll32.exe` and HTTP(S) beacons to uncategorised hosts.

**Step 8 — forced authentication**
- PowerShell creating `System.Net.HttpListener`/`TcpListener` on `127.0.0.1` / `localhost` and NTLM challenge events (see H15).

## 6. Hunt queries
**Q1 — Office or archive tools spawning script hosts and LOLBins (KQL / Defender XDR)**
```kql
let office = dynamic(["WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE","OUTLOOK.EXE","MSPUB.EXE","ONENOTE.EXE"]);
let kids = dynamic(["cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","msiexec.exe","curl.exe","certutil.exe","bitsadmin.exe","msbuild.exe","forfiles.exe"]);
DeviceProcessEvents
| where Timestamp > ago(330d)
| where InitiatingProcessFileName in~ (office) and FileName in~ (kids)
| where not(InitiatingProcessFileName =~ "OUTLOOK.EXE" and FileName in~ ("rundll32.exe") and ProcessCommandLine has "shell32.dll,Control_RunDLL")
| summarize Count=count(), Cmds=make_set(ProcessCommandLine,5), First=min(Timestamp), Users=make_set(AccountName,5) by DeviceName, InitiatingProcessFileName, FileName
| order by First asc
```
How to read: the main spine of the hunt. Review each cmdline; macros writing `.bat`, `mshta`, `curl` to external hosts, or encoded PowerShell are priority. Tune with an allow-list for legitimate add-ins.

**Q2 — Archive-extracted or temp-folder script execution chains: `.pdf.uu`, RAR, JS → PowerShell (KQL)**
```kql
DeviceProcessEvents
| where Timestamp > ago(330d)
| where (FileName in~ ("wscript.exe","cscript.exe") and ProcessCommandLine matches regex @"(?i)\.(js|jse|vbs|vbe|wsf)")
     or (FileName in~ ("powershell.exe","pwsh.exe") and ProcessCommandLine has_any ("firebasestorage.googleapis.com","firebaseapp.com","DownloadString","IEX","-enc","-w hidden") and InitiatingProcessFileName in~ ("wscript.exe","cscript.exe","cmd.exe","winrar.exe","7zFM.exe","explorer.exe"))
| where InitiatingProcessCommandLine has_any ("Rar$","\\Downloads\\",".uu",".rar","\\AppData\\Local\\Temp\\")
     or ProcessCommandLine has_any ("Lincoln.ps1","firebasestorage")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
How to read: the Agent Tesla chain (`Lincoln.ps1` is the named file from the Microsoft report) and generalisations. A script host launched from an extracted archive and then PowerShell fetching from a cloud storage host is a positive.

**Q3 — hidden/off-screen Edge and Edge talking to unusual hosts (APT28 HOOKEDGE) (KQL)**
```kql
let edgeStart = DeviceProcessEvents
| where Timestamp > ago(330d) and FileName =~ "msedge.exe"
| where InitiatingProcessFileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","rundll32.exe","ld.exe") or InitiatingProcessFileName !in~ ("explorer.exe","msedge.exe","msedgewebview2.exe","svchost.exe")
| where ProcessCommandLine has_any ("--window-position","--window-size=1,1","--headless","--app=","--no-first-run","--disable-gpu")
| project StartTime=Timestamp, DeviceName, EdgeCmd=ProcessCommandLine, Parent=InitiatingProcessFileName, ParentCmd=InitiatingProcessCommandLine;
let net = DeviceNetworkEvents
| where Timestamp > ago(330d) and InitiatingProcessFileName =~ "msedge.exe"
| where RemoteUrl has_any ("webhook.site") or RemoteIP == "185.82.218.119"
| project NetTime=Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort;
edgeStart
| join kind=leftouter net on DeviceName
| where isnull(NetTime) or NetTime between (StartTime .. StartTime+1h)
| project StartTime, DeviceName, Parent, EdgeCmd, NetTime, RemoteUrl, RemoteIP
```
How to read: Edge started by a script or batch parent with off-screen/headless flags is rare. A direct hit on `webhook.site` or `185.82.218.119` (the research marks it `185.82.218[.]119:443`) from Edge is a confirmed APT28 indicator.

**Q4 — rogue Excel add-ins and HTA execution (KQL)**
```kql
union
(DeviceFileEvents | where Timestamp > ago(330d) and ActionType == "FileCreated"
 | where FolderPath has @"\Microsoft\AddIns\" and FileName matches regex @"(?i)\.(xll|xlam|xla|wll|dll)$"
 | project Timestamp, DeviceName, Kind="addin_file", Detail=strcat(FolderPath,FileName), Proc=InitiatingProcessFileName),
(DeviceRegistryEvents | where Timestamp > ago(330d) and ActionType == "RegistryValueSet"
 | where RegistryKey has_any (@"\Office\16.0\Excel\Options",@"\Office\16.0\Word\Options",@"\Excel\Add-in Manager") and RegistryValueName startswith "OPEN"
 | project Timestamp, DeviceName, Kind="addin_reg", Detail=strcat(RegistryKey,"=",RegistryValueData), Proc=InitiatingProcessFileName),
(DeviceProcessEvents | where Timestamp > ago(330d) and FileName =~ "mshta.exe" and ProcessCommandLine has_any ("http","\\\\",".hta")
 | project Timestamp, DeviceName, Kind="mshta", Detail=ProcessCommandLine, Proc=InitiatingProcessFileName)
| order by Timestamp asc
```
How to read: new add-ins in the user profile are rare in enterprises. Pair with a following `mshta.exe` from a URL or UNC for HEADRUSH-style activity.

**Q5 — emails with double-extension archives, QR/DOCX or SVG attachments (KQL / Defender XDR email)**
```kql
EmailAttachmentInfo
| where Timestamp > ago(180d)
| where FileName matches regex @"(?i)\.(pdf|doc|docx|xls|xlsx)\.(uu|rar|zip|7z|iso|img|js|vbs|lnk)$"
   or FileName endswith ".svg" or FileName endswith ".docm" or FileName endswith ".xll"
| join kind=inner (EmailEvents | where Timestamp > ago(180d) and DeliveryAction == "Delivered"
   | project NetworkMessageId, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, Subject, AuthenticationDetails) on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, FileName, FileType, AuthenticationDetails
| order by Timestamp desc
```
How to read: group by sender domain; a first-seen domain with a double-extension archive is a lead. Include the Agent Tesla sender `carloxmextos[.]org`. Check whether recipients later show Q1/Q2 hits.

**Q6 — Splunk (Sysmon): Office parent to script/HTA child**
```spl
index=sysmon EventCode=1 (ParentImage="*\\WINWORD.EXE" OR ParentImage="*\\EXCEL.EXE" OR ParentImage="*\\OUTLOOK.EXE" OR ParentImage="*\\POWERPNT.EXE")
  (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\wscript.exe" OR Image="*\\cscript.exe" OR Image="*\\mshta.exe" OR Image="*\\rundll32.exe" OR Image="*\\curl.exe" OR Image="*\\certutil.exe")
| stats count min(_time) as first values(CommandLine) as cmds by host, User, ParentImage, Image
| convert ctime(first)
| sort first
```
How to read: same logic as Q1 for hosts with Sysmon only. Follow with the host's Sysmon 3 (network) and 11 (file create) for the child process GUID.

## 7. Checklist
**Scoping**
- [ ] Confirm whether the Jan OOB Office fix, Feb 2026 and Oct 2026 Windows/Office updates are deployed; list unpatched hosts (Office build, KB).
- [ ] Confirm ASR rules status (block Office child processes, block executable content from email, block JS/VBS launching downloaded content) and Protected View / macro-from-internet policy.
- [ ] Confirm availability: Defender XDR email + endpoint tables, retention ≥ 180 days; Sysmon on servers/VDI.
- [ ] Identify high-risk recipient groups (defence customers, legal, government-facing, finance/procurement).

**Execution**
- [ ] Run Q1 and triage every distinct (parent, child, cmdline) tuple.
- [ ] Run Q2 for archive→script→PowerShell chains; check Firebase Storage URLs.
- [ ] Run Q3; search all proxy/DNS logs for `webhook.site` and `185.82.218.119`.
- [ ] Run Q4; list every Excel add-in under user profiles and the registry OPEN values.
- [ ] Run Q5; review first-seen sender domains with double-extension archives and SVG attachments.
- [ ] Search for `ld.exe` outside known software (file creation, `DeviceFileEvents` by name and hash).
- [ ] Look for COVENANT-like .NET reflection: PowerShell `Assembly.Load`, AMSI events (`DeviceEvents` AmsiScriptContent).
- [ ] Pull Application log 1000/1001 for Office crashes followed by child processes on unpatched hosts.
- [ ] Review hits on unpatched machines first, then patched.
- [ ] For each suspected host, collect the original document and detonate it in a sandbox.

**Close-out**
- [ ] Record: document names, senders, hosts, persistence, C2 hosts, accounts.
- [ ] Hand IOCs to detection engineering and mail gateway block lists.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Office spawns script/PowerShell | Signed in-house add-in or known macro, user in finance with documented macro | Child downloads from internet, writes `.bat` to temp, encoded commands, or `mshta` with URL |
| Excel add-in in user profile | Vendor/IT-deployed add-in with signed binary | New `.xll/.xlam` from email, unsigned, then `mshta.exe` or network call |
| Edge started by script | Test automation (Selenium/Playwright) on dev host | Off-screen/headless flags on a standard user host, network to webhook.site or raw IP |
| Archive with double extension | Vendor sends `.zip` named `.pdf.zip` rarely, known sender | New sender domain, `.uu`/RAR with JS inside, recipient executed script host |
| File without MOTW from email | Copied from an internal share | Arrived from email/internet, executed, no Zone.Identifier |

## 9. If confirmed (first response)
- Isolate the endpoint in Defender; collect the document, dropped `.bat`/`.hta`/`ld.exe`, scheduled tasks, Run keys and add-ins.
- Reset the user's credentials and active sessions; assume NTLM hash exposure (see H15); check for token theft on the endpoint.
- Block C2 hosts/IPs at proxy/firewall; search the fleet for the same hashes, add-in names and `msedge.exe` flags.
- Quarantine the email across all mailboxes (`EmailEvents` by attachment hash/NetworkMessageId); block sender domain.
- Apply missing Office/Windows patches and verify with the build number; enforce macro blocking.
- If defence-sector data was on the endpoint, engage legal/government customer notification.

## 10. Detection engineering follow-up
- Analytic: Office → script/LOLBin child (Q1) with allow-list; ASR audit→block.
- Analytic: Edge with off-screen/headless flags from a script parent (Q3).
- Analytic: new Office add-in written to user profile + `mshta.exe` with remote URL (Q4).
- Analytic: archive/`.uu` extraction followed by script host and PowerShell from cloud storage (Q2).
- **Hardening:**
  - Patch Office (Jan OOB, Feb, Oct) and Windows Shell/MSHTML; enable Defender ASR rules; block macros from the internet; block `.uu`, `.iso`, `.img`, `.js`, `.hta` at the gateway.
  - Disable MSHTML/IE mode and `mshta.exe` via AppLocker/WDAC where not needed; disable WSH.
  - Restrict Excel add-ins to signed/trusted locations; enable Protected View for email attachments.
  - Block `webhook.site` and personal Firebase Storage at the proxy for non-developers.

## 11. References
- https://www.helpnetsecurity.com/2026/01/27/microsoft-reveals-actively-exploited-office-zero-day-provides-emergency-fix-cve-2026-21509/
- https://www.bleepingcomputer.com/news/microsoft/microsoft-february-2026-patch-tuesday-fixes-6-zero-days-58-flaws/
- https://www.csoonline.com/article/4234759/october-patch-tuesday-roundup-over-1400-microsoft-holes-to-be-plugged-including-three-zero-days.html
- https://thehackernews.com/2026/10/russian-apt28-breaches-nato-naval.html
- https://thehackernews.com/2026/08/suspected-russian-hackers-abuse-google.html
- https://cloud.google.com/blog/topics/threat-intelligence/distinct-clusters-target-individuals-of-interest-to-russia
- https://microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights
