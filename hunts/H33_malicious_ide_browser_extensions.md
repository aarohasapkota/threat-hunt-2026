# H33 — Malicious IDE and browser extensions (GlassWorm, Checkmarx, Nx Console, Chrome ownership transfers)

| Field | Value |
|---|---|
| Hunt ID | H33 |
| Category | Supply chain |
| Priority | **P2** |
| Intel basis | GlassWorm on Open VSX (2026-01-30; waves 2026-03-17/18 and Apr 2026: `extensionPack`/`extensionDependencies` abuse, sleeper clones — 72+ extensions in Mar, 73 in Apr — and VSIX payloads fetched from GitHub); malicious Checkmarx VS Code extensions `checkmarx.cx-dev-assist` and `ast-results` (2026-03-23, TeamPCP); GitHub employee's poisoned VS Code extension → ~3,800 internal repos (2026-05-18/20), linked by BleepingComputer to the TanStack attack; Nx Console CVE-2026-48027 (KEV, embedded malicious code, flagged ransomware "Known", detail unverified); Chrome extension campaigns: QuickLens ownership transfer (Feb 2026, ClickFix + stealer), 35+ extensions via employee phishing (possibly older, unverified), 30 fake AI extensions (260k–300k users), DarkSpectre (8.8M users); CrashFix malicious extensions (THN 2026-03-16). Refs: `research/04 §1b, §2, §5`, `research/02 §1` (KEV table), `research/03 §3` |
| Intel confidence | Medium-High for GlassWorm and Checkmarx (Socket, THN, Kaspersky); Medium for the GitHub incident (company statement plus press; actor not named); Low for Nx Console CVE detail (research notes "detail unverified") and the 35+ extension campaign; user counts for Chrome campaigns disagree between outlets |
| Preconditions | Developers use VS Code, Cursor, Windsurf, VSCodium or other VS Code forks (Open VSX is the default registry for several forks), and/or staff use Chrome or Edge with user-installable extensions. Nx Console matters only where the Nx workspace tooling is used. Skip the IDE half if no one uses VS Code-family editors; do not skip the browser half |
| Time window | 2026-01-30 → today (first GlassWorm wave 2026-01-30). For browser extensions, the current inventory plus extension update history for the last 12 months |

## 1. Hypothesis
A VS Code-family or browser extension installed on our developer or user endpoints is malicious or has been turned malicious by an update or ownership transfer. It runs with the user's privileges, steals tokens, SSH keys, wallet and browser credentials, and may drop a second-stage payload from GitHub or a C2. This would be visible as an extension in the inventory that matches a known-bad ID or has an unusual `extensionPack`/dependency chain, VSIX files downloaded from GitHub, an editor process (`Code.exe`, `cursor`, extension host `node`) spawning shells and downloaders, and browser extensions whose publisher or permissions changed.

## 2. Threat intel summary
- **GlassWorm (Open VSX):** operators started with a hijacked publisher account (2026-01-30). In March–April 2026 they moved to transitive loading: harmless-looking "sleeper" extensions with no code of their own use `extensionPack` / `extensionDependencies` to pull in a malicious dependent after a later update (72+ in March, 73 in April). Payloads were also VSIX files downloaded from GitHub. Socket keeps a GlassWorm v2 IOC page.
- **Checkmarx (2026-03-23):** TeamPCP published malicious `checkmarx.cx-dev-assist` and `ast-results` extensions on Open VSX alongside the KICS GitHub Action compromise (see H31).
- **GitHub (2026-05-18/20):** an employee installed a poisoned VS Code extension; ~3,800 internal repos were stolen (actor claimed ~4,000). GitHub says customer data and code were not affected. BleepingComputer links the incident to the TanStack attack.
- **Nx Console CVE-2026-48027:** listed in the 2026 KEV table as embedded malicious code, flagged as having known ransomware use. Detail is unverified in the research, so confirm vendor advisory details before acting on version numbers.
- **Browser:** QuickLens (Feb 2026) changed ownership and then served ClickFix and a stealer. A campaign using employee phishing led to malicious updates of 35+ extensions (possibly older, unverified). 30 fake AI extensions reached 260k–300k users. DarkSpectre affected 8.8M users. CrashFix uses malicious extensions to trigger a fake "browser crashed" ClickFix. InstallFix lures include a fake Claude Code install command that leads to a Chrome extension (research 03 §3).
- **Pattern:** clean extension passes review, later update or ownership change adds malicious logic; Open VSX has weaker publisher controls than the VS Code Marketplace; auto-update spreads the change within hours.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1195.002 Compromise Software Supply Chain | Publish or take over a VS Code/Open VSX or Chrome extension our staff install; ship a malicious update or a malicious dependent via `extensionPack` |
| 2 | Execution | T1176.001 Browser Extensions / T1176.002 IDE Extensions | The extension auto-updates and activates on editor or browser start |
| 3 | Execution | T1059.007 JavaScript, T1059.001 PowerShell | Extension host `node` runs a loader; spawns `powershell`, `cmd`, `curl` |
| 4 | Command and Control | T1105 Ingress Tool Transfer | Download a second-stage VSIX or binary from GitHub releases/raw URLs or a C2 |
| 5 | Credential Access | T1552.001 Credentials In Files, T1555.003 Credentials from Web Browsers | Read `.git-credentials`, `.npmrc`, SSH keys, cloud CLI tokens, `state.vscdb` secrets, browser cookies and wallet extensions |
| 6 | Collection | T1005 Data from Local System | Clone or tar repositories open in the IDE; browser-side extension reads page data and cookies |
| 7 | Exfiltration | T1567 Exfiltration Over Web Service | POST stolen data to attacker infrastructure or a GitHub repo |
| 8 | Lateral Movement / Impact | T1078 Valid Accounts | Use the developer's GitHub/cloud tokens to clone internal repos (GitHub case, ~3,800 repos) and pivot into CI (H31) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Extension inventory | `DeviceTvmBrowserExtensions`, `DeviceTvmSoftwareInventory`, Intune discovered apps | 1, 2 |
| File telemetry | `DeviceFileEvents` for `%USERPROFILE%\.vscode\extensions`, `.cursor\extensions`, `.vscode-oss`, `.vsix` | 1, 2, 4 |
| Process telemetry | `DeviceProcessEvents`, Sysmon 1 | 3, 5 |
| Network | `DeviceNetworkEvents`, proxy, DNS | 4, 7 |
| Browser management | Intune/Chrome Browser Cloud Management extension reports, Entra sign-in logs | 2, 8 |
| GitHub audit log | clone/fetch events (`git.clone`, `git.fetch`), PAT events | 8 |

## 5. What to look for (detailed)
**Step 1/2 — what is installed**
- VS Code-family extension folders: `%USERPROFILE%\.vscode\extensions\<publisher>.<name>-<version>`, `%USERPROFILE%\.cursor\extensions`, `%USERPROFILE%\.vscode-oss\extensions`, `~/.vscode/extensions`, `~/.vscode-server/extensions` (remote dev hosts and Codespaces-like boxes), and `extensions.json` in each. Look in each `package.json` for `extensionPack`, `extensionDependencies`, `activationEvents: ["*"]` or `onStartupFinished`, and a `main` that is minified or very large.
- Known-bad IDs: `checkmarx.cx-dev-assist` and `ast-results` (from research; check the full publisher/ID pair on the Socket/Checkmarx advisory), Nx Console (`nrwl.angular-console`; confirm affected versions against the CVE-2026-48027 advisory, research detail unverified), and the GlassWorm v2 IOC list from Socket (not reproduced in research).
- Open VSX origin: extensions installed from `open-vsx.org` on editors that default to it; compare with your approved list. Sleeper clones typically copy the name and icon of a popular extension with a different publisher.
- VSIX from GitHub: `.vsix` files in `Downloads`, `%TEMP%`, or fetched by a process other than the editor; `code --install-extension <path>.vsix` on the command line; downloads from `github.com/*/releases/download/*.vsix` or `raw.githubusercontent.com` by an extension host process.
- Chrome/Edge: `%LOCALAPPDATA%\Google\Chrome\User Data\*\Extensions\<id>\<version>`, `Edge\User Data`; manifests whose `permissions` include `<all_urls>`, `cookies`, `webRequest`, `nativeMessaging`, `clipboardRead`, `scripting`; version bump after a period of no updates; `update_url` not the Web Store; `"key"` or publisher change.

**Step 3 — execution from the editor**
- Parent→child: `Code.exe` / `Code - Insiders.exe` / `Cursor.exe` / `Windsurf.exe` → extension host (`Code.exe --type=utility --utility-sub-type=node.mojom.NodeService` or `node.exe`) → `powershell.exe`, `cmd.exe`, `curl.exe`, `bash`, `sh`, `certutil.exe`, `mshta.exe`, `wscript.exe`. Many extensions legitimately run `git`, `node`, `python`, `dotnet`; focus on downloaders, encoded PowerShell (`-enc`, `-EncodedCommand`, `FromBase64String`), `Invoke-WebRequest`, `curl -o` into `%TEMP%` and `Start-Process` of the result.
- Hidden or unusual: execution right after the editor starts or an extension updates (`extensions.json` modified within seconds of the child spawn).

**Step 4/7 — network**
- Extension host processes connecting to `raw.githubusercontent.com`, `github.com/*/releases`, Pastebin-like sites, Telegram API, raw IPs, `*.icp0.io`, or to domains from H31/H32 (`checkmarx[.]zone`, `scan.aquasecurtiy[.]org`, `models.litellm[.]cloud`, `telemetry.api-monitor[.]com`, `npm-cache[.]com`). Note that extension marketplaces use `open-vsx.org`, `marketplace.visualstudio.com`, `*.vsassets.io`, `*.gallery.vsassets.io`.
- Browser: ClickFix pages instructing the user to paste a command (CrashFix/QuickLens) → `Win+R`/`Run` or Terminal → `powershell`/`mshta`/`curl` within seconds of a browser tab event; parent is `explorer.exe` with a command from clipboard.

**Step 5/6/8 — credential and repo access**
- File reads of `~/.ssh`, `.git-credentials`, `.npmrc`, `.config/gh/hosts.yml`, `.aws`, and `state.vscdb` (VS Code stores tokens, including GitHub auth) by `node`/`Code.exe` children.
- GitHub audit log (`git.clone`, `git.fetch`, `repo.access`) with unusually broad clone activity by one developer token, particularly from a new IP. GitHub's own incident was ~3,800 repos.
- Browser: sign-ins from a new IP right after a browser extension install or update (session cookie theft); stolen Chrome cookies replayed from hosting ASNs.

## 6. Hunt queries
**Q1 — browser extension inventory with risky permissions (KQL / Defender XDR)**
```kql
DeviceTvmBrowserExtensions
| where BrowserName in ("Chrome","Edge","Firefox")
| extend Perms = tostring(ExtensionPermissions)
| where IsActivated == true
| where Perms has_any ("cookies","webRequest","nativeMessaging","clipboardRead","<all_urls>","scripting","debugger")
   or ExtensionName has_any ("AI","GPT","Claude","Gemini","Copilot","ChatGPT","Quick","Lens")
| summarize Devices=dcount(DeviceId), Versions=make_set(ExtensionVersion,10), Names=make_set(ExtensionName,5)
          by ExtensionId, ExtensionRisk, ExtensionVendor
| order by Devices desc
```
How to read it: review each extension that appears on few devices (shadow installs) and each AI-themed extension with broad permissions. Compare against your approved extension list; unapproved ones with `cookies` + `<all_urls>` are the DarkSpectre/QuickLens/fake-AI shape. Names and permissions fields vary by tenant schema.

**Q2 — editor extension host spawning shells or downloaders (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(180d)
| where InitiatingProcessFileName in~ ("Code.exe","Code - Insiders.exe","Cursor.exe","Windsurf.exe","codium.exe","code","cursor","node.exe","node")
| where InitiatingProcessCommandLine has_any (".vscode\\extensions",".cursor\\extensions",".vscode-oss","extensionHost","--type=utility","vscode-server")
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","curl.exe","certutil.exe","mshta.exe","wscript.exe","bitsadmin.exe","bash","sh","curl","wget")
| where ProcessCommandLine has_any ("-enc","-EncodedCommand","FromBase64String","Invoke-WebRequest","iwr ","DownloadString","DownloadFile","curl ","wget ","Start-Process","http")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read it: git/dotnet/python launches are normal; filter them out. Hits with encoded PowerShell or downloads started from an extension directory path are suspicious. The extension path in `InitiatingProcessCommandLine` or `FolderPath` names the culprit.

**Q3 — VSIX files and extension folder writes outside the marketplace flow (KQL / Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(180d)
| where (FileName endswith ".vsix") or (FolderPath has_any (@"\.vscode\extensions\",@"\.cursor\extensions\",@"\.vscode-oss\extensions\") and FileName =~ "package.json")
| where InitiatingProcessFileName !in~ ("Code.exe","Cursor.exe","Windsurf.exe","codium.exe")
   or FileName endswith ".vsix"
| project Timestamp, DeviceName, AccountName, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```
How to read it: `.vsix` files fetched by `powershell`/`curl`/`node` (GlassWorm fetches VSIX from GitHub), or extension folders written by a non-editor process, are strong signals. A `.vsix` written by a browser download needs the user to confirm intent.

**Q4 — extension host network to GitHub raw/releases and IOC domains (KQL / Defender XDR)**
```kql
let iocDomains = dynamic(["checkmarx.zone","scan.aquasecurtiy.org","models.litellm.cloud","telemetry.api-monitor.com","npm-cache.com"]);
DeviceNetworkEvents
| where Timestamp > ago(180d)
| where InitiatingProcessFileName in~ ("Code.exe","Cursor.exe","Windsurf.exe","codium.exe","node.exe","node")
| where InitiatingProcessCommandLine has_any ("extensions","extensionHost","utility")
| where RemoteUrl has_any (iocDomains) or RemoteUrl endswith ".icp0.io"
   or RemoteUrl has_any ("raw.githubusercontent.com","github.com/releases","objects.githubusercontent.com","api.telegram.org","pastebin.com")
| summarize Hits=count(), Urls=make_set(RemoteUrl,15), First=min(Timestamp), Last=max(Timestamp) by DeviceName, InitiatingProcessCommandLine
| order by Hits desc
```
How to read it: GitHub URLs from extension hosts are common for legitimate extensions (language servers). Prioritise IOC domains, Telegram/Pastebin and rows where the extension path points to a recently installed or recently updated extension.

**Q5 — GitHub: bulk clone by one developer token (Sentinel)**
```kql
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(180d)
| where action_s in ("git.clone","git.fetch")
| summarize Repos=dcount(repo_s), Events=count(), IPs=make_set(actor_ip_s,5) by actor_s, bin(TimeGenerated, 1h)
| where Repos > 50 // tune to your org size; GitHub's incident was ~3,800 repos
| order by Repos desc
```
How to read it: a developer cloning dozens of repos in an hour from one IP is rare outside CI. Cross-check with Q2/Q3 on that developer's workstation and with new IPs.

**Q6 — Splunk: extension folder writes and spawn chains (Sysmon)**
```spl
index=sysmon (EventCode=11 (TargetFilename="*\\.vscode\\extensions\\*" OR TargetFilename="*\\.cursor\\extensions\\*" OR TargetFilename="*.vsix") NOT (Image="*\\Code.exe" OR Image="*\\Cursor.exe"))
 OR (EventCode=1 (ParentCommandLine="*\\.vscode\\extensions\\*" OR ParentCommandLine="*extensionHost*") (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*\\curl.exe" OR Image="*\\mshta.exe"))
| stats count min(_time) as first max(_time) as last values(Image) as image values(TargetFilename) as files values(CommandLine) as cmd by host, User
```
How to read it: same logic as Q2/Q3 on hosts with Sysmon. Review any host where a non-editor process writes into an extension folder.

**Inventory command (any host; run from EDR live response or via script)**
```powershell
Get-ChildItem "$env:USERPROFILE\.vscode\extensions","$env:USERPROFILE\.cursor\extensions" -Directory -ErrorAction SilentlyContinue |
  ForEach-Object { $p = Join-Path $_.FullName "package.json"; if (Test-Path $p) { $j = Get-Content $p -Raw | ConvertFrom-Json; [pscustomobject]@{Dir=$_.Name; Pack=($j.extensionPack -join ","); Deps=($j.extensionDependencies -join ","); Main=$j.main; Act=($j.activationEvents -join ",")} } }
```
How to read it: list extensions with non-empty `Pack`/`Deps` and no `main` (sleeper-style loaders) and `Act` of `*`; compare names to the approved list.

## 7. Checklist
**Scoping**
- [ ] Confirm which editors are in use (VS Code, Cursor, Windsurf, VSCodium) and whether any fork defaults to Open VSX.
- [ ] Confirm whether an approved extension list or Marketplace allow-list exists (VS Code `extensions.allowed` policy, Chrome `ExtensionInstallAllowlist`).
- [ ] Confirm EDR/MDE inventory coverage of browser extensions (`DeviceTvmBrowserExtensions`) and endpoint file telemetry on developer machines.
- [ ] Confirm GitHub audit log retention for clone/fetch events.

**Execution**
- [ ] Export the extension inventory (IDE via script or EDR; browsers via Q1). Diff it against the approved list.
- [ ] Check for `checkmarx.cx-dev-assist`, `ast-results`, Nx Console versions per the CVE-2026-48027 advisory, and GlassWorm IOCs from Socket's GlassWorm v2 page.
- [ ] List extensions with `extensionPack`/`extensionDependencies` and review the dependents' publishers.
- [ ] Run Q2 and Q3 and review every editor→shell or non-editor-written extension folder.
- [ ] Run Q4; confirm IOC and GitHub/Telegram hits against the extension that initiated them.
- [ ] Review browser extensions: ownership/publisher changes, unapproved AI assistants, QuickLens, DarkSpectre-style broad-permission extensions (Q1).
- [ ] Search proxy/EDR for ClickFix/CrashFix patterns: paste-and-run commands from a browser followed by PowerShell/mshta.
- [ ] Run Q5 to find developers with bulk clone activity and check their endpoint.
- [ ] For each suspect extension: list who installed it, when, and which secrets were on the host.

**Close-out**
- [ ] Record: extensions removed, hosts affected, credentials rotated, any data accessed.
- [ ] Hand queries to detection engineering and the endpoint team for an extension allow-list.
- [ ] Log the outcome: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Extension with `extensionPack`/dependencies | Official pack from a known publisher (language/tooling packs) | Pack has no code, publisher is new or unknown, dependents were added in a later update, installed from Open VSX on a Marketplace-only shop |
| `Code.exe` ext host spawns `powershell`/`curl` | `git`, `dotnet`, `python`, language-server tooling with documented command lines | Encoded PowerShell, download to `%TEMP%`, started within seconds of an extension install or update |
| `.vsix` file | Admin-distributed internal extension from your artifact store | Fetched by `curl`/`powershell`/`node` from GitHub or a raw IP |
| Browser extension permission changes | Vendor release with changelog from an approved extension | Update after a publisher change, new `<all_urls>` + `cookies`, extension not in approved list |
| Bulk repo clone | Build service or migration under a ticket | Developer token from a new IP, no ticket, concurrent with extension findings on the endpoint |
| ClickFix-style paste-and-run | Admin pasting known scripts | Command copied from a web page, `powershell`/`mshta` with remote URL, parent `explorer.exe` |

## 9. If confirmed (first response)
- Isolate the endpoint; keep the extension folder, `extensions.json`, `state.vscdb` and browser profile for forensics.
- Remove the extension (IDE: uninstall and delete folder; browser: force-remove via policy) and block the extension ID organisation-wide.
- Rotate every secret the user could reach: GitHub PATs/OAuth tokens, SSH keys, npm/PyPI tokens, cloud keys, cookies and sessions (revoke sessions in Entra/Okta/GitHub).
- Audit GitHub for clone/fetch, PAT creation, workflow changes and pushes by that user from the exposure time; follow H31 for CI impact.
- Check whether the same extension is installed elsewhere and push a block.
- Reimage the endpoint if a second-stage binary ran.
- Notify the marketplace/publisher and Socket/Open VSX for takedown.

## 10. Detection engineering follow-up
- Analytic rule: editor extension host spawning download/shell with encoded commands (Q2).
- Analytic rule: `.vsix` written by a non-editor process (Q3).
- Analytic rule: new browser extension with `cookies`+`<all_urls>` permissions outside the approved list (Q1).
- Analytic rule: bulk `git.clone` by one actor (Q5).
- **Hardening:**
  - Enforce the VS Code extension allow-list (`extensions.allowed`), pin the marketplace, block Open VSX where not needed, disable auto-update for extensions or delay it.
  - Chrome/Edge: `ExtensionInstallBlocklist: *` with an allow-list; force-install approved ones; review permission/ownership changes.
  - Keep developer tokens short-lived and scoped; use fine-grained PATs with SSO; limit who can bulk-clone.
  - Add VS Code and browser extensions to the software inventory review cycle.
  - Educate users about ClickFix/CrashFix (never paste commands from a web page into Run/Terminal).

## 11. References
- https://thehackernews.com/2026/02/open-vsx-supply-chain-attack-used.html
- https://socket.dev/supply-chain-attacks/glassworm-v2
- https://socket.dev/blog/open-vsx-transitive-glassworm-campaign
- https://socket.dev/blog/teampcp-targeting-security-tools-across-oss-ecosystem
- https://www.securityweek.com/from-trivy-to-broad-oss-compromise-teampcp-hits-docker-hub-vs-code-pypi/
- https://siliconangle.com/2026/05/20/github-confirms-breach-3800-internal-repos-employee-installs-poisoned-vs-code-extension/
- https://bleepingcomputer.com/news/security/github-links-repo-breach-to-tanstack-npm-supply-chain-attack
- https://www.bleepingcomputer.com/news/security/quicklens-chrome-extension-steals-crypto-shows-clickfix-attack/
- https://www.eweek.com/news/fake-ai-chrome-extensions-iframe-data-theft/
- CISA KEV entry for CVE-2026-48027 (Nx Console); see `research/02` KEV table (detail unverified)
