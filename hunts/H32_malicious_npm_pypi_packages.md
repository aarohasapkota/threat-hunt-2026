# H32 — Malicious npm/PyPI packages executing on developer workstations and build hosts

| Field | Value |
|---|---|
| Hunt ID | H32 |
| Category | Supply chain |
| Priority | **P1** |
| Intel basis | Shai-Hulud family: Mini Shai-Hulud / TanStack (2026-05-11), Miasma / `@redhat-cloud-services` (2026-06-01), ChainDrop "Shai-Hulud: Here We Go Again" (~2026-08-04), IronWorm (Jun 2026), CanisterWorm / CanisterSprawl (late Mar–2026-04-22); LiteLLM 1.82.7/1.82.8 `.pth` payload (2026-03-24); Hades `*-setup.pth` (Jun 2026); durabletask 1.4.1–1.4.3 (2026-05-19); PyTorch Lightning 2.6.2/2.6.3 (2026-04-30); Axios 1.14.1 / 0.30.4 → `plain-crypto-js@4.2.1` (2026-03-31, DPRK; Microsoft attributes to Sapphire Sleet, Google to UNC1069); Bitwarden CLI 2026.4.0 (2026-04-22). Refs: `research/04 §2, §5`, `research/03 §2.3`, `research/05 §2.1` |
| Intel confidence | High for Axios, LiteLLM, TanStack, Bitwarden, ChainDrop (multiple vendor sources); Medium for Miasma (root cause disputed), CanisterWorm (attribution linked to TeamPCP only by ICP C2), durabletask; Low (single secondary source) for Hades and IronWorm; PyTorch Lightning root cause not stated in sources |
| Preconditions | Developers or build hosts use npm, pnpm, yarn, pip, uv or poetry against the public registries, on Windows, macOS or Linux. Python hosts that run LiteLLM, Lightning, durabletask or xinference matter most. Skip only if no developer or build system installs packages from public registries |
| Time window | 2026-03-01 → today (earliest incident 2026-03-24 for LiteLLM; Trivy-linked CanisterWorm started late March). Lockfiles/package caches back to 2026-03-01 |

## 1. Hypothesis
One or more developer workstations, CI runners or build servers installed a malicious or trojanised npm/PyPI release (Shai-Hulud-family worm, Axios `plain-crypto-js`, LiteLLM `.pth`, Bitwarden CLI 2026.4.0 and similar). The install-time script has run, stolen credentials (`.npmrc`, `.git-credentials`, cloud keys, GitHub tokens), and may have spread by publishing further packages or creating public GitHub repos with the stolen data. This would be visible as lockfile entries for the bad versions, `node`/`python` spawning shells and downloaders from `postinstall`/`preinstall`, a downloaded Bun runtime, `.pth` files that run code at interpreter start, DNS to the IOC domains, and new public repos under our users.

## 2. Threat intel summary
- **TeamPCP chain:** Trivy → Checkmarx KICS → LiteLLM (PyPI 1.82.7 and 1.82.8, 2026-03-24, `.pth` payload that runs on any Python start) → Telnyx and elementary-data (2026-04-24) → Bitwarden CLI `@bitwarden/cli` 2026.4.0 (2026-04-22, live ~90 min; `bw_setup.js`, `bw1.js`, downloaded Bun runtime) → TanStack. The PyPI incident report (2026-04-02) covers LiteLLM and Telnyx. xinference 2.6.0–2.6.2 carried a "hacked by teampcp" string (TeamPCP disputes it).
- **Axios (2026-03-31):** maintainer socially engineered with a fake Teams error fix that installed a RAT; npm credentials taken. Axios 1.14.1 and 0.30.4 added `plain-crypto-js@4.2.1` with postinstall `node setup.js`. Live ~3 h; ~100M weekly downloads. C2 `sfrclak[.]com:8000` (`142.11.206[.]73`). Windows artefacts: `%TEMP%\6202033.vbs` / `.ps1`, `%PROGRAMDATA%\wt.exe` (renamed PowerShell), `system.bat`, Run key `MicrosoftUpdate`. macOS: `/Library/Caches/com.apple.act.mond`. Linux: `/tmp/ld.py`. POST ids `packages.npm.org/product0|1|2`. OpenAI's macOS signing process was hit via Axios in April.
- **CanisterWorm / CanisterSprawl (late Mar–Apr 2026):** stolen npm tokens, `postinstall` hook, `.pth` and Twine used to spread to PyPI; C2 `telemetry.api-monitor[.]com` and an ICP canister (`cjn37-uyaaa-aaaac-qgnva-cai`, `*.icp0.io`). 47+ npm packages per research 02.
- **Mini Shai-Hulud / TanStack (2026-05-11):** 373 versions across 169 packages in one day; downstream victims OpenAI and GitHub. `atool` account burst on 2026-05-19 (637 versions / 323 packages in ~39 min) is single-source (unverified).
- **durabletask (Microsoft, 2026-05-19):** v1.4.1–1.4.3, maintainer account takeover, Trusted Publishing not used. **PyTorch Lightning** v2.6.2 and 2.6.3 (2026-04-30).
- **Miasma (2026-06-01):** 32 packages / 96 versions of `@redhat-cloud-services`; `preinstall` persistence; exfil repos named "Miasma: The Spreading Blight"; Red Hat advisory RHSB-2026-006. **Hades (Jun 2026):** 26 PyPI packages, `*-setup.pth` in site-packages (single secondary source, TuxCare/Orca). **IronWorm (Jun 2026):** 50+ legitimate packages, Rust stealer plus worm (label page only).
- **ChainDrop (~2026-08-04):** 868 packages / 1,381 versions (Aikido) vs 1,300+ (BleepingComputer). `preinstall` runs `node setup.mjs`, fetches Bun, runs `Math_Symbol.js`; `npm-cache[.]com`; exfil repo "Shai-Hulud: Here We Go Again". Built through legitimate Actions so provenance is valid.
- **Other IOCs:** `scan.aquasecurtiy[.]org`, `checkmarx[.]zone`, `models.litellm[.]cloud`. SANDWORM_MODE (19 typosquats) and Namastex packages (Oct 2026) are headline/secondary only (unverified). Contagious Interview delivers malicious npm packages to developers via fake coding tests (research 03 §2.3).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1195.002 Compromise Software Supply Chain | A developer or CI job runs `npm install` / `pip install` / `npx` and resolves a malicious version (new release, or a loose `^`/`latest` range) |
| 2 | Execution | T1059.007 JavaScript | `preinstall`/`postinstall` runs `node setup.js` / `node setup.mjs` / `bw_setup.js` |
| 3 | Execution | T1059.006 Python | Python `.pth` file (`*-setup.pth`, LiteLLM payload) executes on every interpreter start; Twine spreads to PyPI |
| 4 | Execution / Defense Evasion | T1105 Ingress Tool Transfer, T1036.003 Rename System Utilities | Downloads the Bun runtime to run the stealer; on Windows copies PowerShell to `%PROGRAMDATA%\wt.exe` and runs a VBS/PS1 stage (Axios) |
| 5 | Persistence | T1547.001 Registry Run Keys | Windows Run key `MicrosoftUpdate` pointing at the dropped payload; macOS LaunchAgent / Linux `/tmp/ld.py` |
| 6 | Credential Access | T1552.001 Credentials In Files | Read `.npmrc`, `.git-credentials`, `~/.aws/credentials`, `.env`, kube config; run `npm whoami`; query IMDS from build hosts |
| 7 | Command and Control / Exfiltration | T1071.001 Web Protocols, T1567 | POST to `sfrclak[.]com:8000`, `telemetry.api-monitor[.]com`, `npm-cache[.]com`, ICP canister; create a public GitHub repo holding stolen data |
| 8 | Lateral Movement / Impact | T1195.001 Compromise Software Dependencies, T1098 Account Manipulation | Use the stolen npm/PyPI tokens to publish worm-infected versions of our packages; use cloud keys within hours |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| EDR process telemetry | `DeviceProcessEvents`, Sysmon 1 / 4688 | 2, 3, 4 |
| EDR file telemetry | `DeviceFileEvents`, Sysmon 11 | 3, 4, 5 |
| Registry telemetry | `DeviceRegistryEvents`, Sysmon 12/13 | 5 |
| Network / DNS | `DeviceNetworkEvents`, DNS logs, proxy, Sysmon 3/22 | 4, 7 |
| Software inventory | `DeviceTvmSoftwareInventory`, SBOM / lockfiles in repos, Artifactory/Nexus access logs | 1 |
| GitHub audit log | `repo.create`, `repo.access`, PAT events | 7, 8 |
| Registry audit | npm org audit, PyPI project events | 8 |
| Cloud | `AWSCloudTrail`, `AzureActivity` | 6, 8 |

## 5. What to look for (detailed)
**Step 1 — exposure (inventory first)**
- Search every lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`) and artifact-proxy download logs for: `axios` 1.14.1 or 0.30.4; any `plain-crypto-js`; `litellm` 1.82.7 / 1.82.8; `@bitwarden/cli` 2026.4.0; `pytorch-lightning`/`lightning` 2.6.2 and 2.6.3; `durabletask` 1.4.1–1.4.3; `xinference` 2.6.0–2.6.2; `@tanstack/*` and `@redhat-cloud-services/*` versions published on 2026-05-11 and 2026-06-01; `telnyx` and `elementary-data` releases from late March to 2026-04-24. Take exact bad version lists from vendor advisories (StepSecurity, Socket, Aikido, Wiz) because research gives only the headline versions.
- Packages whose version was published in the last 24 h and installed by CI without a lockfile (`npm install` rather than `npm ci`).

**Step 2/3 — install-time execution**
- Process tree: `npm`/`npm.cmd`/`node`/`pnpm`/`yarn` → `cmd.exe`/`powershell.exe`/`sh`/`bash` → `node setup.js` / `node setup.mjs` / `node bw_setup.js` / `node bw1.js` / `node Math_Symbol.js`. The command-line `node setup.js` with parent `npm` and working directory under `node_modules\plain-crypto-js` is the Axios signature.
- `preinstall`/`postinstall` that spawn `curl`, `wget`, `Invoke-WebRequest`, `certutil -urlcache`, `bitsadmin`, or download `bun` / `bun.exe` / from `github.com/oven-sh/bun/releases`. A Bun binary appearing in `%TEMP%`, `~/.bun`, or `node_modules/.cache` on a host that does not use Bun is a Shai-Hulud/Bitwarden marker.
- Python: file creation of `*.pth` in `site-packages` (and `dist-packages`) by `pip`/`uv`/`python`; especially names ending `-setup.pth` (Hades) or a `.pth` containing `import ` lines plus `exec`, `base64`, `subprocess`, `urllib`. `python`/`python3` spawning `sh`, `curl`, `powershell` right at interpreter start (parent is any Python launch, including `pip`, IDE language servers, `pytest`).
- `pip`/`twine upload` executed on a developer host where nobody publishes packages (worm spread): `twine upload`, `python -m twine`, `npm publish`, `npm token create`, `npm whoami`, `npm access`.

**Step 4/5 — Axios Windows chain**
- `%TEMP%\6202033.vbs` and `%TEMP%\6202033.ps1`; `%PROGRAMDATA%\wt.exe` (a copy of `powershell.exe`, so check original file name / `OriginalFileName == "PowerShell.EXE"` with a different `FileName`); `system.bat`; `wscript.exe`/`cscript.exe` launching the VBS from `%TEMP%`.
- Registry: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (also HKLM) value `MicrosoftUpdate` pointing to `%PROGRAMDATA%\wt.exe` or a script. Sysmon 13 / `DeviceRegistryEvents` with `RegistryValueName == "MicrosoftUpdate"`.
- macOS: `/Library/Caches/com.apple.act.mond`. Linux: `/tmp/ld.py` run by `python3`.

**Step 6/7 — theft and C2**
- Reads of `.npmrc`, `.git-credentials`, `.netrc`, `.aws/credentials`, `.config/gh/hosts.yml`, `.docker/config.json`, `.kube/config`, `.ssh/id_*`, browser credential stores by `node`, `bun` or `python` (Sysmon 11/EDR file-read events if available, or `auditd` on build hosts).
- DNS/proxy/network: `sfrclak[.]com` (port 8000), `142.11.206[.]73`, `npm-cache[.]com`, `telemetry.api-monitor[.]com`, `*.icp0.io`, `scan.aquasecurtiy[.]org`, `checkmarx[.]zone`, `models.litellm[.]cloud`. HTTP POSTs with bodies containing `packages.npm.org/product0`, `product1` or `product2` (Axios).
- GitHub: new public repo created by one of our users or service tokens within minutes of an install, named "Shai-Hulud: Here We Go Again", "Miasma: The Spreading Blight", or similar; repo contents are encoded secrets (`results.json`, base64 blobs). Audit `repo.create` with `visibility=public`, `git.push` of a single large file, and `workflows.*` events if the worm injected a workflow.

**Step 8 — spread**
- Our npm packages with several versions published in a few minutes, from a developer token rather than the release pipeline; `postinstall`/`preinstall` added in a patch release; new maintainers added (`npm owner add`).

## 6. Hunt queries
**Q1 — install-script execution chains (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(270d)
| where InitiatingProcessFileName in~ ("node.exe","node","npm.cmd","npm","pnpm","yarn","yarn.cmd","bun","bun.exe","python.exe","python","python3","pip","pip3","uv")
| where (FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","sh","bash","curl","wget","certutil.exe","bitsadmin.exe","mshta.exe"))
| where InitiatingProcessCommandLine has_any ("setup.js","setup.mjs","bw_setup.js","bw1.js","Math_Symbol.js","plain-crypto-js","postinstall","preinstall",".pth")
     or ProcessCommandLine has_any ("sfrclak","npm-cache.com","api-monitor.com","icp0.io","aquasecurtiy","checkmarx.zone","litellm.cloud","6202033","wt.exe","oven-sh/bun")
| project Timestamp, DeviceName, AccountName, InitiatingProcessParentFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, FolderPath
| order by Timestamp asc
```
How to read it: legitimate packages (node-gyp, esbuild, sharp) also run shells at install, so focus on rows with the named script files or IOC strings. A `node setup.js` that then starts `cmd`/`powershell` and a download is the Axios/Shai-Hulud pattern. Take the first hit's DeviceName and time as the exposure start for credential rotation.

**Q2 — Axios Windows artefacts: wt.exe, Run key, VBS in TEMP (KQL / Defender XDR)**
```kql
let files = DeviceFileEvents
| where Timestamp > ago(270d)
| where (FolderPath endswith @"\ProgramData\wt.exe") or (FileName in~ ("6202033.vbs","6202033.ps1","system.bat") and FolderPath has @"\Temp\")
| project Timestamp, DeviceName, Kind="file", Detail=strcat(FolderPath, " ", ActionType);
let reg = DeviceRegistryEvents
| where Timestamp > ago(270d)
| where RegistryKey has @"\CurrentVersion\Run" and RegistryValueName =~ "MicrosoftUpdate"
| project Timestamp, DeviceName, Kind="runkey", Detail=strcat(RegistryKey, " ", RegistryValueData);
let proc = DeviceProcessEvents
| where Timestamp > ago(270d)
| where FolderPath endswith @"\ProgramData\wt.exe" or (FileName =~ "wt.exe" and ProcessVersionInfoOriginalFileName =~ "PowerShell.EXE")
| project Timestamp, DeviceName, Kind="proc", Detail=ProcessCommandLine;
union files, reg, proc | order by Timestamp asc
```
How to read it: Windows Terminal is `wt.exe` but lives under `WindowsApps`, never `%PROGRAMDATA%`. A hit under ProgramData, especially with a `MicrosoftUpdate` Run value, is a high-confidence Axios compromise. The IOC list is from research 03 (Microsoft); check the Microsoft/GTIG posts for the full file list.

**Q3 — network IOC sweep (KQL / Defender XDR)**
```kql
let iocDomains = dynamic(["sfrclak.com","npm-cache.com","telemetry.api-monitor.com","scan.aquasecurtiy.org","checkmarx.zone","models.litellm.cloud"]);
DeviceNetworkEvents
| where Timestamp > ago(270d)
| where RemoteUrl has_any (iocDomains) or RemoteUrl endswith ".icp0.io" or RemoteIP == "142.11.206.73"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort
| order by Timestamp asc
```
How to read it: all rows are high priority. `InitiatingProcessFileName` of `node`, `bun`, `python` or `wt.exe` confirms package-borne execution. Also run the same domains against DNS and proxy logs for hosts without EDR.

**Q4 — `.pth` creation and Python spawning shells (KQL / Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(270d)
| where FileName endswith ".pth" and FolderPath has_any ("site-packages","dist-packages")
| where FileName endswith "-setup.pth" or InitiatingProcessFileName in~ ("pip","pip3","python","python3","python.exe","uv","uv.exe","pipx")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessCommandLine
| order by Timestamp desc
```
How to read it: most `.pth` files are benign (`distutils-precedence.pth`, `matplotlib`, editable installs). Baseline by SHA256 across the fleet and look for rare `.pth` files, any ending `-setup.pth`, and any created in the same session as a LiteLLM/Lightning/durabletask install. Extract the file from the host and read it for `exec(`, `base64`, `subprocess`. (The LiteLLM `.pth` file name is not given in the research; baseline by hash instead.)

**Q5 — new public repos and mass publishing (Sentinel, GitHub audit)**
```kql
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(270d)
| where action_s in ("repo.create","repo.access","git.push","personal_access_token.access_granted")
| where (action_s == "repo.create" and tostring(column_ifexists("visibility_s","")) == "public")
     or repo_s has_any ("Shai-Hulud","Miasma","Spreading-Blight","Here-We-Go-Again","TeamPCP")
| project TimeGenerated, actor_s, action_s, repo_s, actor_ip_s
```
How to read it: developers rarely create public repos with worm-style names. Any hit means the stolen GitHub token was used by the worm; scope that actor's other devices immediately. Also check each company-owned npm package for bursts of versions published in a few minutes.

**Q6 — Splunk: Sysmon install-script chains and IOC DNS**
```spl
(index=sysmon EventCode=1 (ParentImage="*\\node.exe" OR ParentImage="*\\npm.cmd" OR ParentImage="*\\python.exe")
   (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\wscript.exe" OR Image="*\\curl.exe")
   (CommandLine="*setup.js*" OR CommandLine="*setup.mjs*" OR CommandLine="*wt.exe*" OR CommandLine="*6202033*" OR CommandLine="*oven-sh/bun*"))
 OR (index=sysmon EventCode=22 (QueryName="*sfrclak*" OR QueryName="*npm-cache.com" OR QueryName="*api-monitor.com" OR QueryName="*.icp0.io" OR QueryName="*aquasecurtiy*" OR QueryName="*checkmarx.zone" OR QueryName="*litellm.cloud"))
| stats count min(_time) as first max(_time) as last values(Image) as procs values(QueryName) as dns values(CommandLine) as cmds by host, User
```
How to read it: each host/user row is a candidate for rotation and reimage. Sysmon 22 on Windows covers only hosts with Sysmon; on Linux build hosts use the proxy log.

**On-box check (Linux/macOS dev and CI hosts without EDR)**
```bash
find / -xdev \( -path '*/site-packages/*.pth' -o -path '*/dist-packages/*.pth' \) -newermt 2026-03-01 -print 2>/dev/null | xargs -r grep -lE 'exec\(|base64|subprocess|urllib' 
find / -xdev \( -name 'plain-crypto-js' -o -name 'bw_setup.js' -o -name 'bw1.js' -o -name 'Math_Symbol.js' \) -path '*node_modules*' 2>/dev/null
ls -la /Library/Caches/com.apple.act.mond /tmp/ld.py 2>/dev/null
```
How to read it: any `plain-crypto-js` directory or the named scripts confirms an install of a trojanised package. `.pth` files with `exec`/`base64` need manual review.

## 7. Checklist
**Scoping**
- [ ] List repositories and hosts that use npm/pip and where lockfiles live; confirm CI uses `npm ci`/`pip --require-hashes` or not.
- [ ] Confirm EDR coverage on developer laptops and build servers, and Sysmon/DNS/proxy logging on those that lack EDR.
- [ ] Confirm retention of `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` and proxy/DNS back to 2026-03-01.
- [ ] Obtain the current compromised-version lists (not only the headline versions) from StepSecurity, Socket, Aikido, Wiz, Red Hat RHSB-2026-006, PyPI incident report.

**Execution**
- [ ] Grep all lockfiles and artifact-proxy logs for the compromised package versions and `plain-crypto-js`.
- [ ] Run Q3 (network IOC sweep) first; it is the cheapest high-confidence check.
- [ ] Run Q1 and Q2 for install-script chains and Axios Windows artefacts.
- [ ] Run Q4 and the on-box check for suspicious `.pth` files; analyse every rare `.pth` hash.
- [ ] Look for `bun`/`bun.exe` downloads and executions on hosts that do not use Bun.
- [ ] Run Q5; review new public repos and package publish bursts for our npm/PyPI projects.
- [ ] For each exposed host list the credentials it held (npm tokens, GitHub PATs, cloud keys, SSH keys, `.env`) and check use from other IPs (CloudTrail, GitHub audit, npm audit).
- [ ] Check CI runners that installed bad versions during the exposure windows (Axios 2026-03-31 ~3 h window, LiteLLM 2026-03-24, Bitwarden 2026-04-22 ~90 min, TanStack 2026-05-11).
- [ ] Check developer machines for Contagious Interview-style coding-test repos (`npm install` from an unknown repo) as a separate vector.

**Close-out**
- [ ] Record per exposed host: package, version, install time, whether the payload executed, secrets present, rotation done.
- [ ] Hand IOCs and queries to detection engineering (section 10).
- [ ] Log the outcome: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `node` → `cmd`/`sh` during install | Known native build step (node-gyp, esbuild, sharp, husky) with package in an approved list | Script is `setup.js`/`setup.mjs`/`bw_setup.js`, or it downloads a binary, or the package is a recent patch release |
| Bun binary on host | Developer team that uses Bun, installed from `bun.sh` or a package manager | Bun appears in `%TEMP%` or `node_modules` and is run with a JS file by an install script |
| `.pth` file in site-packages | Common library or editable install seen across many hosts with a stable hash | Rare hash, name ends `-setup.pth`, contains `exec`/`base64`/`subprocess`, created at the same time as a LiteLLM/Lightning/durabletask install |
| `wt.exe` | In `WindowsApps` as signed Windows Terminal | In `%PROGRAMDATA%` or original file name PowerShell, with a Run key `MicrosoftUpdate` |
| New public repo | Open-source work approved by the owner with a normal name | Worm-style name, created seconds after an install, contains encoded blobs |
| npm package versions bursts | Planned monorepo release from the pipeline | Published from a developer token in minutes, with new install scripts |

## 9. If confirmed (first response)
- Isolate the host and preserve memory and the package cache (`node_modules`, `~/.npm/_cacache`, pip cache) before cleaning.
- Treat every secret the host could read as stolen: rotate npm/PyPI tokens, GitHub PATs and SSH keys, cloud access keys and sessions, `.env` values, container registry creds. Rotate in order of blast radius (cloud admin and publish tokens first).
- Revoke GitHub tokens and delete worm-created repos; review the user's other repos for injected workflows.
- Inspect packages we publish: unpublish malicious versions, publish clean ones, rotate trusted-publisher bindings.
- Reimage the host (the Axios chain persists via the Run key and a renamed PowerShell).
- Block IOC domains/IP at DNS, proxy and firewall; block the bad versions in the artifact proxy.
- Search the whole fleet for the same artefacts; notify downstream consumers if we publish packages.
- Hunt cloud logs for use of the stolen keys (Wiz saw cloud use within hours).

## 10. Detection engineering follow-up
- Analytic rule: Q3 IOC sweep on DNS/proxy/EDR network telemetry.
- Analytic rule: `node` or `python` parent spawning `curl`, `powershell` or downloading Bun during `npm install`/`pip install`.
- Analytic rule: Run key `MicrosoftUpdate` or `wt.exe` outside `WindowsApps`.
- Analytic rule: `.pth` creation by `pip` with rare hash or name ending `-setup.pth`.
- **Hardening:**
  - Route installs through an artifact proxy with a release-age cooldown (for example 3–7 days) and a block list; pin and commit lockfiles; use `npm ci` and `pip --require-hashes`.
  - Set `ignore-scripts=true` by default (`npm config set ignore-scripts true`) and allow-list packages that need scripts.
  - Keep secrets out of dev laptops (short-lived credentials, SSO to cloud, hardware-backed SSH); no long-lived npm tokens (use trusted publishing with environment protection).
  - Egress allow-listing from build hosts; block `*.icp0.io` unless needed.
  - Require phishing-resistant MFA for npm and GitHub; limit who can publish packages we own.
  - Maintain an SBOM and subscribe to registry advisories so exposure can be answered in minutes.

## 11. References
- https://thehackernews.com/2026/04/self-propagating-supply-chain-worm.html
- https://bleepingcomputer.com/news/security/massive-chaindrop-npm-supply-chain-attack-infects-hundreds-of-packages
- https://www.kaspersky.com/blog/critical-supply-chain-attack-trivy-litellm-checkmarx/55510/
- https://blog.pypi.org/posts/2026-04-02-incident-report-litellm-telnyx-supply-chain-attack/
- https://stepsecurity.io/blog/microsofts-durabletask-pypi-package-compromised-in-supply-chain-attack
- https://www.sonatype.com/blog/malicious-pytorch-lightning-packages-found-on-pypi
- https://tuxcare.com/?p=35098 (Hades; single secondary source)
- https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package/
- https://www.bleepingcomputer.com/news/security/axios-npm-hack-used-fake-teams-error-fix-to-hijack-maintainer-account/
- https://socket.dev/blog/bitwarden-cli-compromised
- https://www.paloaltonetworks.com/blog/cloud-security/bitwardencli-supply-chain-attack/
- https://snyk.io/blog/tanstack-npm-packages-compromised
- https://access.redhat.com/security/vulnerabilities/rhsb-2026-006
- https://microsoft.com/en-us/security/blog/2026/06/02/preinstall-persistence-inside-red-hat-npm-miasma-credential-stealing-campaign
- https://thehackernews.com/2026/06/miasma-supply-chain-attack-compromises.html
- https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild
