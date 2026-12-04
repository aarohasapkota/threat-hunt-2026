# H21 — macOS intrusions: Sapphire Sleet fake-Zoom chain, Axios npm payload and ClickFix stealers

| Field | Value |
|---|---|
| Hunt ID | H21 |
| Category | Endpoint (macOS) |
| Priority | **P2** |
| Intel basis | Sapphire Sleet macOS intrusion (Microsoft 2026-04-16, via The Register); Axios npm compromise 2026-03-31, attributed to Sapphire Sleet (Microsoft 2026-04-01); ClickFix with fake macOS utilities, curl loader via Terminal since Feb 2026 (Microsoft 2026-05-06); MacSync in-memory AppleScript, Atomic, SHub (THN 2026-03-16); ClickLock Stealer (Oct 2026); MacSync layered chain with Swift stealer and Objective-C backdoor (Kaspersky Sep 2026). Refs: `research/03 §2.3, §3`, `research/05 §4.5` |
| Intel confidence | High for Sapphire Sleet and Axios (vendor page via secondary read); Medium for MacSync/Atomic/SHub; Low for ClickLock and the Kaspersky chain (single-source, date unverified) |
| Preconditions | We have managed or unmanaged Macs (developers, executives, crypto/finance staff, recruiters). Telemetry from Defender for Endpoint on macOS, Jamf Protect, or another Endpoint Security (ES) client. Skip if no Macs exist; if Macs exist but have no EDR, the hunt is mostly a data-gap finding. |
| Time window | 2026-02-01 → today (ClickFix curl loaders since Feb 2026; Axios compromise 2026-03-31) |

## 1. Hypothesis
A macOS user (developer, executive, finance or crypto-adjacent staff) has run attacker-supplied code, either by opening a fake Zoom "SDK Update" AppleScript, by pasting a ClickFix command into Terminal, or by installing a poisoned npm package (Axios 1.14.1 / 0.30.4). The code staged AppleScript with `curl`, harvested the login password with a fake dialog, read the Keychain, browser and wallet data, installed a LaunchAgent or backdoor, and sent data out over HTTPS or the Telegram Bot API. This is visible as `Terminal`, `Script Editor` or `node` spawning `curl`, `osascript`, `sh` and `security`, followed by unsigned binaries in `/Library/Caches` or `~/Library`, new LaunchAgent plists and outbound traffic to `api.telegram.org` from a non-Telegram process.

## 2. Threat intel summary
- **Sapphire Sleet (DPRK), Microsoft 2026-04-16:** fake Zoom support meeting leads to `Zoom SDK Update.scpt`, padded with thousands of blank lines so the code is hidden in Script Editor. It runs `softwareupdate` with an invalid parameter (a decoy that triggers a plausible error), then a cascade of `curl` calls fetching AppleScript stages, each with a distinct user-agent.
- **Credential theft:** an `osascript` credential stealer, and a fake password dialog from `systemupdate.app`. Payloads: `com.apple.cli` (Mach-O) and the `icloudz` backdoor, which loads code in memory with `NSCreateObjectFileImageFromMemory`.
- **Exfil and targets:** Telegram Bot API for exfiltration. Steals crypto wallets, Keychain, Notes and Telegram data.
- **Axios npm compromise (2026-03-31):** versions 1.14.1 and 0.30.4 pulled in `plain-crypto-js@4.2.1`, whose `postinstall` ran `node setup.js`. C2 `sfrclak[.]com:8000` (142.11.206[.]73). macOS payload path `/Library/Caches/com.apple.act.mond`. Windows and Linux variants exist; POST ids `packages.npm.org/product0|1|2`.
- **ClickFix on macOS:** Microsoft (2026-05-06) reports fake macOS utility lures where the victim pastes a `curl` loader into Terminal, delivering infostealers, seen since Feb 2026. THN (2026-03-16) names MacSync (Feb 2026 variant, runs AppleScript in memory), Atomic and SHub. ClickLock Stealer (Oct 2026) is also macOS [S]. Kaspersky (Sep 2026, date unverified) describes MacSync as a Swift stealer plus Objective-C backdoor.
- **Related, not the same hunt:** the DPRK Contagious Interview recruiter lure (coding test repo) is a separate supply-chain topic; here we only catch its macOS end state.
- Chrome hardening against ClickFix was reported late 2026 but is unverified and does not affect Terminal pastes.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1566.002 Spearphishing Link / T1566.003 via Service | Fake Zoom meeting invite or recruiter message pushes a "SDK update" file; or a compromised or lookalike site shows a ClickFix "fix" |
| 2 | Execution | T1204.004 Malicious Copy and Paste | User pastes `curl ... \| sh` or `base64 -d \| sh` into Terminal |
| 3 | Execution | T1204.002 Malicious File, T1059.002 AppleScript | User opens `Zoom SDK Update.scpt` in Script Editor and runs it |
| 4 | Execution | T1195.002 Compromise Software Supply Chain, T1059.007 JavaScript | Developer runs `npm install` pulling Axios 1.14.1 / 0.30.4; `postinstall` runs `node setup.js` |
| 5 | Credential Access | T1056.002 GUI Input Capture | `osascript` or `systemupdate.app` shows a fake "System Update needs your password" dialog |
| 6 | Credential Access | T1555.001 Keychain | `security find-generic-password`, `dump-keychain`, copy of `login.keychain-db`; browser and wallet stores read |
| 7 | Persistence | T1543.001 Launch Agent | Plist in `~/Library/LaunchAgents` or `/Library/LaunchAgents` pointing at a binary in `/Library/Caches`, `/Users/Shared` or `~/Library` |
| 8 | Defense Evasion | T1036.005 Match Legitimate Name, T1620 Reflective Code Loading | Names such as `com.apple.cli`, `com.apple.act.mond`, `systemupdate.app`, `icloudz`; in-memory Mach-O loading |
| 9 | Defense Evasion | T1553.001 Gatekeeper Bypass | Strip `com.apple.quarantine` with `xattr -d` / `xattr -c`; `curl`-downloaded files skip quarantine |
| 10 | Collection | T1005 Data from Local System | Wallet extensions, Notes DB, Telegram data, `~/.ssh`, cloud CLI credentials |
| 11 | Exfiltration | T1567.002 Exfil to Web Service / T1071.001 Web Protocols | POST to `api.telegram.org/bot<token>/sendDocument` or to the C2 over HTTPS |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| Defender for Endpoint on macOS | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents` | 2–11 |
| Jamf Protect / Endpoint Security client | ES events (`exec`, `file_write`, `xattr`, `launch_item_add`, `authentication`) via SIEM index | 2–9 |
| macOS unified log | `log show` / `log collect`, process `sudo`, `authorizationhost`, `SecurityAgent`, `osascript` | 5, 6 |
| Proxy / DNS | Web proxy, DNS logs | 2, 11 |
| Package registries | `DeviceFileEvents` on `package-lock.json`, npm cache; internal registry logs | 4 |
| MDM inventory | Jamf / Intune device list (OS, EDR sensor health) | scoping |

## 5. What to look for (detailed)
**Step 3 — Sapphire Sleet script chain**
- Parent `Script Editor` (`/System/Applications/Utilities/Script Editor.app`) or `osascript`, with the opened file named like `Zoom SDK Update.scpt` or any `.scpt` downloaded from a browser or chat app (`~/Downloads`).
- `softwareupdate` run with an invalid or odd flag (not `-l`, `-i`, `-a`, `--list`, `--install`) and not by an admin or MDM agent. Real use is rare on user-driven shells.
- A burst of `curl` processes from `osascript` or `sh` parents. Each uses a different `-A` user-agent or `User-Agent:` header string, and output is piped to `osascript` (`curl ... | osascript`) or saved to `/tmp` and run. Count of distinct user-agents per host within 10 min is the signal.
- Child `osascript -e 'display dialog ... with hidden answer'` or `display dialog "...password..."`, and `dscl . authonly <user> <password>` (credential validation).
- `systemupdate.app` anywhere outside `/System` or `/Library/Apple`, e.g. under `/tmp`, `~/Library`, `/Users/Shared`. Binary names `com.apple.cli` and `icloudz` that are not signed by Apple (`codesign -dv` shows no Apple team or ad-hoc).

**Step 2 — ClickFix in Terminal**
- Parent chain `Terminal` / `iTerm2` → `zsh` / `bash` → `curl` → `sh` / `bash` / `osascript`. Command-line substrings: `curl -s`, `curl -fsSL`, `| sh`, `| bash`, `| zsh`, `base64 -D | `, `-o /tmp/`, `xattr -c`, `chmod +x`.
- URL shape: raw IP, new `.xyz/.top/.cfd` domains, `pastebin`-style or Cloudflare Pages / Google Sites / ChatGPT-share pages as the lure host (research/03 §3). Right before the command, a browser tab showed a fake "macOS utility" or captcha page.
- MacSync/Atomic/SHub behaviour: AppleScript passed on stdin or via `osascript -e` with `do shell script ... with administrator privileges`, collection into a temp dir, `ditto -c -k` or `zip` of the temp dir, then `curl -X POST -F file=@...` to a C2.
- Terminal commands that ask for a password then call `sudo -S` with the password echoed in.

**Step 4 — Axios npm payload**
- `node` executing `setup.js` under a `node_modules/plain-crypto-js/` directory. Lockfile or `npm ls` showing `axios@1.14.1`, `axios@0.30.4` or `plain-crypto-js@4.2.1`.
- Network to `sfrclak[.]com` port 8000 or 142.11.206[.]73; POST bodies to paths ending `/product0`, `/product1`, `/product2`.
- File `/Library/Caches/com.apple.act.mond` created by `node` or `sh`, then executed. Legitimate Apple files do not have this name.
- Note OpenAI reported an Axios-related exposure in its macOS signing process in Apr 2026 (research/04), so build/CI Macs count.

**Steps 5–6 — password prompt and Keychain**
- `SecurityAgent` / `authorizationhost` not involved while `osascript` shows a dialog: a fake prompt is drawn by `osascript` or the dropped app, not by the system.
- `security` CLI subcommands: `find-generic-password -ga "Chrome"`, `find-generic-password -s`, `dump-keychain`, `unlock-keychain -p`, `export`. Spawned by `osascript`, `sh`, `node` or an unsigned binary.
- File reads of `~/Library/Keychains/login.keychain-db`, `~/Library/Application Support/Google/Chrome/*/Login Data`, `Cookies`, `~/Library/Group Containers/group.com.apple.notes/`, `~/Library/Application Support/Telegram Desktop/tdata`, wallet extension IDs under `Local Extension Settings`, `~/.ssh`, `~/.aws`.

**Step 7 — persistence**
- New `.plist` under `~/Library/LaunchAgents`, `/Library/LaunchAgents` or `/Library/LaunchDaemons` with `ProgramArguments` pointing to `/Library/Caches/`, `/Users/Shared/`, `/tmp/`, or `~/Library/` hidden dot-folders; `RunAtLoad=true` and `KeepAlive`. Labels imitating Apple (`com.apple.*`) but not from Apple-signed software. ES `launch_item_add` / BTM events and the Background Task Management notification are the best source.
- `launchctl load`, `launchctl bootstrap`, `launchctl submit` from non-installer parents.

**Step 11 — exfil and C2**
- Connection to `api.telegram.org` by `curl`, `osascript`, an unsigned Mach-O or `node`, on a host where Telegram is not approved. Path `/bot<digits>:<token>/sendMessage` or `/sendDocument`.
- Upload of archives (`.zip`) from `/tmp` or `~/Library/Caches` immediately after Keychain access.
- Many distinct `User-Agent` values from `curl` on one host (stage cascade).

## 6. Hunt queries
**Q1 — Terminal / Script Editor spawning curl piped to a shell or osascript (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(120d)
| where OSPlatform =~ "macOS"
| where InitiatingProcessFileName in~ ("Terminal","iTerm2","Script Editor","osascript","zsh","bash","sh")
| where ProcessCommandLine has_any ("curl ","wget ")
| where ProcessCommandLine matches regex @"\|\s*(sh|bash|zsh|osascript)\b" 
     or ProcessCommandLine has_any ("base64 -D","base64 -d","xattr -c","xattr -d","chmod +x /tmp","-o /tmp/")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc
```
How to read it: one row is one pasted-command style execution. Expected benign noise is Homebrew, `nvm`, `rustup` installers run by developers. Escalate when the URL is a raw IP or new domain, the same host also shows Q3 or Q4 hits, or the user is not a developer.

**Q2 — curl cascade with many distinct user-agents (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(120d) and OSPlatform =~ "macOS"
| where FileName =~ "curl"
| extend UA = coalesce(extract(@"-A\s+['""]?([^'""]+)", 1, ProcessCommandLine),
                       extract(@"--user-agent\s+['""]?([^'""]+)", 1, ProcessCommandLine),
                       extract(@"User-Agent:\s*([^'""]+)", 1, ProcessCommandLine))
| where isnotempty(UA)
| summarize Curls=count(), DistinctUA=dcount(UA), UAs=make_set(UA, 10), Parents=make_set(InitiatingProcessFileName, 5)
    by DeviceName, AccountName, bin(Timestamp, 10m)
| where Curls >= 4 and DistinctUA >= 3
```
How to read it: three or more distinct user-agents from `curl` in ten minutes on one Mac matches the Sapphire Sleet staging cascade. Developers using one custom agent will show `DistinctUA = 1`. Pivot to the parent (`osascript`, `Script Editor`) and the file written to `/tmp`.

**Q3 — Script Editor / osascript chain, credential prompts and Keychain access (KQL / Defender XDR)**
```kql
let scriptChain = DeviceProcessEvents
| where Timestamp > ago(120d) and OSPlatform =~ "macOS"
| where (FileName =~ "osascript" and ProcessCommandLine has_any ("display dialog","hidden answer","do shell script","administrator privileges","password"))
   or (FileName =~ "softwareupdate" and InitiatingProcessFileName !in~ ("jamf","jamfAgent","mdmclient","Self Service"))
   or (FileName =~ "dscl" and ProcessCommandLine has "authonly")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine;
let keychain = DeviceProcessEvents
| where Timestamp > ago(120d) and OSPlatform =~ "macOS" and FileName =~ "security"
| where ProcessCommandLine has_any ("find-generic-password","find-internet-password","dump-keychain","unlock-keychain","export")
| where InitiatingProcessFileName !in~ ("Terminal","iTerm2") or InitiatingProcessCommandLine has_any ("curl","osascript","node")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine;
union scriptChain, keychain
| order by DeviceName asc, Timestamp asc
```
How to read it: group by device. A prompt (`display dialog ... hidden answer`) followed by `dscl . authonly` and then `security` calls within minutes is the credential-theft sequence. A lone `softwareupdate` from MDM is benign.

**Q4 — Axios payload, `/Library/Caches` binaries and unsigned `com.apple.*` names (KQL / Defender XDR)**
```kql
let files = DeviceFileEvents
| where Timestamp > ago(120d) and OSPlatform =~ "macOS"
| where FolderPath has_any ("/Library/Caches/com.apple.act.mond","/systemupdate.app","/icloudz")
   or FileName in~ ("com.apple.act.mond","com.apple.cli","icloudz","systemupdate")
   or (FileName endswith ".scpt" and FolderPath has_any ("/Downloads/","/tmp/") and FileName has "Zoom")
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine;
let npm = DeviceProcessEvents
| where Timestamp > ago(120d)
| where (FileName =~ "node" and ProcessCommandLine has "setup.js" and FolderPath has "plain-crypto-js" or InitiatingProcessCommandLine has "plain-crypto-js")
   or ProcessCommandLine has_any ("axios@1.14.1","axios@0.30.4","plain-crypto-js@4.2.1")
| project Timestamp, DeviceName, ActionType="npm", FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine=ProcessCommandLine;
let net = DeviceNetworkEvents
| where Timestamp > ago(120d)
| where RemoteUrl has "sfrclak" or RemoteIP == "142.11.206.73"
| project Timestamp, DeviceName, ActionType="net", FolderPath=RemoteUrl, FileName=InitiatingProcessFileName, SHA256="", InitiatingProcessFileName, InitiatingProcessCommandLine;
union files, npm, net
| order by Timestamp desc
```
How to read it: any hit on the Apple-lookalike names outside Apple-signed paths, or the `sfrclak` C2, is a confirmed lead. Hash the binary and check `codesign` status. Check developer machines and CI Macs for the lockfile versions even if there is no network hit.

**Q5 — Telegram Bot API from non-Telegram processes and new LaunchAgents (KQL / Defender XDR)**
```kql
let tg = DeviceNetworkEvents
| where Timestamp > ago(120d)
| where RemoteUrl has "api.telegram.org"
| where InitiatingProcessFileName !in~ ("Telegram","Telegram Desktop","Telegram Lite")
| project Timestamp, DeviceName, Kind="telegram", Detail=RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine;
let la = DeviceFileEvents
| where Timestamp > ago(120d) and ActionType in ("FileCreated","FileModified")
| where FolderPath has_any ("/LaunchAgents/","/LaunchDaemons/") and FileName endswith ".plist"
| where InitiatingProcessFileName !in~ ("installer","jamf","Installer","mdmclient","brew","Homebrew","pkgutil")
| project Timestamp, DeviceName, Kind="launchitem", Detail=strcat(FolderPath,"/",FileName), InitiatingProcessFileName, InitiatingProcessCommandLine;
union tg, la | order by DeviceName asc, Timestamp asc
```
How to read it: bot-token POSTs from `curl`, `osascript` or an unsigned binary are exfil. Join to a plist created within the previous hour by the same device. Vendor-installed agents (Google Updater, Zoom, Slack) are benign and should be added to an allow-list after one review.

**Q6 — Splunk (Jamf Protect / ES events)**
```spl
index=macos (sourcetype="jamf:protect" OR sourcetype="macos:es") earliest=-120d
  (event.type="exec" OR event.type="file_write" OR event.type="launch_item_add")
| eval cmd=coalesce('process.commandline','process.args')
| where like(cmd,"%curl %|%sh%") OR like(cmd,"%osascript%display dialog%") OR like(cmd,"%security%find-generic-password%")
   OR like('target.path',"%/Library/Caches/com.apple.act.mond%") OR like('target.path',"%/LaunchAgents/%")
| stats earliest(_time) as first latest(_time) as last values(cmd) as cmds values('process.parent.name') as parents count by host user
| sort first
```
How to read it: field names depend on your Jamf Protect / ES forwarder; map them first. Hosts with both a `curl`/`osascript` row and a LaunchAgent row are the shortlist. Where only unified logs exist, run `log show --predicate 'process == "osascript" OR process == "security"' --last 30d` on suspect Macs (retention is short, so collect early).

## 7. Checklist
**Scoping**
- [ ] List all Macs from MDM and confirm which have Defender for Endpoint or Jamf Protect healthy and reporting. Record unmanaged and sensor-less Macs as a data gap.
- [ ] Identify high-risk users: developers, crypto or finance staff, executives, recruiters, anyone who takes outside "interview" or "Zoom support" calls.
- [ ] Confirm telemetry retention covers back to 2026-02-01 for `DeviceProcessEvents` and `DeviceNetworkEvents` on macOS.
- [ ] Confirm whether any internal registry or lockfile inventory can show use of axios 1.14.1 / 0.30.4.

**Execution**
- [ ] Run Q1 and review each hit's URL, parent and user; sort by non-developer users first.
- [ ] Run Q2 and review every host with 3+ distinct user-agents in 10 minutes.
- [ ] Run Q3; for each host with a dialog prompt, check for `security` or `dscl authonly` follow-ups.
- [ ] Run Q4; search all repos' lockfiles and CI logs for `axios` 1.14.1 / 0.30.4 and `plain-crypto-js`.
- [ ] Block-check (proxy/DNS) for `sfrclak[.]com` and 142.11.206[.]73 across all platforms, not only Macs.
- [ ] Run Q5 and review every non-Telegram process reaching `api.telegram.org`, and every new LaunchAgent plist not written by an installer.
- [ ] Run Q6 on the Jamf/ES index where it exists.
- [ ] Search email and chat for `.scpt` attachments and for "Zoom SDK update" or "Zoom support meeting" lures sent to users.
- [ ] On every suspect Mac, collect `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/Caches`, `/Users/Shared`, `~/Library/Application Support` (new dirs), and `log collect`.
- [ ] If a Mac is a hit, treat all Keychain items, browser sessions, SSH keys and cloud keys on it as exposed; list them.

**Close-out**
- [ ] Record: Macs reviewed, sensor coverage, hits, users affected, credentials potentially exposed.
- [ ] Hand IOC names, paths and user-agent patterns to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Terminal `curl \| sh` | Developer installing Homebrew, rustup, nvm from known vendor domains | Raw IP or new domain, base64 payload, `xattr -c`, followed by `osascript` or `security` |
| `softwareupdate` run | Launched by Jamf, MDM or an admin with valid flags | Invalid parameter, parent is `osascript` / Script Editor / a `.scpt` |
| `osascript display dialog` | Admin or MDM script with a known label | Mentions password or "System Update", hidden answer, followed by `dscl authonly` or `security` |
| LaunchAgent plist | Created by a signed installer (Zoom, Slack, Google) with a vendor path | Path in `/Library/Caches`, `/tmp`, `/Users/Shared`; `com.apple.*` label on an unsigned binary |
| `api.telegram.org` traffic | Telegram app used under policy | `curl`/`osascript`/unsigned Mach-O sending archives or files |
| `node` run of `setup.js` | Project with its own setup script and normal registry hosts | Under `plain-crypto-js`, or followed by a file in `/Library/Caches/com.apple.act.mond` |

## 9. If confirmed (first response)
- Isolate the Mac with the EDR, but keep it powered on to preserve memory and `/tmp` content; collect a triage image before wiping.
- Treat as full credential exposure: reset the user's SSO password, revoke sessions and tokens, rotate SSH keys, cloud keys, API keys, GitHub and npm tokens, and rebuild the Keychain on a clean device.
- If crypto wallets or company treasury keys were on the host, move funds and rotate seeds first.
- For Axios: pin or remove `axios` 1.14.1 / 0.30.4 and `plain-crypto-js`, purge npm caches, rotate secrets present in the build environment, and check CI runners and signing keys.
- Remove LaunchAgents and the dropped binaries only after collection; reimage the device.
- Block `sfrclak[.]com`, 142.11.206[.]73 and the observed lure domains; block `api.telegram.org` for managed Macs if not needed.
- Search other Macs for the same file names, hashes and user-agents.

## 10. Detection engineering follow-up
- Analytic rule: Q2 (curl cascade, 3+ distinct user-agents in 10 min) and Q3 (dialog prompt followed by Keychain access).
- Analytic rule: any file or plist named `com.apple.act.mond`, `com.apple.cli`, `icloudz`, `systemupdate.app` outside Apple-signed paths.
- Analytic rule: non-Telegram process connecting to `api.telegram.org`.
- **Hardening:**
  - Deploy EDR and Jamf Protect to every Mac; alert on sensor health.
  - Restrict Terminal paste of piped commands through user training that names the ClickFix pattern; block `.scpt` and `.command` files at the mail and web gateway.
  - Use MDM to enforce Gatekeeper, notarisation checks and Background Task Management alerts for new login items.
  - Restrict npm installs with a registry proxy, `--ignore-scripts` in CI, lockfile pinning and a minimum package age rule.
  - Store credentials in hardware-backed or SSO-managed vaults, not browser stores; FIDO2 for SSO so stolen passwords alone do not pass.

## 11. References
- https://www.theregister.com/2026/04/16/north_korea_social_engineering_macos/
- https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios
- https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package/
- https://www.bleepingcomputer.com/news/security/axios-npm-hack-used-fake-teams-error-fix-to-hijack-maintainer-account/
- https://microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers
- https://thehackernews.com/2026/03/clickfix-campaigns-spread-macsync-macos.html
