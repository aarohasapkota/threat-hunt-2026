# H37 — DPRK remote IT workers and Contagious Interview developer lures

| Field | Value |
|---|---|
| Hunt ID | H37 |
| Category | Insider |
| Priority | **P2** |
| Intel basis | DPRK IT-worker incidents 2026: Australian healthcare firm (Feb), PiKVM + Guermok USB capture card at a financial firm, face-swap hire flagged after 13 days (Aug), Jasper Sleet abuse of Workday Recruiting and payroll changes, joint government alert late Jul 2026, sentencings Feb-May 2026 (`research/04 §4, §5`). Contagious Interview / Famous Chollima: joint advisory 2026-09-18 (ic3.gov CSA/2026/260918), 30,000+ devices, 100+ countries (`research/03 §2.3`). Axios npm compromise by UNC1069/Sapphire Sleet 2026-03-31 (`research/03 §2.3`, `research/04 §2`). |
| Intel confidence | Medium (Huntress/THN secondary for IT workers; joint advisory read via THN [V]; `.git/hooks` concealment and 197 npm packages unverified [U]) |
| Preconditions | We hire remote contractors or employees without in-person verification, OR we have developers who interview for or are approached with coding tests, OR we run an HRIS (Workday) with direct-deposit self-service. Developers using Node, Python or Go on corporate laptops. |
| Time window | 12 months for HR/identity patterns (workers can be embedded for months); 90 days for endpoint/network behavior |

## 1. Hypothesis
Either (a) one or more of our remote contractors or employees is a DPRK IT worker working through a proxy identity, with a laptop in the US or elsewhere used as a front, remote-controlled via PiKVM, AnyDesk or a similar remote tool, VPN exits (Astrill, Mullvad, IPRoyal) and shared infrastructure; or (b) a developer in our organization has run a "coding test" repository from a fake recruiter (Contagious Interview) and now runs BeaverTail/InvisibleFerret-family malware. These show as impossible or shared-IP sign-ins, odd hours around midnight UTC, remote-control tools and capture devices, payroll changes, and Node/Python/Go processes spawned from unfamiliar "assessment" repositories.

## 2. Threat intel summary
- **IT-worker hardware tradecraft:** Huntress (early to mid 2026) found a PiKVM plus a Guermok USB capture card used as a webcam source at a financial firm; the worker's real location is remote and the laptop is controlled via KVM-over-IP (`research/04 §4`).
- **Detection by oddities:** an Australian healthcare firm (Feb 2026) identified 3 staff as DPRK workers via VPN/proxy use, forged IDs and near-identical passports; an Aug 2026 sales/marketing hire used a stolen identity with face swap and was flagged 13 days after starting (Huntress).
- **Hunt indicators in research (`research/04 §5`):** PiKVM and capture-card device installs; travel-router subnets; Astrill/IPRoyal egress; shared-ID anomalies; unusual hours centered on midnight UTC; AnyDesk or P2P transfer (Toffeeshare, VDO.Ninja); lookalike personal emails; payroll or direct-deposit changes.
- **Jasper Sleet (Microsoft):** abuse of Workday Recruiting endpoints and payroll changes (`research/04 §4`) [S]. A joint alert by about a dozen governments appeared late Jul 2026; sentencings Feb-May 2026 (Wang and Wang 108 and 92 months, 100+ companies; Knoot and Prince 18 months, about 70 companies) [S].
- **Laptop farms and proxy hiring:** 35/65 split, Astrill/Mullvad VPN exits; shared IPs among contractors (`research/03 §2.3`).
- **Contagious Interview (joint advisory 2026-09-18) [V via THN]:** 30,000+ devices, 7,000+ wallets, at least $10.71M stolen. Families: BeaverTail, InvisibleFerret, FlexibleFerret, GolangGhost, PylangGhost, OtterCookie, OtterCandy, RATatouille, StoatWaffle. Lure: LinkedIn/Discord recruiter then a coding test. Also 197 malicious npm packages (OtterCookie) per a secondary summary [U] and `.git/hooks` concealment [U, wiki].
- **Related DPRK dev-targeting:** Axios npm 1.14.1/0.30.4 added `plain-crypto-js@4.2.1` with postinstall `node setup.js`; C2 `sfrclak[.]com:8000` (142.11.206[.]73); Windows `%TEMP%\6202033.vbs/.ps1`, `%PROGRAMDATA%\wt.exe`, Run key `MicrosoftUpdate`; macOS `/Library/Caches/com.apple.act.mond`; Linux `/tmp/ld.py`. Sapphire Sleet macOS chain (fake Zoom, `Zoom SDK Update.scpt`, `systemupdate.app`, `icloudz`). Attribution for Axios differs: Microsoft says Sapphire Sleet, Google GTIG says UNC1069.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Resource Development | T1585.001 Social Media Accounts / T1656 Impersonation | Fake or stolen identity, fake LinkedIn profile, lookalike personal email, deepfake/face swap in video interviews |
| 2 | Initial Access | T1566.003 Spearphishing via Service | (Contagious Interview) recruiter on LinkedIn/Discord sends developer a repo for a coding test |
| 3 | Initial Access | T1078 Valid Accounts | (IT worker) hired and issued corporate laptop, SSO account, VPN and repo access |
| 4 | Execution | T1204.002 Malicious File / T1059.007 JavaScript | Developer runs `npm install`/`node` on the test repo; BeaverTail runs under Node; Python (InvisibleFerret) or Go (GolangGhost) payloads follow |
| 5 | Defense Evasion | T1090 Proxy / T1133 External Remote Services | Connect through Astrill/Mullvad/IPRoyal, residential proxies and travel routers; laptop reachable from abroad |
| 6 | Command and Control | T1219 Remote Access Software | AnyDesk, PiKVM (KVM-over-IP), Chrome Remote Desktop, P2P tools (Toffeeshare, VDO.Ninja) to drive the laptop |
| 7 | Credential Access | T1555.003 Credentials from Web Browsers | OtterCookie/BeaverTail steals browser credentials and wallets; keychain on macOS |
| 8 | Collection | T1213.003 Code Repositories | Clone private repos, read internal wikis and secrets |
| 9 | Exfiltration | T1567 Exfiltration Over Web Service | Upload to cloud storage, GitHub or personal accounts; send to C2 |
| 10 | Impact | T1657 Financial Theft | Payroll sent to DPRK-controlled accounts via direct-deposit change; wallet theft; extortion after dismissal |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Entra sign-in logs | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 3, 5 |
| VPN / ZTNA logs | `CommonSecurityLog`, vendor VPN logs | 3, 5 |
| Endpoint process and network | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents` | 4, 6-9 |
| Device inventory / USB / PnP | `DeviceEvents` (`PnpDeviceConnected`), `DeviceInfo` | 6 |
| HRIS audit | Workday audit (bank account change, "Change My Account"), HR system logs | 10 |
| HR and recruiting records | ATS, I-9/ID verification results, start dates | 1, 3 |
| Proxy / DNS | web proxy, `DeviceNetworkEvents` | 5, 9 |
| Source control | GitHub audit log (clone, fork, token, SSH key add) | 8 |
| Email | `EmailEvents`, `UrlClickEvents` | 2 |

## 5. What to look for (detailed)
**Step 1/3 — identity and hiring anomalies (HR + identity)**
- Contractors or hires whose ID documents, photo or voice are inconsistent; refuses camera-on or has video artifacts (face swap); interviews conducted with a different person than the one who shows up for onboarding.
- Shipping address for laptop differs from the claimed location (a "laptop farm" address shared with other workers). Check the same residential address across multiple hires or contractors.
- Same phone, email pattern or bank account shared by multiple workers; lookalike personal emails (name variants with extra digits, `gmail.com` with dots).
- Work hours: activity centered on midnight UTC regardless of claimed time zone; no weekend/holiday pattern matching the claimed country.

**Step 5 — network egress**
- `SigninLogs` `IPAddress` mapping to VPN/proxy ASNs: Astrill, Mullvad, IPRoyal (residential proxy), plus consumer VPNs; `NetworkLocationDetails`, `RiskEventTypes` `anonymizedIPAddress`. Same IP used by multiple distinct users (shared IPs among contractors), especially contractors who claim different countries.
- Sign-in IP geolocation differing from the user's claimed address; time to travel impossible (`impossibleTravel` risk).
- Source IPs that are travel routers or small residential ranges and the same IP appears across multiple accounts. Many worker laptops show the same MAC OUI or same local subnet, if you collect DHCP / NAC data.
- VPN client logs showing Astrill (`astrill`), Mullvad (`mullvad`, `wg` tunnel) installed on corporate laptop: check `DeviceProcessEvents` for `Astrill*.exe`, `mullvad-daemon.exe`, `mullvad-vpn.exe`.

**Step 6 — remote control and capture devices**
- `DeviceEvents` `ActionType == "PnpDeviceConnected"`: USB video-class devices (`USB\Class_0E`, "USB Video", "MacroSilicon"/"Generic USB Video" capture cards) where the laptop has no physical camera use; vendor strings "Guermok" or "HDMI capture". A capture card appearing as the webcam on a work laptop is a strong indicator.
- PiKVM: laptop connected to a KVM that presents HID keyboard/mouse (USB HID composite "PiKVM", "Raspberry Pi"); Sysmon 1/`DeviceProcessEvents` of the browser connecting to a local IP on 443 / `pikvm.local`.
- Remote tools: `AnyDesk.exe`, `ChromeRemoteDesktopHost.exe`, `TeamViewer.exe`, `rustdesk.exe`, `ScreenConnect.ClientService.exe`, `parsecd.exe`; network to P2P/WebRTC services such as `toffeeshare.com`, `vdo.ninja` (from `research/04 §5`).
- Sessions of remote tools at night (UTC midnight) or from unusual parent contexts; remote tool installed by the user without IT ticket.

**Step 10 — HR/payroll**
- Workday audit: `Change Bank Account` / `Manage Payment Elections` for new hires within the first 30 days; changes of address followed by bank change; Workday Recruiting endpoint abuse (candidate record edits from anonymous IPs; requisition changes) [S]. Direct-deposit to prepaid card, neobank or crypto-card providers. Several workers paid to the same account.

**Step 2/4 — Contagious Interview on developer endpoints**
- Process trees: `code.exe`/`explorer.exe`/`cmd.exe`/`bash` → `git.exe clone` of a repo from an unfamiliar GitHub/GitLab/Bitbucket or `*.vercel.app`/`*.netlify.app` host, followed within minutes by `npm.cmd install`/`npm start`/`node.exe server.js` or `python.exe`/`python3 -m pip install` and Go (`go run`, `go build` then a compiled `*.exe`).
- `node.exe` spawning `cmd.exe /c`, `powershell.exe`, `curl.exe`, `python.exe` or `wscript`; `node.exe` making outbound connections to non-registry IP:port (BeaverTail C2 typically HTTP on non-standard ports) [HUNT-STD].
- Python launched from `%USERPROFILE%\.npl`, `%LOCALAPPDATA%` or hidden dot-directories in the home folder (InvisibleFerret stages); `pythonw.exe` with scripts in user dirs [HUNT-STD].
- Repos named like "assessment", "coding-test", "task", "challenge", "technical-test" in `Downloads`, `Documents` or `Desktop`; `package.json` with `scripts` containing `preinstall`, `postinstall`, `prepare`, or `node -e`, `eval(`, `Buffer.from(...base64`; `.env` with obfuscated URLs.
- `.git/hooks` concealment (unverified [U]): non-sample hook files (`pre-commit`, `post-checkout`, `post-merge`) in freshly cloned repos that execute node/python/curl; check `DeviceFileEvents` for writes to `\.git\hooks\` without the `.sample` suffix.
- Browser credential stores read by non-browser processes (`Login Data`, `Local State`, `Cookies`, `Web Data`, `Local Extension Settings` for wallet extensions MetaMask `nkbihfbeogaeaoehlefnkodbefgpgknn`); macOS Keychain access via `security` command.
- Exfil: `node.exe`/`python.exe` POST of ZIP or base64 blobs; Telegram Bot API (`api.telegram.org`) from Node/Python.
- Axios IOCs (cross-check if developers had Axios 1.14.1 / 0.30.4): `plain-crypto-js` in lock files, `sfrclak[.]com`, 142.11.206[.]73, `%PROGRAMDATA%\wt.exe`, Run key `MicrosoftUpdate`, `%TEMP%\6202033.vbs`.

## 6. Hunt queries
**Q1 — Shared source IP across multiple users, VPN/proxy ASNs (Sentinel)**
```kql
SigninLogs
| where TimeGenerated > ago(90d) and ResultType == 0
| where UserType == "Guest" or UserPrincipalName in (ContractorList) // replace: _GetWatchlist('Contractors') | project SearchKey
| extend ASN = tostring(AutonomousSystemNumber), Country = tostring(LocationDetails.countryOrRegion)
| summarize Users=dcount(UserPrincipalName), UserList=make_set(UserPrincipalName, 10), Countries=make_set(Country, 5), Signins=count()
            by IPAddress, ASN
| where Users >= 2
| order by Users desc
```
How to read it: IPs used by two or more contractors who should be in different places. Corporate NAT and co-working spaces are benign; residential or VPN IPs shared by different people claiming different countries are a strong signal. Enrich with ASN names (Astrill, Mullvad, IPRoyal).

**Q2 — Activity centred on midnight UTC vs claimed location (Sentinel)**
```kql
SigninLogs
| where TimeGenerated > ago(60d) and ResultType == 0 and AppDisplayName in ("Microsoft Teams","Office 365 Exchange Online","Microsoft Azure Portal","GitHub") 
| where UserPrincipalName in (ContractorList)
| extend H = datetime_part("hour", TimeGenerated)
| summarize Total=count(), NightUTC=countif(H between (21 .. 23) or H between (0 .. 4)) by UserPrincipalName
| extend NightShare = round(100.0*NightUTC/Total,1)
| where Total > 100 and NightShare > 60
| order by NightShare desc
```
How to read it: workers whose sign-ins are concentrated in 21:00-04:00 UTC. Compare with the claimed time zone: a "US East" contractor active at 02:00-06:00 local time every day, or no overlap with team hours, is suspicious. Many global teams legitimately work odd hours; combine with Q1 and Q3.

**Q3 — Capture cards, KVMs and remote-control tools on laptops (Defender XDR)**
```kql
let pnp = DeviceEvents
| where Timestamp > ago(90d) and ActionType == "PnpDeviceConnected"
| extend Info = parse_json(AdditionalFields)
| extend Name = tostring(Info.DeviceDescription), Class = tostring(Info.ClassName), VID = tostring(Info.VendorIds)
| where Name has_any ("Guermok","capture","HDMI","MacroSilicon","PiKVM","USB Video","UVC") or Class in ("Camera","Image")
| project Timestamp, DeviceName, Name, Class, VID;
let rat = DeviceProcessEvents
| where Timestamp > ago(90d)
| where FileName in~ ("AnyDesk.exe","rustdesk.exe","ChromeRemoteDesktopHost.exe","TeamViewer.exe","parsecd.exe","ScreenConnect.ClientService.exe","mullvad-daemon.exe","mullvad-vpn.exe")
     or FileName startswith "Astrill"
| summarize RatFirst=min(Timestamp), RatCount=count() by DeviceName, FileName;
pnp | join kind=leftouter rat on DeviceName
| project DeviceName, Timestamp, Name, Class, FileName, RatFirst, RatCount
```
How to read it: a capture or "USB Video" device on a laptop together with a remote tool or VPN client. Developers and streamers legitimately attach capture cards; prioritize contractors and new hires, and check device ownership and shipping history.

**Q4 — Developer endpoint: node/python/go spawned from freshly cloned "assessment" repos (Defender XDR)**
```kql
let clones = DeviceProcessEvents
| where Timestamp > ago(90d) and FileName in~ ("git.exe","git")
| where ProcessCommandLine has " clone "
| extend Repo = extract(@"clone\s+(\S+)", 1, ProcessCommandLine)
| where Repo !has_any ("github.com/OUR-ORG","gitlab.OURDOMAIN") // tune
| project CloneTime=Timestamp, DeviceId, DeviceName, Repo, Account=AccountName;
let runs = DeviceProcessEvents
| where Timestamp > ago(90d)
| where InitiatingProcessFileName in~ ("node.exe","python.exe","pythonw.exe","python3","node") 
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","curl.exe","wscript.exe","bash","sh","osascript")
| project RunTime=Timestamp, DeviceId, InitiatingProcessCommandLine, FileName, ProcessCommandLine;
clones | join kind=inner runs on DeviceId
| where RunTime between (CloneTime .. CloneTime + 2h)
| project DeviceName, Account, Repo, CloneTime, RunTime, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
How to read it: a clone of an external repo followed within two hours by Node/Python launching shells or curl. Normal developer builds also do this, so filter out known package managers and focus on repos that match "test/assessment/challenge" or come from unfamiliar owners; then check the repo's `package.json` scripts.

**Q5 — Node/Python network connections to non-standard ports and Telegram (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(60d)
| where InitiatingProcessFileName in~ ("node.exe","python.exe","pythonw.exe","node","python3")
| where RemotePort in (8000, 8080, 1224, 3000, 5000, 6000) and RemoteIPType == "Public"
     or RemoteUrl has_any ("api.telegram.org","sfrclak.com")
| summarize Conns=count(), Hosts=make_set(RemoteUrl, 10), IPs=make_set(RemoteIP, 10), Ports=make_set(RemotePort, 10)
            by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Conns desc
```
How to read it: Node/Python on laptops connecting to raw IPs on high ports. `sfrclak[.]com` (Axios C2) or 142.11.206[.]73 is an immediate escalation. Ports here are examples from generic tradecraft; BeaverTail ports vary, so use outliers per device.

**Q6 — Direct deposit changes for new hires / shared accounts (Splunk, Workday audit forwarded)**
```spl
index=workday sourcetype=workday:audit (task="Change My Account*" OR task="*Payment Election*" OR task="*Bank Account*")
| eval days_since_hire=round((_time-strptime(hire_date,"%Y-%m-%d"))/86400)
| stats earliest(_time) as first latest(_time) as last values(src_ip) as ips values(account_hash) as accts count by worker_id
| where mvcount(accts)>1 OR first < relative_time(now(),"-400d")
| join type=left worker_id [ search index=workday sourcetype=workday:worker | fields worker_id hire_date ]
| where days_since_hire<45
```
How to read it: bank account changes in the first 45 days or repeated changes. Compare the hashed account number across workers to find shared payees. Field names depend on your Workday export; adapt.

## 7. Checklist
**Scoping**
- [ ] Obtain list of remote contractors and employees hired in the past 12 months who never met staff in person; identify who verifies identity (HR, agency).
- [ ] Confirm availability of Workday (or HRIS) audit logs for bank account changes and recruiting edits.
- [ ] Confirm `DeviceEvents` `PnpDeviceConnected` is collected in Defender for Endpoint; confirm Intune/MDM inventory records laptop shipping addresses.
- [ ] Identify developer population and whether coding-test lures could reach them (LinkedIn/Discord use, personal laptops vs corporate).
- [ ] Agree with HR/Legal who handles an insider finding before running person-level queries.

**Execution**
- [ ] Run Q1: list IPs shared across contractors; enrich with ASN and VPN/proxy attribution.
- [ ] Run Q2 for the contractor population; compare with claimed time zones.
- [ ] Run Q3: list capture-card, KVM and remote-tool devices; ask IT for asset assignment and ship-to address for each hit.
- [ ] Check VPN logs for Astrill, Mullvad and IPRoyal exit IPs against all contractor sign-ins.
- [ ] Review HRIS: new-hire bank changes, shared payees, lookalike personal emails, same phone number across workers.
- [ ] Run Q4 and Q5 across developer devices; for each hit inspect the cloned repo's `package.json` scripts and `.git/hooks` contents.
- [ ] Search endpoints for Axios IOCs (`plain-crypto-js`, `sfrclak[.]com`, 142.11.206[.]73, `%PROGRAMDATA%\wt.exe`, Run `MicrosoftUpdate`) if developers installed Axios 1.14.1 / 0.30.4.
- [ ] Search email and proxy logs for recruiter/LinkedIn/Discord coding-test links delivered to developers.
- [ ] Review GitHub audit: new SSH keys/PATs for contractors, clone volume of private repos, access from non-corporate IPs.

**Close-out**
- [ ] Record for each flagged person or device: indicators, enrichment, decision by HR/Legal.
- [ ] Preserve evidence and chain of custody before any contact with the worker (do not tip off).
- [ ] Hand confirmed IOCs and rules to detection engineering (section 10).
- [ ] Hunt outcome logged: Confirmed insider / Confirmed developer compromise / No evidence / Data gap.

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Shared IP across two users | Same office, co-working space, household members both known | Contractors in different claimed countries, VPN/proxy ASN, residential IP shared by 3+ identities |
| Capture card on laptop | Developer or content creator, owner confirmed, no remote tool | New hire/contractor, capture card shows as webcam, KVM/HID device, remote-control tool in use at night |
| Midnight UTC activity | Team in APAC/US West with documented hours | Claimed local time is daytime but activity is always at fixed UTC night, no weekends in claimed country |
| Astrill/Mullvad installed | Personal privacy choice on approved device and policy allows it | Corporate laptop with VPN client plus remote tool, contractor from high-risk onboarding path |
| Bank change after hire | Employee corrected a typo, bank is a normal retail bank, one account per worker | Prepaid/crypto-card bank, same payee as another worker, change within days of first pay |
| Node/Python spawns shell after clone | Known project and CI/build tool, repo from our org | Repo from "recruiter", assessment name, postinstall runs obfuscated JS, outbound to raw IP/port or Telegram |

## 9. If confirmed (first response)
- Coordinate with HR, Legal and Security leadership before any action; do not alert the suspected worker. Check whether law-enforcement notification is required (FBI/IC3 and sanctions exposure for payments to DPRK).
- Insider: disable access in one coordinated action (SSO, VPN, GitHub, HRIS payroll), revoke sessions, remotely lock or wipe the laptop only after forensic imaging if possible; freeze payroll.
- Collect: sign-in logs, VPN logs, endpoint triage, remote-tool logs, HR onboarding records, shipping details for the laptop.
- Review everything the worker could access (source code, secrets, customer data) and rotate secrets they touched; look for persistence (extra SSH keys, tokens, backdoored commits, scheduled tasks).
- Developer compromise: isolate host, preserve disk and memory, rotate browser-stored credentials, wallets, tokens, SSH keys, cloud keys and npm/GitHub tokens (assume theft).
- Block IOCs (`sfrclak[.]com`, 142.11.206[.]73 and any C2 found) and remove malicious repos/packages.
- Run an audit of all contractors hired by the same agency or through the same intermediary.

## 10. Detection engineering follow-up
- Analytic rule: two or more distinct contractor identities from the same non-corporate IP in 24 h (Q1).
- Analytic rule: new capture/KVM class device on contractor devices (Q3).
- Analytic rule: `node.exe`/`python.exe` spawning shells/curl within 2 h of cloning an external repo (Q4), with a developer allow-list.
- Analytic rule: Workday bank change within 45 days of hire, or repeated changes, routed to HR security.
- **Hardening:**
  - Identity proofing: live video verification with ID checks at hire, in-person or notarized verification where possible, re-verify at first laptop activation; check camera feeds for deepfake artifacts.
  - Ship laptops only to verified addresses; use Intune compliance and device-bound sign-in (Conditional Access requiring compliant device and trusted locations).
  - Restrict remote-access tools by allow-list; block USB video class devices on contractor laptops where possible.
  - Block unmanaged VPNs and residential proxy ranges for contractor sign-ins.
  - Developer guidance: never run recruiter-provided code on a work laptop; use disposable VMs; set `npm config set ignore-scripts true`.
  - Restrict `npm install` lifecycle scripts, pin dependencies, block new package versions younger than N days.

## 11. References
- https://thehackernews.com/2026/08/north-korean-job-fraud-expands-beyond.html
- https://securityaffairs.com/198227/apt/north-korea-linked-it-workers-are-getting-hired-inside-western-companies.html
- https://skadden.com/insights/publications/2026/06/north-korean-remote-it
- https://thehackernews.com/2026/09/contagious-interview-campaign.html
- https://www.ic3.gov/CSA/2026/260918 (joint advisory on Contagious Interview, as cited in `research/03 §2.3`)
- https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package/
- https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios
- https://www.theregister.com/2026/04/16/north_korea_social_engineering_macos/
