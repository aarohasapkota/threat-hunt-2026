# H12 — Business applications: PeopleSoft, Oracle EBS, SAP, cPanel, REDCap, CMS and Java middleware

| Field | Value |
|---|---|
| Hunt ID | H12 |
| Category | Server app |
| Priority | **P1** |
| Intel basis | Oracle PeopleSoft CVE-2026-35273 (zero-day per Mandiant, KEV 2026-06-12 "Known"; ShinyHunters data-theft extortion, mostly education); Oracle EBS CVE-2026-46817 (KEV 2026-07-15) and Cl0p mass exploitation of CVE-2025-61882 (Q1 2026 leak postings); SAP NetWeaver ICM2Shell CVE-2026-76964 / CVE-2026-89126 (CVSS 10, Nov 2026) and CVE-2025-42884 (2026-11-20); cPanel/WHM CVE-2026-41940 (KEV 2026-04-30, zero-day from ~Feb 23); REDCap exploited by UNC6508 / InfiniteRed (GTIG 2026-06); Drupal, WordPress core, Adobe ColdFusion CVE-2026-48282, Tomcat/Struts/ActiveMQ KEVs. Refs: `research/02 §12, §13, §15`, `research/03 §1.9, §2.1`, `research/01 Nov` |
| Intel confidence | High that the CVEs are exploited (KEV feed); Medium for ShinyHunters/PeopleSoft and UNC6508 (secondary); Low for SAP/Apache/Drupal/WordPress post-exploitation (no detail found) |
| Preconditions | We run at least one of: PeopleSoft, Oracle E-Business Suite, SAP NetWeaver/ICM, cPanel/WHM hosting, REDCap, Drupal/WordPress, ColdFusion, Tomcat/Struts/ActiveMQ. Highest priority where the application is reachable from the internet (student/HR/self-service portals, vendor portals). |
| Time window | 2026-01-01 → today; for PeopleSoft from ~2026-03 (zero-day before the 2026-06-12 KEV; exact start not in research, go back as far as logs allow); cPanel from 2026-02-23 |

## 1. Hypothesis
An adversary (ShinyHunters or Cl0p-style data-theft extortion crew, or UNC6508) has exploited an internet-facing business application in our estate, obtained code execution or authenticated access without credentials, and is staging or exfiltrating bulk data (student/HR/finance records, research data, mail). This would be visible as web-tier or Java processes spawning shells, new JSP/ASPX/JSP files in app directories, anomalous large database or file exports, and, for REDCap, unfamiliar mail "content compliance" rules or modified application files.

## 2. Threat intel summary
- **PeopleSoft CVE-2026-35273** (PeopleTools, missing authentication): zero-day found by Mandiant, mostly education; ShinyHunters most linked; purpose was **data-theft extortion**. Related CVE-2026-35278 is unverified.
- **Oracle EBS:** CVE-2026-46817 (Payments, File Transmission; privilege management, CVSS 9.8; Defused saw exploitation; 900+ instances exposed; no actor confirmed, Cl0p link indirect). Cl0p mass-exploited CVE-2025-61882 (EBS) and posted victims in Q1 2026. Also Oracle WebLogic CVE-2024-21182 and CVE-2026-21962 (Plug-in) in KEV.
- **SAP:** "ICM2Shell" CVE-2026-76964 / CVE-2026-89126 (CVSS 10; week of Nov 2026 Patch Tuesday), NetWeaver CVE-2025-42884 (2026-11-20), and CVE-2025-31324 named in GTIG ransomware initial-access list (`research/03 §1.2`). No post-exploitation detail found.
- **cPanel/WHM CVE-2026-41940:** CRLF injection auth bypass; zero-day since ~Feb 23; ~15,000 potentially compromised in first 24 hours (Censys). LiteSpeed cPanel plugin CVE-2026-48172/-54420 (priv-esc, symlink).
- **REDCap / UNC6508 (InfiniteRed):** China-nexus, targets N. American medical, academic, military research; exploits REDCap servers (likely legacy versions); InfiniteRed dropper/backdoor deployed ~3 months after intrusion; **abuses email "content compliance rules" to exfiltrate mail**; intercepts application upgrades; harvests credentials.
- **Web frameworks and CMS:** Drupal core CVE-2026-9082 (SQLi), CVE-2026-132165 (RCE), CVE-2026-136716; WordPress core CVE-2026-60137, -63030, -87902, -119977; Adobe ColdFusion CVE-2026-48282 (path traversal, 2026-07-07); ActiveMQ CVE-2026-34197, Tomcat CVE-2026-34486, Struts CVE-2016-3081, Axis CVE-2026-90436, Roller CVE-2026-129448 (no actor detail).
- Gap: no IOCs (hashes, IPs, webshell names) for these campaigns in the research files; the hunt relies on behaviour.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Unauthenticated request to PeopleSoft (PeopleTools), EBS (Payments/File Transmission), SAP ICM, cPanel/WHM, REDCap, Drupal, ColdFusion, Tomcat |
| 2 | Execution | T1059.004 Unix Shell / T1059.001 PowerShell | Java/PHP/web process spawns `sh`, `bash`, `cmd.exe` |
| 3 | Persistence | T1505.003 Web Shell | JSP/PHP/ASPX/ICM plugin dropped in app directory (EBS `OA_HTML`, PeopleSoft `PORTAL.war`, REDCap web root) |
| 4 | Credential Access | T1552.001 Credentials In Files, T1555 | Read `psappsrv.cfg`, `psserver.cfg`, `redcap_connect.php`, EBS `context.xml`/wallet, cPanel API tokens |
| 5 | Discovery | T1083 File and Directory Discovery, T1082 | Enumerate app server, DB connection strings |
| 6 | Collection | T1213 Data from Information Repositories, T1119 Automated Collection | Bulk query of student/HR/finance tables via app DB user, or bulk record export |
| 7 | Exfiltration | T1567 Exfiltration Over Web Service, T1041 Exfiltration Over C2 | Compress and upload data (HTTPS, rclone, MEGA) — ShinyHunters/Cl0p extortion |
| 8 | Collection / Persistence (REDCap) | T1114.003 Email Forwarding Rule, T1554 Compromise Host Software Binary | Mail "content compliance" rule to copy mail out; tamper with upgrade packages (InfiniteRed) |
| 9 | Defense Evasion | T1070.004 File Deletion, T1027 Obfuscated Files | Delete uploaded shell, rotate names, obfuscate |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Web/app server logs | IIS `W3CIISLog`, Apache/Nginx access logs (`Syslog`/Splunk `access_combined`), WebLogic/Tomcat `access.log`, PeopleSoft `PSAPPSRV.log`/`access_log`, EBS Apache `access_log` | 1, 3 |
| Reverse proxy / WAF | `CommonSecurityLog` | 1, 6 |
| EDR on Linux/Windows app servers | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` | 2–7 |
| Linux audit | `auditd` `execve` via `Syslog`/Splunk | 2–5 |
| Database audit | Oracle `DBA_AUDIT_TRAIL`/Unified Audit, SQL Server audit | 6 |
| Netflow / proxy | firewall egress, `DeviceNetworkEvents` | 7 |
| Mail platform audit | Exchange/M365 `OfficeActivity`, REDCap mail config (DB/Admin) | 8 |

## 5. What to look for (detailed)
**Exposure first**
- Inventory each application, its version, patch state versus the KEV CVE, and internet exposure. For PeopleSoft, EBS, SAP ICM, cPanel and REDCap this decides whether the hunt is "assume compromise".

**Step 1 — exploitation**
- Unauthenticated requests that succeed (200) against admin or servlet paths: PeopleSoft `/psp/`, `/psc/`, `/PSIGW/`, `/PSEMHUB/`, `/psreports/`; EBS `/OA_HTML/`, `/OA_HTML/*.jsp`, `/OA_HTML/runforms`, Payments and File Transmission servlets; SAP ICM ports (443/8443, 80xx, 50000-series) with unusual HTTP methods or very long headers (ICM2Shell is an ICM issue; exact request shape is not in the research); cPanel/WHM on 2082/2083/2086/2087 with `\r\n` or `%0d%0a` encoded in the session cookie or `Authorization`/`whostmgrsession` parameters (CRLF injection) and a 200 on `/json-api/` or `/scripts*/` without a preceding login; REDCap `/redcap/` requests to upgrade or `ControlCenter` paths from unknown IPs.
- One external IP making a short run of requests then sudden requests to new, never-before-seen URLs (a web shell).
- Reverse proxy log: response sizes of several MB on API/servlet paths used for search (bulk data pull).

**Step 2 — execution**
- Parent→child on app servers: `java` (PeopleSoft web server `psapp`, WebLogic `startWebLogic`, EBS `oacore`, Tomcat, ColdFusion `jrun`) → `sh`/`bash`/`cmd.exe`/`powershell.exe`, `curl`, `wget`, `whoami`, `id`, `uname`, `nc`, `python`, `base64 -d`. PHP (`php-fpm`, `httpd`, `apache2`, `lsws`) → `sh`/`bash`. SAP `icman`/`disp+work` → shell.
- `cpsrvd` (cPanel daemon) spawning shells or writing root-owned files; new WHM API tokens or reseller accounts (`/var/cpanel/` changes, `whmapi1 api_token_list`).
- Linux auditd `execve` from user `oracle`, `psadm2`, `applmgr`, `nobody`, `apache`, `<sid>adm` where the user normally runs only the app.

**Step 3 — web shells**
- New `.jsp`, `.jspx`, `.php`, `.cfm`, `.aspx` under: `.../webserv/<domain>/applications/peoplesoft/PORTAL.war/`, EBS `$COMMON_TOP/html/` and `$OA_HTML`, Tomcat `webapps/`, ColdFusion `wwwroot`, REDCap web root (including `redcap_vX.Y.Z/` subfolders), SAP `usr/sap/.../j2ee/`. Compare file times to app deployments. Files with names like `error.jsp`, `help.php`, or copies of legitimate filenames with changed size.
- Files modified in core application directories (REDCap `redcap_connect.php`, `Classes/`; Drupal `sites/default/files/*.php`; WordPress `wp-content/uploads/*.php`, `wp-includes/*`).

**Step 4–5 — credential and config access**
- Reads (auditd `open`/`DeviceFileEvents`) of `psappsrv.cfg`, `psserver.cfg`, `configuration.xml`, `context.xml`, `tnsnames.ora`, `database.php` (REDCap), `wp-config.php`, `settings.php` (Drupal), `/home/*/.my.cnf` by `java`/`php`/shell processes.
- `find / -name "*.cfg"`, `grep -ri password`, `env`, `cat /etc/passwd` in command lines from the app user.

**Step 6–7 — bulk collection and exfiltration**
- Database audit: the application schema user (PeopleSoft `SYSADM`, EBS `APPS`) running unusual `SELECT` with no `WHERE` on student/HR/finance tables (`PS_PERSONAL_DATA`, `PS_NAMES`, `PS_JOB`, `PS_ADDRESSES`, `AP_*`, `HZ_PARTIES`), or large row counts at night. Table names are examples; map to our schema.
- Large outbound HTTPS from the app server, `rclone`, `mega`, `curl -T`, `scp`, `zip`/`7z`/`tar` of data directories; `DeviceNetworkEvents` with SentBytes spike.
- ShinyHunters and Cl0p pattern: extortion email arrives days to weeks after theft; check for an email to executives referencing the application.

**Step 8 — REDCap / UNC6508 specifics**
- Mail "content compliance rules" on the mail platform (Exchange/M365 `New-TransportRule`, Google Workspace content compliance, Proofpoint/Mimecast routing rule) that BCC or route copies to an external address; created by an admin account unrelated to the mail team.
- Unexpected modifications to REDCap upgrade packages (upgrade ZIPs downloaded from non-vendor URLs), new admin users in REDCap (`redcap_user_information`), new "external module" entries, outbound connections from the REDCap web server to unfamiliar hosts (InfiniteRed C2; IOCs not in research).
- UNC6508 deploys the implant about 3 months after initial access; use a ≥ 6 month window on REDCap servers.

## 6. Hunt queries
**Q1 — web/Java/PHP process spawning shells on app servers (KQL / Defender for Endpoint on Linux and Windows)**
```kql
let appParents = dynamic(["java","javac","w3wp.exe","java.exe","php","php-fpm","php-fpm8.1","httpd","apache2","nginx","cpsrvd","jrun","icman","disp+work","tomcat9","lsws"]);
let shells = dynamic(["sh","bash","dash","zsh","cmd.exe","powershell.exe","pwsh.exe","curl","wget","nc","ncat","python","python3","perl","certutil.exe","whoami","id","uname"]);
DeviceProcessEvents
| where Timestamp > ago(330d)
| where InitiatingProcessFileName in~ (appParents) and FileName in~ (shells)
| where DeviceName in~ ("<peoplesoft-web>","<ebs-app>","<sap-icm>","<cpanel>","<redcap>") or InitiatingProcessCommandLine has_any ("PORTAL","oacore","redcap","weblogic","tomcat","coldfusion","cpsrvd","sap")
| summarize Count=count(), Cmds=make_set(ProcessCommandLine,10), First=min(Timestamp), Last=max(Timestamp) by DeviceName, InitiatingProcessFileName, FileName, AccountName
| order by First asc
```
How to read: first-seen shell children of app processes. Normal behaviour is a small fixed set (backup, health scripts); anything with `curl|sh`, `base64`, `whoami` or `/tmp` paths is a lead.

**Q2 — web shell candidates: scripts written by web/app processes (KQL)**
```kql
DeviceFileEvents
| where Timestamp > ago(330d) and ActionType in ("FileCreated","FileModified","FileRenamed")
| where FileName matches regex @"(?i)\.(jsp|jspx|php|phtml|cfm|cfc|aspx|ashx|war)$"
| where InitiatingProcessFileName in~ ("java","java.exe","php","php-fpm","httpd","apache2","w3wp.exe","cpsrvd","jrun")
| where FolderPath !has_any ("/cache/","\\cache\\","/tmp/php","Temporary ASP.NET Files","/work/Catalina")
| summarize Files=make_set(FileName,25), First=min(Timestamp) by DeviceName, FolderPath, InitiatingProcessFileName
| order by First asc
```
How to read: script files created by the web process itself (not by the deploy user) are a strong web-shell signal. Hash and inspect each.

**Q3 — Splunk: Apache/WebLogic access logs, unauthenticated 200 followed by new URL (generic web-shell staging)**
```spl
index=web (sourcetype=access_combined OR sourcetype=iis OR sourcetype=weblogic_access)
  (uri_path="/psp/*" OR uri_path="/psc/*" OR uri_path="/OA_HTML/*" OR uri_path="/redcap/*" OR uri_path="/json-api/*" OR uri_path="/scripts*" OR uri_path="/CFIDE/*")
| eval ext=lower(mvindex(split(uri_path,"."),-1))
| where status=200 AND (ext="jsp" OR ext="jspx" OR ext="php" OR ext="cfm")
| stats dc(uri_path) as paths earliest(_time) as first latest(_time) as last values(uri_path) as uris by clientip
| where paths>3
| convert ctime(first) ctime(last)
```
How to read: external IPs requesting multiple distinct script files, especially ones never seen in baseline traffic, deserve review. Add a lookup of known-good URLs to reduce noise.

**Q4 — cPanel/WHM CRLF-style requests and unexpected API token creation (Sentinel `Syslog`/custom, or Splunk)**
```kql
Syslog
| where TimeGenerated > ago(120d)
| where SyslogMessage has_any ("%0d%0a","%0D%0A","\\r\\n") and SyslogMessage has_any ("whostmgrsession","cpsession","/json-api/","/login/")
   or SyslogMessage has_any ("api_token_create","create_user_session","createacct","passwd","resetpass")
| project TimeGenerated, Computer, SyslogMessage
| order by TimeGenerated asc
```
How to read: logs in `/usr/local/cpanel/logs/access_log`, `login_log`, `/var/cpanel/` are the source. Encoded CRLF in session/cookie values followed by a WHM API 200 matches the CVE-2026-41940 class (exact payload not in research); new tokens or accounts at odd times need ticket matching. If cPanel logs are not shipped, run `grep -a "%0d%0a" /usr/local/cpanel/logs/access_log*` on the host.

**Q5 — mail content-compliance / transport rules created (Sentinel, M365)**
```kql
OfficeActivity
| where TimeGenerated > ago(330d)
| where Operation in ("New-TransportRule","Set-TransportRule","New-InboundConnector","New-OutboundConnector","Set-OutboundConnector","New-DlpComplianceRule")
| extend P = tostring(Parameters)
| where P has_any ("BlindCopyTo","CopyTo","RedirectMessageTo","BccMessage","AddToRecipients") or Operation has "Connector"
| project TimeGenerated, UserId, ClientIP, Operation, P
```
How to read: a rule that BCCs/redirects mail to an external address, created by someone not on the mail team, matches the UNC6508 exfil method. For non-M365 mail (Postfix, Google Workspace, gateway), export routing/content-compliance rule lists and review manually.

**Q6 — large outbound transfers from application servers (KQL)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(120d) and ActionType == "ConnectionSuccess"
| where DeviceName in~ ("<peoplesoft-web>","<ebs-app>","<sap-icm>","<redcap>","<cpanel>")
| where RemoteIPType == "Public"
| summarize Conns=count(), Remote=make_set(RemoteUrl,15), Ips=dcount(RemoteIP) by DeviceName, InitiatingProcessFileName, bin(Timestamp,1h)
| where Conns > 50 or array_length(Remote) > 5
| order by Timestamp desc
```
How to read: application servers talk to few external destinations. Spikes from `curl`, `rclone`, `python` or `java` to storage or file-sharing hosts indicate exfiltration; check firewall bytes-out for confirmation.

## 7. Checklist
**Scoping**
- [ ] List all in-scope applications, versions, owners, exposure to internet, and patch status versus each KEV CVE in Intel basis.
- [ ] Confirm which hosts have EDR/auditd and which web/app/DB logs are retained for ≥ 6 months (REDCap) or since 2026-01-01.
- [ ] Identify the schema user and sensitive tables per application; confirm database audit is on.
- [ ] Get the list of authorised mail routing/compliance rules and REDCap admin users.

**Execution**
- [ ] Run Q1 for every app host; review shell children by user and command line.
- [ ] Run Q2 and file-system sweeps (find files newer than the last deploy in web roots; compare hashes to vendor distribution/package manager verify, e.g. `rpm -Va`, `debsums`).
- [ ] Run Q3 on web logs for each application; examine external IPs requesting script files.
- [ ] For cPanel: run Q4 and the on-host `grep`; list API tokens, resellers and recently created accounts; verify the host is on a fixed version.
- [ ] For REDCap: review admin users, external modules, upgrade packages and application file hashes against the official release; check the 6-month window for outbound connections.
- [ ] Run Q5 and export mail routing rules for non-M365 platforms.
- [ ] Review database audit for bulk SELECTs, new DB users and exports by the application schema.
- [ ] Run Q6 and review firewall bytes-out for each app server.
- [ ] Check Drupal/WordPress core file integrity (`drush pm:security`, `wp core verify-checksums`) and uploads folders for script files.
- [ ] Search external extortion/notification emails to executives or help-desk about stolen data.

**Close-out**
- [ ] Record per application: exposure, patched or not, evidence found, data at risk.
- [ ] Hand IOCs (shell hashes, paths, IPs) to detection engineering.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list apps without logs).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Shell child of Java/PHP process | Known cron/backup job, fixed command, vendor-signed | `curl`/`wget` to external host, `base64`, `whoami`/`id`, runs as app user at odd hour, parent is the web process |
| New `.jsp/.php` in web root | Created by deploy user during a change, matches release hash | Created by the web process, not in release, small file with `Runtime.exec`/`eval`/`system` |
| External IP hits many script paths | Scanner IP on the approved list | Unknown IP, then 200 on never-before-seen script, then outbound traffic or file writes |
| Mail content-compliance/transport rule | Created by mail admin with ticket, internal target | BCC/redirect to external domain, created by non-mail admin or from unusual IP |
| Bulk DB SELECT | Reporting job, scheduled, known user/host | Ad-hoc, out of hours, application account used from a new host, followed by file archive and outbound transfer |

## 9. If confirmed (first response)
- Take the application offline or restrict it to an allow-list; preserve disk, memory and logs before changes.
- Patch or apply the vendor mitigation; rebuild from known-good media rather than cleaning in place.
- Rotate every credential available to the application: DB schema users, wallets, API tokens, SMTP/LDAP binds, cPanel/WHM tokens and root passwords.
- Remove web shells and rogue accounts, then sweep sibling hosts for the same artefact hashes and file paths.
- Quantify data exposure from DB audit and web logs; start legal/privacy notification assessment (student, HR, finance data); anticipate extortion contact.
- Remove malicious mail routing rules; reset affected mailbox credentials (REDCap case).
- Block attacker IPs and egress destinations; add a WAF rule for the exploited path where the vendor documents one.

## 10. Detection engineering follow-up
- Analytic: web/app process spawning interpreters (Q1) per application with allow-list.
- Analytic: script file written under web root by web process (Q2).
- Analytic: transport/content-compliance rule with external recipient (Q5).
- Analytic: database bulk-select from application account outside job window.
- **Hardening:**
  - Remove internet exposure for PeopleSoft/EBS admin and integration paths; place behind WAF/reverse proxy that only exposes needed URLs.
  - Patch to KEV due dates; for EBS/PeopleSoft apply every Oracle CPU quickly, as zero-days have been exploited before the patch.
  - Retire legacy REDCap versions; keep the application and its database on separate hosts with outbound egress filtering.
  - Run application accounts with minimal privileges; enable file integrity monitoring on web roots; enable database auditing for sensitive tables.
  - Disable cPanel/WHM ports (2082/2083/2086/2087) from the internet where possible.

## 11. References
- https://www.bleepingcomputer.com/news/security/oracle-mitigates-peoplesoft-zero-day-exploited-in-data-theft-attacks/
- https://www.bleepingcomputer.com/news/security/new-oracle-e-business-suite-flaw-now-exploited-in-attacks/
- https://helpnetsecurity.com/2026/04/30/cpanel-zero-day-vulnerability-cve-2026-41940-exploited/
- https://www.rapid7.com/blog/post/etr-cve-2026-41940-cpanel-whm-authentication-bypass/
- https://www.securityweek.com/chinese-hackers-target-medical-military-and-ai-research-in-north-america/
- https://blog.qualys.com/vulnerabilities-threat-research/2026/11/10/microsoft-patch-tuesday-november-2026-security-update-review
- https://research.checkpoint.com/2026/the-state-of-ransomware-q1-2026/
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
