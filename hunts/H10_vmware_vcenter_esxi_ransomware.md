# H10 — VMware vCenter / ESXi compromise and the ransomware virtualization playbook

| Field | Value |
|---|---|
| Hunt ID | H10 |
| Category | Server app |
| Priority | **P1** |
| Intel basis | vCenter CVE-2026-59310 (VMSA-2026-0006 with CVE-2026-59309; path traversal CVSS 9.8, no workaround; KEV 2026-08-18, ransomware "Known"; exploited from about 2026-08-03; reverse_ssh persistence; Babuk-derived ransomware reported); vCenter CVE-2026-123890 auth bypass (KEV 2026-11-20, no detail); ESX CVE-2026-41709 insufficient logging (KEV 2026-10-28); Aria Operations CVE-2026-22719 command injection (KEV 2026-03-03); GTIG/Mandiant ransomware IR report 2026-03-16 (virtualization targeted in ~43% of cases, up from 29%; UNC6276 ESXi firewall disabled + SYSTEMBC.LINUX; UNC5495 BABUK.MARIO on ESXi; SSH enabled on ESXi via vCenter/Prism; CVE-2024-37085 ESXi auth bypass); PAN-OS CVE-2026-0257 (Qilin, Inc) pivot to virtualization. Refs: `research/02 §11, §4`, `research/03 §1.2` |
| Intel confidence | High for KEV facts and GTIG statistics; Medium for CVE-2026-59310 post-exploitation detail (secondary; the 361 IPs / 47 countries victim count is single-source and unverified); Low for CVE-2026-123890 (no detail found) |
| Preconditions | We run VMware vCenter and/or ESXi (or Aria Operations). The vCenter management interface and ESXi hosts should be internal-only; the hunt matters most if either is reachable from the internet or from user networks/VPN pools |
| Time window | 2026-07-15 → today for vCenter CVE-2026-59310 (exploitation about 2026-08-03; start earlier to catch pre-disclosure use); 90 days for ESXi config changes; 180 days for CVE-2026-123890 |

## 1. Hypothesis
An adversary has exploited vCenter (CVE-2026-59310, or the auth bypass CVE-2026-123890), or reached it with stolen admin credentials after an edge compromise, and is using it to enable SSH on ESXi, relax ESXi protections, install persistence (`reverse_ssh`, SystemBC Linux), snapshot/delete VMs and backups, and deploy a Babuk-derived or other ESXi encryptor. This would be visible as new SSH enablement and `execInstalledOnly` changes in vCenter/ESXi logs, unknown binaries in `/tmp` or `/var`, outbound SSH from vCenter, and VM power-off/snapshot deletion bursts.

## 2. Threat intel summary
- **CVE-2026-59310 (vCenter, VMSA-2026-0006, with CVE-2026-59309):** path traversal, CVSS 9.8, no workaround; exploited from about 2026-08-03; KEV-added 2026-08-18 with ransomware use. Reported follow-on: `reverse_ssh` persistence and a Babuk-derived ransomware. A tracker count of 361 vulnerable IPs in 47 countries comes from one non-primary source (unverified).
- **CVE-2026-123890 (vCenter auth bypass):** KEV 2026-11-20; no further detail in the research.
- **CVE-2026-41709 (ESX, "insufficient logging", KEV 2026-10-28):** implies ESXi logs may under-record certain activity; do not rely on host logs alone.
- **CVE-2026-22719 (Aria Operations command injection, KEV 2026-03-03):** a management-plane entry point into the virtual infrastructure.
- **GTIG Mandiant IR 2025 (2026-03-16):** virtualization targeted in ~43% of ransomware cases (29% earlier). Artifacts: `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`; SSH enabled on ESXi through vCenter or Nutanix Prism; ESXi firewall disabled and SYSTEMBC.LINUX (UNC6276); BABUK.MARIO (UNC5495); CVE-2024-37085 ESXi authentication bypass among frequently exploited CVEs; Cisco CIMC virtual media abused to overwrite a Cohesity cluster (RansomHub); anti-recovery by VM shutdown, snapshot/VSS deletion, backup volume deletion and `wevtutil` log clearing.
- **PAN-OS CVE-2026-0257 (Qilin, Inc):** after firewall access, actors pivoted to the virtualization layer (see H07 for the pivot hunt).
- No file hashes, IPs or `reverse_ssh` file paths for CVE-2026-59310 are given in the research.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application / T1078 Valid Accounts | Exploit vCenter (CVE-2026-59310/123890) or log in with stolen SSO/AD admin credentials |
| 2 | Execution | T1059.004 Unix Shell | Run commands on the vCenter appliance (VCSA) shell and ESXi via SSH |
| 3 | Persistence | T1133 External Remote Services / T1572 Protocol Tunneling | Install `reverse_ssh` or SYSTEMBC.LINUX; enable SSH/ESXi Shell |
| 4 | Defense Evasion | T1562.004 Disable or Modify System Firewall, T1562.001 Impair Defenses | Disable the ESXi firewall; set `execInstalledOnly` to 0 so unsigned binaries run |
| 5 | Credential Access | T1555 / T1003 | Pull SSO/LDAP bind creds and vpxd secrets; dump ESXi/VCSA password stores |
| 6 | Discovery | T1018 Remote System Discovery, T1082 | `esxcli vm process list`, `vim-cmd vmsvc/getallvms` |
| 7 | Lateral Movement | T1021.004 SSH | Fan out SSH from vCenter to all ESXi hosts |
| 8 | Collection / Exfiltration | T1074 / T1567 | Copy VM disks or datastore files; exfiltrate over tunnel |
| 9 | Impact | T1490 Inhibit System Recovery | Delete snapshots, backups and backup volumes |
| 10 | Impact | T1489 Service Stop, T1486 Data Encrypted for Impact | Power off VMs, encrypt `.vmdk`/`.vmx` with Babuk-derived encryptor |
| 11 | Defense Evasion | T1070 Indicator Removal | Clear logs (`/var/log`, vpxd logs, `wevtutil`) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| vCenter logs (syslog) | `Syslog`/Splunk: `vpxd`, `vmware-vpxd`, `vsphere-ui`, `sso`/`vmware-sts-idmd`, `/var/log/audit/sso-events/`, `/var/log/vmware/` | 1–3, 5 |
| ESXi logs (syslog forwarded) | `/var/run/log/hostd.log`, `shell.log`, `auth.log`, `vobd.log`, `vmkernel.log`, `esxupdate.log` | 3, 4, 7–10 |
| vCenter events/tasks | vSphere Events (`vim.event.*`), Tasks | 3, 4, 8–10 |
| Network | Flow/firewall: mgmt VLAN, outbound from VCSA/ESXi | 3, 8 |
| Windows/AD | `SecurityEvent` 4624/4625/4728/4732, vCenter admin group changes | 1, 5 |
| Endpoint | `DeviceProcessEvents` on admin workstations (PuTTY/ssh, PowerCLI) | 1, 7 |
| Backup | Veeam/Cohesity/Rubrik job and credential audit logs | 9 |

## 5. What to look for (detailed)
**Step 1 — vCenter exploitation / access**
- vCenter web (`/ui`, `/sdk`, `/websso`, `/analytics`, `/vsphere-client`) requests with path traversal sequences (`../`, `..%2f`, `%2e%2e/`) from non-admin IPs; requests from the internet or user VLANs to the vCenter management interface; response 200 on unusual file paths. The exact CVE-2026-59310 endpoint is not in the research; confirm in VMSA-2026-0006.
- SSO events: successful logins (`vpxd` and `sso-events`) for `administrator@vsphere.local` or AD admin accounts from new IPs; login without prior failures from a VPN-pool IP; new SSO identity sources, new users or permission/role changes (`vim.event.PermissionAddedEvent`, `RoleAddedEvent`, `UserAssignedToGroup`).
- Aria Operations (CVE-2026-22719): unexpected command execution in Aria processes, unusual files in Aria data directories.

**Step 2–3 — appliance shell and persistence**
- VCSA: `bash`/`sh` children of `vmware-vpxd`, `vsphere-ui` (Java), `vmware-sts-idmd`, `tomcat`/`java` spawning `curl`, `wget`, `nc`, `python`; new files in `/tmp`, `/var/tmp`, `/dev/shm`, `/root`, `/etc/systemd/system/`, `/etc/rc.local`, crontabs; `sshd_config` changes; new `authorized_keys`.
- `reverse_ssh` indicators: a long-lived outbound SSH connection from VCSA/ESXi to an external IP; a binary or process named `reverse_ssh`-like or masquerading (e.g. renamed `sshd`/`vmtoolsd`) running from `/tmp` or `/var/tmp`; outbound TCP to uncommon ports from the management VLAN. The research gives no file name/hash; treat any unknown executable on VCSA/ESXi as suspect.
- ESXi: `SYSTEMBC.LINUX` — SOCKS5 proxy listener, unfamiliar ELF in `/tmp`, `/var/run`, `/vmfs/volumes/*/`; processes with no package owner (`esxcli software vib list` will not list them).

**Step 4 — protection changes (GTIG artifacts)**
- `hostd.log`/`shell.log`: `esxcli system settings advanced set -o /User/execInstalledOnly -i 0` (verbatim from GTIG); `esxcli system settings advanced list -o /User/execInstalledOnly` returning 0. Also `esxcli network firewall set --enabled false` and `esxcli network firewall ruleset set` changes, `vim-cmd hostsvc/enable_ssh`, `vim-cmd hostsvc/start_ssh`, `vim-cmd hostsvc/enable_esx_shell`, `/etc/init.d/SSH start`.
- vCenter events: `vim.event.HostSshEnabled`/`esx.audit.ssh.enabled`, `esx.audit.shell.enabled`, `esx.audit.lockdownmode.exited`, `esx.audit.account.locked`; vCenter UI/PowerCLI starting SSH on many hosts in a short period; lockdown mode disabled; DCUI/ESXi Shell timeout changed to 0.
- `esx.audit.vmfs.*` and `esx.problem.*` after unusual changes. Note CVE-2026-41709 ("insufficient logging"): absence of an event is not proof; add network-side checks for SSH to ESXi.

**Step 5–7 — credential access and spread**
- SSH logins to ESXi (`auth.log`/`shell.log`: `Accepted password for root` or `Accepted publickey`) from the vCenter IP or an unexpected admin IP; `root` logins in rapid sequence across hosts; use of `vpxuser`; `esxcli system account list`; `/etc/shadow` reads; addition of local users or SSH keys to `/etc/ssh/keys-root/authorized_keys` (ESXi).
- Discovery: `esxcli vm process list`, `vim-cmd vmsvc/getallvms`, `esxcli storage filesystem list`, `ls /vmfs/volumes`.

**Step 8–11 — impact**
- Mass VM power-off (`vim-cmd vmsvc/power.off`, `esxcli vm process kill --type=force`), `vim-cmd vmsvc/snapshot.removeall`, `vmkfstools -U`, deletion of `.vmdk`/`.vmsn`; datastore file renames, ransom notes in `/vmfs/volumes/*`; backup repository/volume deletion; Veeam credential dumping; Cisco CIMC virtual media mounts (if present).
- Log wiping: `/var/log` truncation, `rm /var/run/log/*`, syslog service stopped on ESXi, `wevtutil cl`.

## 6. Hunt queries
**Q1 — ESXi/vCenter syslog: SSH enablement, firewall and execInstalledOnly changes (KQL, Sentinel Syslog)**
```kql
Syslog
| where TimeGenerated > ago(120d)
| where Computer has_any ("esx","vcsa","vcenter") or ProcessName in~ ("Hostd","shell","vpxd","vobd","sshd","esxcli")
| where SyslogMessage has_any ("execInstalledOnly","enable_ssh","start_ssh","enable_esx_shell","firewall set","firewall ruleset","SSH access has been enabled","ESXi Shell for the host has been enabled","lockdown","Lockdown","snapshot.removeall","power.off","vmkfstools","/tmp/","reverse_ssh")
| project TimeGenerated, Computer, ProcessName, SyslogMessage
| order by TimeGenerated asc
```
How to read it: legitimate maintenance enables SSH briefly under a ticket and disables it again. Look for `execInstalledOnly ... 0`, firewall disablement, SSH on many hosts within minutes, or snapshot/power-off bursts. Order by time to reconstruct the sequence; the earliest SSH enablement not in change records is the pivot.

**Q2 — SSH logins to ESXi/vCenter from unexpected sources (KQL, Sentinel Syslog)**
```kql
let allowedSrc = dynamic(["10.10.5.10","10.10.5.11"]); // jump hosts / vCenter / backup server
Syslog
| where TimeGenerated > ago(120d)
| where Computer has_any ("esx","vcsa","vcenter") and ProcessName has "sshd"
| where SyslogMessage has "Accepted"
| extend SrcIP = extract(@"from ([0-9\.]+)", 1, SyslogMessage), User = extract(@"for (\S+)", 1, SyslogMessage)
| where SrcIP !in (allowedSrc)
| summarize Logins=count(), Hosts=dcount(Computer), Users=make_set(User), First=min(TimeGenerated), Last=max(TimeGenerated) by SrcIP
| order by Hosts desc
```
How to read it: SSH to ESXi or VCSA should come only from the jump host/admin set. A source touching many hosts, or any root login from a user VLAN/VPN pool, is a lead. Next, pull the same source in firewall logs.

**Q3 — Outbound connections from the virtualization management plane (KQL, Sentinel CommonSecurityLog)**
```kql
let vmgmt = dynamic(["10.20.0.0/24"]); // vCenter + ESXi management ranges
CommonSecurityLog
| where TimeGenerated > ago(90d)
| where ipv4_is_in_any_range(SourceIP, vmgmt)
| where not(ipv4_is_private(DestinationIP))
| summarize Conns=count(), Bytes=sum(SentBytes), Ports=make_set(DestinationPort), First=min(TimeGenerated), Last=max(TimeGenerated) by SourceIP, DestinationIP
| where DestinationPort !in (123, 53, 443) or Bytes > 50000000 or Conns > 500
| order by Bytes desc
```
How to read it: management hosts should only reach NTP, DNS, VMware update/licensing and backup targets. Outbound SSH (22) or an odd port to a public IP, or a large upload, fits `reverse_ssh`/SystemBC and exfiltration. Confirm the filter on `DestinationPort`, since the `summarize` removes it; add a `where` before the summarize if needed.

**Q4 — vSphere admin changes and AD admin group membership (KQL, Sentinel SecurityEvent)**
```kql
SecurityEvent
| where TimeGenerated > ago(120d)
| where EventID in (4728,4732,4756) and TargetUserName has_any ("vCenter","vSphere","ESX Admins","ESXi Admins","VMware","vSphere Admins")
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, MemberName, MemberSid
| order by TimeGenerated desc
```
How to read it: additions to AD groups that map to vCenter/ESXi admin roles (e.g. "ESX Admins" — CVE-2024-37085 abuses that group name) outside change control are privilege escalation. Replace group names with your own mapping.

**Q5 — Admin workstation tooling and ESXi shell use from endpoints (KQL, Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(90d)
| where ProcessCommandLine has_any ("esxcli","vim-cmd","vmkfstools","execInstalledOnly","Connect-VIServer","Get-VM","Remove-Snapshot","Stop-VM","plink","putty") 
   or (FileName in~ ("ssh.exe","plink.exe","putty.exe","pscp.exe") and ProcessCommandLine has_any ("root@","@esx","@vcenter"))
| summarize Cnt=count(), Cmds=make_set(ProcessCommandLine, 5), First=min(Timestamp) by DeviceName, AccountName, FileName
| order by Cnt desc
```
How to read it: should list only virtualization admins on their own jump hosts. A non-admin workstation or a server (Exchange, SharePoint, file server) running `plink`/`ssh` to ESXi is a pivot; combine with H07/H08 findings.

**Q6 — Splunk: ESXi host log search for the GTIG ransomware preparation sequence**
```spl
index=esxi OR index=vmware (sourcetype=vmware:esxlog:* OR sourcetype=syslog)
  ("execInstalledOnly" OR "enable_ssh" OR "SSH access has been enabled" OR "ESXi Shell for the host has been enabled" OR "firewall set" OR "snapshot.removeall" OR "power.off" OR "vmkfstools -U" OR "authorized_keys")
| rex field=_raw "(?<action>execInstalledOnly|enable_ssh|firewall set|snapshot.removeall|power.off|vmkfstools -U|authorized_keys)"
| bin _time span=15m
| stats dc(host) as hosts values(action) as actions count by _time
| where hosts>=3 OR mvcount(actions)>=3
| sort _time
```
How to read it: three or more ESXi hosts changed, or several distinct preparation actions, inside 15 minutes is the ransomware pattern. Legitimate patch/maintenance activity usually shows one or two actions per host with an expected maintenance window.

**On-box checks (ESXi, vCenter appliance):** `esxcli system settings advanced list -o /User/execInstalledOnly` (expect 1); `esxcli network firewall get` (enabled); `esxcli system ssh get` / `vim-cmd hostsvc/get_ssh` state; `ls -la /tmp /var/tmp /var/run /etc/ssh/keys-root`; `esxcli software vib list` and `esxcli software vib signature verify`; `ps -c | grep -v -E "hostd|vpxa|..."` for unfamiliar processes; on VCSA, `ps aux`, `ss -tnp`, `/etc/systemd/system` and crontabs; compare VCSA file integrity against a fresh build. Take care not to alter evidence; capture first.

## 7. Checklist
**Scoping**
- [ ] Inventory vCenter, ESXi, Aria Operations versions and builds; compare against VMSA-2026-0006 fixes (CVE-2026-59310/59309) and the fixes for CVE-2026-123890, CVE-2026-41709 and CVE-2026-22719.
- [ ] Confirm whether vCenter or ESXi management is reachable from the internet, user VLANs or VPN pools.
- [ ] Confirm ESXi and vCenter logs are forwarded to a SIEM or remote syslog (and that ESXi syslog is not local-only), retention ≥ 120 days.
- [ ] Get the change calendar for ESXi maintenance and SSH enablement; identify the legitimate admin jump hosts and accounts.
- [ ] Identify backup systems and where their credentials live (Veeam, Cohesity, Rubrik).

**Execution**
- [ ] Run Q1 and Q6; build a timeline of SSH, firewall, execInstalledOnly and snapshot actions per host.
- [ ] Run Q2; investigate every SSH login source outside the allowed list.
- [ ] Run Q3; check the outbound connections from management ranges.
- [ ] Run Q4 for admin-group changes; review vCenter permissions, roles and SSO identity sources.
- [ ] Run Q5; review endpoints that used ESXi/vCenter tooling.
- [ ] On each ESXi host and VCSA, run the on-box checks for `execInstalledOnly`, firewall, SSH state, unknown files and processes.
- [ ] Review vCenter web logs for path traversal requests since 2026-07-15 and any SSO anomalies.
- [ ] Check backup consoles for credential access, job deletion, repository deletion in the window.
- [ ] Review firewall rules: management ports (443, 22, 902, 5480, 9443) must be restricted to the jump hosts.

**Close-out**
- [ ] Record per host: SSH state, firewall state, execInstalledOnly, unknown files, first and last suspicious event.
- [ ] Hand confirmed indicators to detection engineering.
- [ ] Log outcome: Confirmed compromise / No evidence / Data gap (note hosts with local-only logs).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| SSH enabled on ESXi | A ticketed maintenance window; disabled again within hours | Multiple hosts within minutes, by a vCenter session from an unusual IP, left on |
| `execInstalledOnly` = 0 | Documented troubleshooting on one host, restored | Changed on several hosts, not restored, followed by new binaries |
| ESXi firewall disabled | Short test by the virtualization team | Disabled fleet-wide, by SSH from vCenter, followed by outbound connections |
| SSH from non-jump source | Admin on VPN with approval | User VLAN/server source, root login, multiple hosts |
| Outbound from mgmt VLAN | NTP, DNS, VMware update, backup target | Port 22 or odd port to public IP, large upload |
| Snapshot removal/power-off | Backup tool/maintenance by known service account | Bulk by an interactive account, with SSH enable and backup deletion |

## 9. If confirmed (first response)
- Isolate the management network; block inbound/outbound for vCenter and ESXi at the firewall; do not power off hosts before capturing memory/volatile state if feasible.
- Rotate vCenter SSO/AD admin credentials, `vpxuser`, ESXi root passwords and service accounts; remove unknown SSH keys and local users.
- Re-enable `execInstalledOnly`, lockdown mode and ESXi firewall; disable SSH; remove persistence (`reverse_ssh`, SystemBC); rebuild vCenter from a known-good appliance if compromised.
- Protect backups: disconnect and verify immutable/offline copies; rotate backup credentials.
- Check running VMs for encryption markers before restoring; restore only after the intrusion path is closed.
- Patch vCenter/ESXi/Aria to fixed builds.
- Engage IR; look upstream for the edge/VPN compromise that provided the credentials (H06, H07).

## 10. Detection engineering follow-up
- Analytic: SSH enablement or firewall disablement on ≥ 2 ESXi hosts in 15 minutes (Q1/Q6).
- Analytic: `execInstalledOnly` set to 0 anywhere; any ESXi `root` SSH login outside the allowed source set (Q2).
- Analytic: outbound from the management range to the internet on non-allowed ports (Q3).
- Analytic: AD group changes mapping to vSphere admin (Q4).
- Hardening: management network isolation and jump hosts with MFA; vCenter and ESXi not internet-reachable; patch to fixed builds; lockdown mode, `execInstalledOnly` enforced, ESXi SSH off by default with alerts; dedicated, non-AD-joined admin identities for virtualization where possible; remote syslog from ESXi/VCSA; immutable/offline backups with separate credentials; account for CVE-2026-41709 by adding network-side detection.

## 11. References
- https://tech-insider.org/vmware-vcenter-cve-2026-59310-zero-day-2026/
- https://www.decryptiondigest.com/blog/vmware-vcenter-cve-2026-59310-reverse-ssh-patch
- https://cloud.google.com/blog/topics/threat-intelligence/ransomware-ttps-shifting-threat-landscape
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://unit42.paloaltonetworks.com/active-exploitation-of-pan-os-cve-2026-0257/
