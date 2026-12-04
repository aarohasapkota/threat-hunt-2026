# H13 — Linux servers: SSHole, Copy Fail, GRIDTIDE, AUR rootkit and telnetd

| Field | Value |
|---|---|
| Hunt ID | H13 |
| Category | Server/Linux |
| Priority | **P2** (P1 for any internet-exposed Alpine/musl host) |
| Intel basis | OpenSSH "SSHole" CVE-2026-123158 (sshd before 10.6p2 on musl without PAM, e.g. Alpine; KEV 2026-11-09; GreyNoise first success Nov 7; command execution, credential theft, persistence reported); Linux "Copy Fail" CVE-2026-31431 (KEV 2026-05-01; local root, page cache, crosses containers; fixed in 6.18.22, 6.19.12, 7.0; Microsoft saw limited PoC-style use); other 2026 kernel KEVs (CVE-2026-53362, -53266, -46300 and older); UNC2814 GRIDTIDE (GTIG 2026-02-26); Arch AUR hijack (from 2026-06-11); GNU InetUtils telnetd CVE-2026-24061 (KEV 2026-01-26). Refs: `research/02 §14`, `research/03 §2.1`, `research/05 §4.5` |
| Intel confidence | High for KEV facts; High for GRIDTIDE (GTIG, read); Medium for SSHole post-exploitation (secondary); Low for AUR campaign (single secondary source) and the other kernel CVEs (no detail) |
| Preconditions | We run Linux servers or containers. SSHole needs Alpine/musl sshd without PAM and exposed SSH. Copy Fail needs a kernel below the fixed versions, and matters most on container hosts/Kubernetes nodes and shared hosts. telnetd needs GNU InetUtils telnetd. AUR applies only if developers/build hosts run Arch. GRIDTIDE targets telecom/government-type Linux servers; skip if no such exposure. |
| Time window | 2026-01-01 → today; SSHole from 2026-11-01; AUR from 2026-06-11; Copy Fail from 2026-04-01 (exact first exploit date not in research) |

## 1. Hypothesis
An adversary has obtained shell access on a Linux server through SSHole (password bypass), a telnetd argument-injection flaw or stolen credentials, escalated to root with Copy Fail or another kernel KEV, and persisted with a systemd service, hidden binary or eBPF rootkit, using Google Sheets or similar legitimate APIs for C2 (GRIDTIDE). This would be visible as successful SSH logins that have no matching authentication, root escalation by non-privileged processes, unknown binaries in `/var/tmp`, new systemd units, outbound `sheets.googleapis.com` traffic from servers, and unexpected eBPF programs.

## 2. Threat intel summary
- **SSHole CVE-2026-123158:** OpenSSH sshd before 10.6p2 on musl libc without PAM (for example Alpine) allows a password authentication bypass. KEV 2026-11-09; GreyNoise saw first successful exploitation on Nov 7. Secondary reports mention command execution, credential theft and persistence after login. Many container images are Alpine-based.
- **Copy Fail CVE-2026-31431:** local root privilege escalation via the page cache that crosses container boundaries; KEV 2026-05-01; Microsoft observed limited PoC-style use.
- **Other kernel KEVs 2026:** CVE-2018-14634, CVE-2022-0492 (container escape class), CVE-2022-0995, CVE-2026-53362, CVE-2025-39964, CVE-2026-53266, CVE-2025-39682, CVE-2026-46300 (added 2026-01-26 to 10-28; no detail).
- **GRIDTIDE (UNC2814, PRC-nexus, active since 2017; 53 orgs in 42 countries, telecom and government):** C backdoor with **Google Sheets as C2** (cell A1 status, A2+ data; `batchClear` clears the first 1,000 rows A–Z; URL-safe Base64; needs a 16-byte key on the host); lateral movement via SSH; LOTL recon; **systemd persistence + `nohup`**; **SoftEther VPN Bridge**; binary `/var/tmp/xapt` (root shell on CentOS) disguised as a legacy Debian tool; targets PII endpoints. Initial access not stated. GTIG disrupted it 2026-02-26.
- **Arch Linux AUR:** 400+ orphaned packages hijacked from 2026-06-11; a **Rust infostealer** and, when run as root, a conditional **eBPF rootkit** (LinkPro family; original LinkPro research Synacktiv ~Oct 2025). Source single/secondary.
- **GNU InetUtils telnetd CVE-2026-24061** (argument injection, KEV 2026-01-26): remote login bypass class on exposed telnet.
- Gap: no exploit request details or IOC hashes/IPs for SSHole or Copy Fail in the research.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application / T1078 Valid Accounts | SSHole login to Alpine sshd with a valid username and no valid password; telnetd injection on legacy hosts; or `T1195` AUR package on dev/build host |
| 2 | Execution | T1059.004 Unix Shell | Interactive shell, `curl | sh` loaders |
| 3 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | Run Copy Fail PoC on an unpatched kernel to gain root, from host or from inside a container |
| 4 | Credential Access | T1552.004 Private Keys, T1003.008 /etc/passwd and /etc/shadow | Read `/etc/shadow`, SSH keys, cloud credentials in `~/.aws`, `~/.kube` |
| 5 | Persistence | T1543.002 Systemd Service, T1014 Rootkit | New unit in `/etc/systemd/system/` launched via `nohup`; eBPF rootkit hiding processes/files |
| 6 | Defense Evasion | T1036.005 Match Legitimate Name or Location, T1070.004 File Deletion | Binary `/var/tmp/xapt` posing as a Debian tool; delete logs |
| 7 | Command and Control | T1102.002 Bidirectional Communication (web service) | Beacon to Google Sheets API from the server; SoftEther VPN Bridge tunnel (T1572) |
| 8 | Lateral Movement | T1021.004 SSH | Use found keys and passwords to hop between Linux hosts; container escape to node |
| 9 | Collection / Exfiltration | T1005 Data from Local System, T1567 Exfiltration Over Web Service | Collect PII; send via the C2 channel |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Linux auth log | `/var/log/auth.log`, `/var/log/secure` (`Syslog` / Splunk `linux_secure`); Alpine: `/var/log/messages` | 1, 8 |
| auditd | `execve`, `bpf`, `init_module`, file watch rules | 2–6 |
| EDR for Linux | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` (Defender for Endpoint on Linux) | 2–8 |
| Container/K8s | runtime audit (Falco, Defender for Containers), `ContainerLog`, kube audit | 3, 8 |
| Network | proxy, DNS (`DnsEvents`), NetFlow | 7 |
| Package/build | AUR/`pacman` logs `/var/log/pacman.log`, build-host shell history | 1 |

## 5. What to look for (detailed)
**Inventory first**
- Hosts and container images running sshd on Alpine/musl (`apk info openssh`, `sshd -V`, image base `alpine`), version < 10.6p2; hosts with kernel below 6.18.22 / 6.19.12 / 7.0 (check distro backports instead of version only); hosts with `telnetd` from GNU InetUtils (`rpm -q inetutils-telnetd`, `dpkg -l inetutils-telnetd`, listening on 23); Arch systems.
- Internet exposure of TCP 22 and 23 per host.

**Step 1 — SSHole**
- sshd logs showing `Accepted password for <user> from <ip>` where the user never uses password auth (key-only users), the source is external or new, or there is no preceding `Failed password`; also `Accepted password` for a user whose password is locked (`!`/`*` in `/etc/shadow`) or for `root`.
- Logs with `PAM` entries are absent on musl-without-PAM hosts; absence of `pam_unix` lines next to `Accepted password` is normal there, so rely on user/IP baselines.
- Several different usernames each succeeding from one IP in short time. GreyNoise saw scanning shortly before; check firewall for SSH sweeps in early Nov 2026.
- telnetd: connections to port 23 and `login` invoked with an unexpected `-f <user>` argument (class of CVE-2026-24061; exact payload not in research). Any telnet use at all is suspect.

**Step 2–3 — execution and privilege escalation**
- Non-root session process chain that ends with a UID 0 process without `sudo`/`su`/`pkexec` ancestry (EDR: process with `AccountName=root` whose parent is a non-root user's shell or a compiled binary in `/tmp`, `/dev/shm`, `/var/tmp`, `$HOME`).
- Copy Fail is a page-cache attack: little in logs. Look for compiled PoC binaries or `gcc`/`cc` run on production servers, tools written to `/tmp`, then a shell with euid 0; changes to setuid binaries' in-memory content without file changes (checksum on disk matches but behaviour differs; compare `rpm -Va`/`debsums` and run the vendor's detection if available). Container side: a process in a container namespace gaining access to host files or new host processes after a container user executed unusual binaries.
- auditd `execve` of `unshare`, `nsenter`, `capsh`, `chroot` from container users.

**Step 4 — credential access**
- Reads of `/etc/shadow`, `/root/.ssh/*`, `~/.aws/credentials`, `~/.kube/config`, `/var/lib/docker`, `/proc/*/environ` by non-system processes.

**Step 5–6 — persistence and masquerading (GRIDTIDE, AUR)**
- File `/var/tmp/xapt` (named in GTIG report) and any executable in `/var/tmp`, `/dev/shm`, `/tmp` running as a service or long-lived process; binaries claiming to be Debian utilities on non-Debian hosts.
- New `.service` files in `/etc/systemd/system/`, `/usr/lib/systemd/system/`, `~/.config/systemd/user/` with `ExecStart` pointing to `/var/tmp`, `/tmp`, hidden dirs, or `nohup`; `systemctl enable` from non-admin sessions; `nohup <path> &` in shell history.
- SoftEther: processes or files named `vpnbridge`, `vpnserver`, `vpncmd`, `softether`, directory `/usr/local/vpnbridge`, new unit `vpnbridge.service`, listening on 443/992/5555/1194 by an unfamiliar binary.
- eBPF rootkit indicators: `bpftool prog list` / `bpftool link list` / `bpftool map list` showing programs attached to `getdents64`, `sys_enter`, `kprobe` or XDP/TC hooks that no sanctioned agent owns; auditd `syscall=bpf` from non-security processes; `/sys/fs/bpf` pinned objects; process in `/proc` that `ps` does not list (compare `ls /proc | grep -E '^[0-9]+$'` with `ps -e`).
- AUR: `pacman.log`/`yay`/`paru` installs of packages whose maintainer changed since 2026-06-11 (packages previously orphaned); `PKGBUILD`/`.install` scripts calling `curl`, `wget`, `base64`, writing to `/tmp`, executed during `makepkg`; Rust ELF binaries dropped in `~/.cache`, `~/.local/bin`.

**Step 7 — C2**
- Servers resolving or connecting to `sheets.googleapis.com`, `oauth2.googleapis.com` and `www.googleapis.com` — servers do not normally call Google Sheets. GRIDTIDE reads cell A1 and clears ranges with `batchClear`; URL pattern `/v4/spreadsheets/<id>/values:batchClear` and `.../values/...` (the Sheets API paths are standard). A regular beacon (fixed interval) from one process.
- SoftEther outbound to unfamiliar hosts, or inbound to the VPN Bridge.
- Outbound SSH from servers that do not usually initiate SSH (lateral movement).

## 6. Hunt queries
**Q1 — SSH password logins for key-only users or from rare sources (Sentinel Syslog / KQL)**
```kql
Syslog
| where TimeGenerated > ago(60d) and ProcessName =~ "sshd"
| where SyslogMessage startswith "Accepted password"
| parse SyslogMessage with "Accepted password for " User " from " SrcIP " port " *
| summarize Logins=count(), Hosts=make_set(Computer,10), First=min(TimeGenerated), Last=max(TimeGenerated) by User, SrcIP
| join kind=leftanti (
    Syslog | where TimeGenerated between (ago(120d) .. ago(60d)) and ProcessName =~ "sshd" and SyslogMessage startswith "Accepted password"
    | parse SyslogMessage with "Accepted password for " User " from " SrcIP " port " * | distinct User, SrcIP) on User, SrcIP
| order by First asc
```
How to read: new (user, source IP) pairs using password auth in the SSHole window. If the fleet is key-only, any `Accepted password` is a finding. Check the host runs Alpine/musl. Extend with `Failed password` counts for the same IP.

**Q2 — root processes spawned from non-root parents or temp paths (KQL / MDE Linux)**
```kql
DeviceProcessEvents
| where Timestamp > ago(120d) and OSPlatform has "Linux"
| where AccountName == "root" and InitiatingProcessAccountName != "root"
| where InitiatingProcessFileName !in~ ("sudo","su","pkexec","sshd","login","cron","crond","systemd","gdm-session-wor")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessFolderPath, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read: a user-level process that suddenly produces a root child without a sudo/su path indicates local privilege escalation (Copy Fail and other kernel KEVs). Triage by parent folder (`/tmp`, `/dev/shm`, home dir).

**Q3 — GRIDTIDE and SoftEther file/process artefacts (KQL)**
```kql
union
(DeviceFileEvents | where Timestamp > ago(330d) | where FolderPath has_any ("/var/tmp/","/dev/shm/") and (FileName =~ "xapt" or FileName has_any ("vpnbridge","vpnserver","vpncmd","softether"))
 | project Timestamp, DeviceName, Type="file", Detail=strcat(FolderPath,FileName), Proc=InitiatingProcessFileName),
(DeviceProcessEvents | where Timestamp > ago(330d) | where FileName =~ "xapt" or ProcessCommandLine has_any ("/var/tmp/xapt","vpnbridge","softether") or (ProcessCommandLine has "nohup" and ProcessCommandLine has_any ("/var/tmp","/dev/shm","/tmp/."))
 | project Timestamp, DeviceName, Type="proc", Detail=ProcessCommandLine, Proc=InitiatingProcessFileName),
(DeviceFileEvents | where Timestamp > ago(330d) | where FolderPath has_any ("/etc/systemd/system","/usr/lib/systemd/system",".config/systemd/user") and FileName endswith ".service"
 | project Timestamp, DeviceName, Type="unit", Detail=strcat(FolderPath,FileName), Proc=InitiatingProcessFileName)
| order by Timestamp asc
```
How to read: `xapt` and SoftEther names are direct GTIG hits. For `.service` creation, review every unit written by a non-package-manager process and read its `ExecStart`.

**Q4 — servers calling Google Sheets / Google APIs (KQL)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(120d) and OSPlatform has "Linux"
| where RemoteUrl has_any ("sheets.googleapis.com","docs.google.com/spreadsheets","oauth2.googleapis.com") or RemoteUrl endswith "googleapis.com"
| summarize Conns=count(), First=min(Timestamp), Last=max(Timestamp), Procs=make_set(InitiatingProcessFileName,10), Paths=make_set(InitiatingProcessFolderPath,10) by DeviceName
| order by Conns desc
```
How to read: only a handful of known hosts (monitoring/backup/GCP tools) should appear. An unknown binary or a `/var/tmp` path as the initiating process with periodic connections is GRIDTIDE-like. Check the connection interval for regularity.

**Q5 — eBPF and kernel-module activity (Splunk / auditd)**
```spl
index=linux sourcetype=linux_audit (type=SYSCALL (syscall=bpf OR syscall=init_module OR syscall=finit_module) OR type=EXECVE (a0="bpftool" OR a0="insmod" OR a0="modprobe"))
| stats count min(_time) as first values(exe) as exe values(auid) as auid values(comm) as comm by host
| where NOT match(exe,"(?i)(falco|tetragon|cilium|datadog|crowdstrike|sentinel|mdatp|systemd)")
| convert ctime(first)
```
How to read: `bpf()` calls from binaries outside our security/observability agents (exclude only after confirming each) are rootkit candidates. On a suspect host run `bpftool prog list` and compare to the agents' list.

**Q6 — SSH hop and lateral movement from servers (KQL)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(120d) and OSPlatform has "Linux" and RemotePort == 22 and ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName in~ ("ssh","sshpass","scp","sftp") or InitiatingProcessFileName !in~ ("ansible","ansible-playbook","python3","rsync")
| summarize Targets=dcount(RemoteIP), Conns=count() by DeviceName, InitiatingProcessAccountName, bin(Timestamp,1d)
| where Targets >= 5
| order by Targets desc
```
How to read: servers that do not run configuration management and SSH to ≥ 5 peers in a day suggest credential-reuse lateral movement.

## 7. Checklist
**Scoping**
- [ ] Inventory Alpine/musl sshd hosts and images (including containers) and their versions; mark internet-exposed ones.
- [ ] Inventory kernel versions, including container nodes, against 6.18.22 / 6.19.12 / 7.0 and distro backports.
- [ ] Find hosts running `telnetd`, anything on TCP 23, and any Arch/AUR users.
- [ ] Confirm auth log forwarding, auditd rules (execve, bpf), MDE Linux coverage and retention ≥ 120 days.

**Execution**
- [ ] Run Q1 on all Linux hosts, including Alpine containers' stdout logs if captured.
- [ ] Run Q2 and review each root-from-non-root chain.
- [ ] Run Q3 for `xapt`, SoftEther and new systemd units; review each unit's `ExecStart`.
- [ ] Run Q4; explain every server contacting Google APIs.
- [ ] Run Q5 and, on suspect hosts, `bpftool prog list`, `bpftool link list`, `ls /sys/fs/bpf`.
- [ ] Compare `ls /proc` PIDs vs `ps -e` on suspect hosts; run `rpm -Va` or `debsums -c`; check listening ports (`ss -tulpn`) for unexpected binaries.
- [ ] Run Q6 for unexpected SSH lateral movement; review `known_hosts` and authorized_keys changes since 2026-06.
- [ ] On build/dev hosts running Arch: list AUR packages installed since 2026-06-11 and compare with the published list of hijacked packages; check package maintainer changes.
- [ ] Check external telnet exposure with a port scan; capture telnetd logs.

**Close-out**
- [ ] Record per host: SSH exposure, kernel level, evidence of root escalation, persistence found.
- [ ] Hand IOCs (paths, unit names, hashes) to detection engineering.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (hosts without auditd/EDR).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| `Accepted password` on a musl/Alpine host | User is known to use password auth, from corporate IP | Key-only user, external/hosting IP, no failed attempts first, same IP across several users |
| Root child of user process | `sudo`/`pkexec`-style helper, known admin tool | Parent in `/tmp`, `/dev/shm`, home dir; compiler seen minutes before; no sudo log |
| Google API traffic from server | Known GCP/monitoring agent, fixed process path | Unknown binary, `/var/tmp` path, fixed beaconing interval, host has no GCP role |
| New systemd unit | Package-managed or config-management deployed | Written by interactive session, `ExecStart` in `/var/tmp` or hidden dir, `nohup` |
| `bpf()` calls | Security/observability agent we operate | Unknown binary, rootkit-like hooks on `getdents`, hidden processes |

## 9. If confirmed (first response)
- Isolate the host (network quarantine), keep memory; capture a disk image and `bpftool` output before reboot, because rootkits hide artefacts from the live system.
- Rotate all credentials and SSH keys reachable from the host (shadow hashes, `~/.ssh`, cloud and Kubernetes credentials); invalidate leaked secrets in CI.
- Rebuild the host from a clean image at a patched kernel/OpenSSH version; do not trust cleanup on a rooted host.
- Hunt for the same artefacts (`xapt`, units, SoftEther) and lateral SSH on peer hosts; for containers, rebuild images from a non-Alpine or patched base and redeploy nodes.
- Block C2 (unexpected Google API use from servers) at the proxy; restrict outbound from server segments.
- Remove telnet; patch OpenSSH to ≥ 10.6p2 and kernel to a fixed build.
- Notify legal if PII was accessible (GRIDTIDE targets PII endpoints).

## 10. Detection engineering follow-up
- Analytic: new (user, source) `Accepted password` for key-only users (Q1).
- Analytic: root process with non-root, non-sudo parent (Q2).
- Analytic: executable in `/var/tmp` or `/dev/shm` with network connections; new systemd unit by interactive session.
- Analytic: server → `sheets.googleapis.com` outside an allow-list (Q4).
- Analytic: `bpf()` syscall from unapproved binaries (Q5).
- **Hardening:**
  - Patch OpenSSH to ≥ 10.6p2, enable PAM or use glibc images; disable password authentication (`PasswordAuthentication no`); restrict SSH exposure to bastions.
  - Patch kernels to fixed builds; use seccomp/AppArmor and user namespaces restrictions for containers; keep nodes patched.
  - Remove telnetd; mount `/var/tmp` and `/dev/shm` `noexec`.
  - Egress allow-lists from servers; block Google Sheets API for server networks.
  - Restrict `bpf()` via `kernel.unprivileged_bpf_disabled=1` and signed-agent allow-lists; audit AUR use and pin package maintainers.

## 11. References
- https://bleepingcomputer.com/news/security/hackers-exploit-sshole-openssh-flaw-to-breach-linux-systems
- https://thehackernews.com/2026/05/cisa-adds-actively-exploited-linux-root.html
- https://securityaffairs.com/188521/apt/google-gtig-disrupted-china-linked-apt-unc2814-halting-attacks-on-53-orgs-in-42-countries.html
- https://dev.to/etairos/over-400-arch-linux-aur-packages-hijacked-to-deploy-infostealer-and-ebpf-rootkit-2ji0
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
