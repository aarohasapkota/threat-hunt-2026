# H30 — Kubernetes and container attacks: ingress-nginx annotation injection, container breakout, service-account token theft

| Field | Value |
|---|---|
| Hunt ID | H30 |
| Category | Cloud / SaaS |
| Priority | **P2** |
| Intel basis | ingress-nginx CVE-2026-1580, CVE-2026-24512, CVE-2026-24513, CVE-2026-24514 (Feb 2026; fixed 1.13.7 / 1.14.3) and CVE-2026-4342 annotation configuration injection (Mar 2026; fixed 1.13.9 / 1.14.5 / 1.15.1) [S]; Singapore CSA alert AL-2026-012; no confirmed in-the-wild exploitation found; Linux "Copy Fail" CVE-2026-31431 (2026-05-01; local root via page cache, crosses containers; fixed 6.18.22, 6.19.12, 7.0; Microsoft saw limited PoC-style use); runc CVE-2025-31133 / -52565 / -52881 (Nov 2025) breakouts [S]; Google Cloud Threat Horizons H1 2026: DPRK moving into cloud/K8s for crypto theft [S]; TeamPCP harvesting K8s secrets via backdoored Trivy. Refs: `research/05 §2.5, §2.1, §2.2`, `research/02 §14` (Copy Fail) |
| Intel confidence | Medium for CVEs (vendor/K8s security list; marked [S] in research); **Unverified:** "NGINX Rift CVE-2026-42945", "nginx-poolslip CVE-2026-9256" and the kernel escape chain that combines them come from one weak third-party article. Treat as unverified and do not prioritise. No 2026 runc/containerd CVE found |
| Preconditions | We run Kubernetes (EKS/AKS/GKE/self-managed) or Docker hosts. Ingress-nginx sections apply only if we run `ingress-nginx` (check `kubectl get pods -A -l app.kubernetes.io/name=ingress-nginx`). Copy Fail applies to Linux hosts/nodes with kernels older than the fixed builds |
| Time window | 2026-02-01 → today (ingress-nginx disclosure); Copy Fail from 2026-05-01; 30 days for audit-log retention if shorter |

## 1. Hypothesis
An adversary has exploited ingress-nginx annotation injection or an exposed workload, or has used stolen CI/K8s secrets (TeamPCP-style), to gain a foothold in a pod, and is escalating (privileged pods, hostPath, kernel/runc escape) and stealing service-account tokens and cluster secrets to reach cloud resources, which would be visible in the Kubernetes audit log as snippet/auth-url annotation changes, privileged pod creation, exec into ingress pods and secrets reads, plus node-level runc/containerd shells.

## 2. Threat intel summary
- **ingress-nginx (Feb-Mar 2026):** CVE-2026-1580, -24512, -24513, -24514 (fixed 1.13.7 / 1.14.3) and CVE-2026-4342 annotation configuration injection (fixed 1.13.9 / 1.14.5 / 1.15.1) [S]. Ingress annotations let a user with Ingress write permission inject nginx configuration, which can expose the controller's service-account secrets (cluster-wide secret read in default installs). Singapore CSA published AL-2026-012. The project is being retired, so patching is not guaranteed in future. No confirmed in-the-wild exploitation found.
- **Copy Fail CVE-2026-31431 (2026-05-01):** Linux kernel local root privilege escalation via page cache that crosses container boundaries. Fixed in 6.18.22, 6.19.12 and 7.0. Microsoft saw limited PoC-style use (`research/02`).
- **runc CVE-2025-31133, -52565, -52881 (Nov 2025) [S]:** container breakouts via mount/`/dev/console` symlink and `/proc` write races (technical overview by CNCF).
- **DPRK and cloud/K8s (Google Threat Horizons H1 2026) [S]:** moving into cloud/K8s for crypto theft; software vulnerability exploitation overtook credential abuse as the main initial vector.
- **TeamPCP:** the backdoored Trivy harvested K8s secrets and CI secrets (2026-03-19); stolen cluster creds feed K8s abuse.
- **Unverified:** "NGINX Rift CVE-2026-42945", "nginx-poolslip CVE-2026-9256" and a CVE-2026-31431-based escape chain are single-source (weak third-party article); do not rely on these.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | Exploit an exposed app or abuse Ingress write rights to inject nginx config via annotations (`*-snippet`, `auth-url`, `mirror-uid`) |
| 2 | Credential Access | T1552.007 Container API | Read the controller's service-account token and secrets, or `/var/run/secrets/kubernetes.io/serviceaccount/token` in any pod |
| 3 | Discovery | T1613 Container and Resource Discovery | `kubectl get pods,secrets,nodes -A`, `auth can-i --list`, cloud metadata (169.254.169.254) |
| 4 | Execution | T1609 Container Administration Command | `kubectl exec`/`attach` into the ingress controller or workload pods |
| 5 | Privilege Escalation | T1610 Deploy Container | Create a privileged pod / hostPID / hostPath `/` / hostNetwork pod |
| 6 | Privilege Escalation | T1611 Escape to Host | runc breakout or Copy Fail local root to the node |
| 7 | Privilege Escalation | T1068 Exploitation for Privilege Escalation | Kernel LPE (CVE-2026-31431) on the node or container sharing the kernel |
| 8 | Lateral Movement | T1078.004 Cloud Accounts | Use node IAM role / workload identity / stolen kubeconfig against cloud APIs (links to H27/H28) |
| 9 | Impact | T1496 Resource Hijacking | Deploy miners as DaemonSet/CronJob (DPRK/others), crypto-wallet theft |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Kubernetes audit log | EKS control plane logs (CloudWatch `/aws/eks/<cluster>/cluster`, `kube-apiserver-audit`), AKS `AKSAudit`/`AKSAuditAdmin` in `AzureDiagnostics`, GKE `cloudaudit` | 1-6 |
| Ingress controller logs | `kubectl logs -n ingress-nginx`, nginx error/access logs | 1 |
| Node/container runtime telemetry | Defender for Containers / Sysmon for Linux / auditd / Falco | 4-7 |
| Cloud audit | CloudTrail, AzureActivity | 8 |
| Admission/policy logs | Kyverno, OPA Gatekeeper, Pod Security Admission audit | 5 |
| Image/CI | Registry scans, GitHub audit | 1, 2 |
| Network | VPC flow logs, DNS | 8, 9 |

## 5. What to look for (detailed)
**Step 1 — ingress-nginx abuse**
- Version check: controller image tag below 1.13.7 (1.13 line), 1.14.3 (1.14 line) for the four February CVEs; below 1.13.9 / 1.14.5 / 1.15.1 for CVE-2026-4342. `kubectl get pods -n ingress-nginx -o jsonpath='{..image}'`.
- Audit log: `verb in (create, update, patch)` on `resource=ingresses` (group `networking.k8s.io`) where `requestObject.metadata.annotations` contains `nginx.ingress.kubernetes.io/configuration-snippet`, `server-snippet`, `auth-snippet`, `auth-url`, `auth-tls-*`, `mirror-uid`/`mirror-target`, `modsecurity-snippet`, `proxy-pass-params`, `fastcgi-*`. Look at the user: a developer account vs CI. Annotation values with `lua_`, `access_by_lua`, `content_by_lua`, `$(`, backticks, `;`, `}`, `location`, file paths `/var/run/secrets`, `/etc/nginx`.
- Ingress controller admission webhook (`ValidatingWebhookConfiguration ingress-nginx-admission`) exposed or called by non-API server clients; errors in the admission log with malformed config.
- Ingress controller log: nginx config reload errors (`nginx: [emerg]`), unusual `location` blocks.

**Step 2-3 — token theft and discovery**
- `secrets` `get`/`list` (all namespaces) by the ingress-nginx service account (`system:serviceaccount:ingress-nginx:ingress-nginx`) outside its normal watch; secrets requests with `userAgent` of `curl`, `python-requests`, `kubectl`.
- ServiceAccount token use from IPs outside the cluster/pod CIDR: audit `sourceIPs` not in node/pod ranges, `user.username` `system:serviceaccount:*`.
- `SelfSubjectAccessReview`/`SelfSubjectRulesReview` (`kubectl auth can-i --list`) created by service accounts that never ran them; `list nodes`, `list secrets -A`, `get configmaps -n kube-system` (aws-auth).
- Pod egress to `169.254.169.254` or Azure IMDS `169.254.169.254/metadata/identity/oauth2/token` from non-cloud-agent pods (IMDSv1 reads).

**Step 4-5 — exec and privileged pods**
- Audit `resource=pods`, `subresource=exec|attach|portforward`, `verb=create`, especially into `ingress-nginx`, `kube-system`, or pods outside the user's team namespace. `requestURI` containing `command=sh`, `command=bash`.
- Pod create with `securityContext.privileged: true`, `hostPID: true`, `hostNetwork: true`, `hostIPC: true`, `volumes.hostPath` of `/`, `/var/run/docker.sock`, `/proc`, `/etc`, `capabilities.add` `SYS_ADMIN`, `SYS_PTRACE`, `NET_ADMIN`, `allowPrivilegeEscalation: true`; images such as `alpine`, `busybox`, `ubuntu` with `sleep infinity`/`nsenter -t 1 -m -u -i -n` commands (`nsenter --target 1`), `chroot /host`.
- New `ClusterRoleBinding` to `cluster-admin`, `create` on `clusterrolebindings`/`rolebindings`, `serviceaccounts/token` (TokenRequest) creation, new SA tokens.
- DaemonSet/CronJob creation in `kube-system` or unusual namespaces with external container images from Docker Hub/GitHub packages, miner images (xmrig).

**Step 6-7 — breakout**
- Node-level (auditd/Sysmon for Linux/Falco): `runc`/`containerd-shim` spawning `sh`/`bash`; writes to `/proc/self/exe`, `/proc/sys/kernel/core_pattern`, `/proc/sysrq-trigger`; mounts or symlinks of `/dev/console` in a container rootfs (runc CVE-2025-31133 pattern); `mount` syscalls by container processes; new files in `/etc/cron*`, `/root/.ssh` from container PID namespaces; container processes with UID 0 on the host namespace (host PID ns).
- Copy Fail (CVE-2026-31431): kernel older than fixed builds; unprivileged process modifying page-cache of root-owned binaries (e.g. `su`, `sudo`, setuid binaries) then gaining uid 0; a non-root container process running `chmod u+s`; AF_ALG socket usage by unusual process (technique details are from the Linux kernel advisory; confirm with `research/02 §14`); process lineage `container process -> setuid binary -> root shell`.
- Node uname check: `uname -r` compared to 6.18.22 / 6.19.12 / 7.0 fixed versions or the distro's backport kernel (distros backport with different version numbers; check the vendor advisory).

**Step 8-9 — cloud pivot and miners**
- CloudTrail with `userIdentity.arn` containing the node role (`...-node-instance-role/i-...`) or an IRSA role calling IAM/S3/Secrets Manager for resources it never used; EKS `CreateAccessEntry`, `UpdateClusterConfig`. Azure: managed identity of the AKS kubelet performing ARM writes.
- High CPU DaemonSet/pods, outbound connections to mining pools (stratum ports 3333/4444/5555/14444), DNS to pool domains, containers named like `kube-system-xx` with unknown images.

## 6. Hunt queries
**Q1 — risky ingress annotations (KQL / AKS audit in Sentinel)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(60d)
| where Category in ("kube-audit","kube-audit-admin")
| extend Log = parse_json(log_s)
| where tostring(Log.objectRef.resource) == "ingresses" and tostring(Log.verb) in ("create","update","patch")
| extend Body = tostring(Log.requestObject.metadata.annotations)
| where Body has_any ("configuration-snippet","server-snippet","auth-snippet","auth-url","mirror-uid","modsecurity-snippet","access_by_lua","content_by_lua","/var/run/secrets")
| project TimeGenerated, User=tostring(Log.user.username), IP=tostring(Log.sourceIPs[0]), Ns=tostring(Log.objectRef.namespace), Name=tostring(Log.objectRef.name), Body
```
How to read: every snippet or auth-url annotation needs an owner. Values containing Lua directives, shell metacharacters or secret paths are likely exploit attempts for CVE-2026-1580/24512-24514/4342. For EKS, run the same filter in CloudWatch Logs Insights (`filter objectRef.resource="ingresses"`).

**Q2 — privileged or host-access pod creation (KQL)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(60d) and Category in ("kube-audit","kube-audit-admin")
| extend Log = parse_json(log_s)
| where tostring(Log.objectRef.resource) == "pods" and tostring(Log.verb) == "create" and isempty(tostring(Log.objectRef.subresource))
| extend Spec = tostring(Log.requestObject.spec)
| where Spec has_any ("\"privileged\":true","\"hostPID\":true","\"hostNetwork\":true","\"hostIPC\":true","docker.sock","\"path\":\"/\"","SYS_ADMIN","nsenter")
| project TimeGenerated, User=tostring(Log.user.username), Ns=tostring(Log.objectRef.namespace), Name=tostring(Log.objectRef.name), IP=tostring(Log.sourceIPs[0]), Spec
```
How to read: privileged pods outside system namespaces (CNI, CSI, monitoring) are the target; correlate with exec events (Q3).

**Q3 — exec/attach and secret reads by workload identities (KQL)**
```kql
AzureDiagnostics
| where TimeGenerated > ago(30d) and Category in ("kube-audit","kube-audit-admin")
| extend Log = parse_json(log_s)
| extend User=tostring(Log.user.username), Res=tostring(Log.objectRef.resource), Sub=tostring(Log.objectRef.subresource), Verb=tostring(Log.verb)
| where (Res=="pods" and Sub in ("exec","attach","portforward")) or (Res=="secrets" and Verb in ("get","list") and User startswith "system:serviceaccount:")
| summarize Count=count(), Namespaces=dcount(tostring(Log.objectRef.namespace)), IPs=make_set(tostring(Log.sourceIPs[0]), 10) by User, Res, Sub, Verb, bin(TimeGenerated, 1h)
| where Count > 20 or Namespaces > 3
| order by Count desc
```
How to read: service accounts listing secrets across namespaces (ingress controller SA reading secrets that are not its TLS secrets) or humans exec-ing into many pods. Check IPs outside pod/node CIDRs for token theft.

**Q4 — EKS audit via CloudWatch Logs Insights (run in AWS console)**
```
fields @timestamp, user.username, verb, objectRef.resource, objectRef.subresource, objectRef.namespace, sourceIPs.0
| filter (objectRef.resource = "pods" and objectRef.subresource in ["exec","attach"]) or (objectRef.resource = "clusterrolebindings" and verb = "create") or (objectRef.resource = "secrets" and verb in ["list","get"] and user.username like /^system:serviceaccount/)
| stats count() as c by user.username, verb, objectRef.resource, bin(1h)
| sort c desc
```
How to read: same logic as Q3 for EKS; add `sourceIPs.0` filters to find non-cluster sources.

**Q5 — host-level breakout indicators (Defender XDR / Linux devices)**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("runc","containerd-shim","containerd-shim-runc-v2","dockerd")
| where FileName in~ ("sh","bash","nsenter","chroot","mount","insmod","curl","wget")
| where ProcessCommandLine has_any ("nsenter","--target 1","chroot /host","core_pattern","/proc/self/exe","/dev/console","docker.sock")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
```
How to read: runtime processes spawning shells with host-escape arguments are suspicious unless it is a known debug session. Also hunt kernel version vs fixed builds for Copy Fail with `DeviceInfo | where OSPlatform has "Linux"` plus inventory.

**Q6 — Splunk: Kubernetes audit privileged pod and RBAC changes**
```spl
index=k8s sourcetype="kube:apiserver:audit" 
  ((objectRef.resource=pods verb=create) OR (objectRef.resource IN (clusterrolebindings,rolebindings) verb=create) OR (objectRef.resource=ingresses verb IN (create,update,patch)))
| eval body=coalesce('requestObject.spec', 'requestObject.metadata.annotations')
| where match(body,"(?i)privileged\":true|hostPID|docker\.sock|configuration-snippet|server-snippet|auth-url|cluster-admin")
| table _time user.username sourceIPs{} objectRef.namespace objectRef.name objectRef.resource verb
```
How to read: shows privilege-granting or config-injecting changes. Source types differ by log shipper.

**On-node checks (no SIEM):** `kubectl get validatingwebhookconfigurations`; `kubectl get ingress -A -o json | jq -r '.items[] | select(.metadata.annotations|tostring|test("snippet|auth-url|mirror")) | .metadata.namespace+"/"+.metadata.name'`; `kubectl get pods -A -o json | jq '.items[]|select(.spec.containers[].securityContext.privileged==true)|.metadata.name'`; `kubectl get clusterrolebindings -o wide | grep cluster-admin`; `uname -r` on nodes; `crictl ps`.

## 7. Checklist
**Scoping**
- [ ] List clusters (EKS/AKS/GKE/self-managed) and confirm audit logging is on and retained at least 30 days (EKS `audit` log type; AKS `kube-audit`).
- [ ] Determine whether ingress-nginx is deployed and its version per cluster; record those below the fixed versions.
- [ ] Inventory node kernel versions and OS; mark nodes below the Copy Fail fixed builds or without the vendor backport.
- [ ] Confirm who can create/modify Ingress objects (RBAC) and whether admission policies restrict snippet annotations (`allow-snippet-annotations: false`).
- [ ] Confirm whether Pod Security Admission/Kyverno/Gatekeeper enforce baseline/restricted.

**Execution**
- [ ] Run Q1 / `kubectl` ingress annotation sweep; document every snippet/auth-url annotation and owner.
- [ ] Run Q2 / Q6; list all privileged, hostPath, hostPID pods outside approved system namespaces.
- [ ] Run Q3 / Q4; review exec events into ingress-nginx and kube-system, and SA secret listing.
- [ ] Check ServiceAccount token use from IPs outside cluster ranges (audit `sourceIPs`).
- [ ] Run Q5 on nodes; review runtime-spawned shells and kernel-version exposure.
- [ ] Review `cluster-admin` bindings and TokenRequest creations since 2026-02-01.
- [ ] Review cloud audit (CloudTrail/AzureActivity) for node roles or IRSA/workload identity calling unusual APIs.
- [ ] Check running pods/DaemonSets for miners (CPU, stratum ports, unknown images).
- [ ] Check CI/CD for Trivy or KICS usage near 2026-03-19 and rotate kubeconfig/cluster secrets exposed to those runs.

**Close-out**
- [ ] Record: clusters reviewed, versions, risky annotations, privileged pods, findings.
- [ ] Open patch/upgrade tickets for ingress-nginx and kernels; consider migration off ingress-nginx.
- [ ] Hunt outcome logged: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Snippet / auth-url annotation | Platform team-owned ingress, static value, applied by CI | Applied by a developer account or SA, contains Lua, shell metacharacters or `/var/run/secrets` |
| Privileged pod | CNI/CSI/monitoring DaemonSet in kube-system, signed image | New namespace, generic image with `sleep`/`nsenter`, created interactively from external IP |
| Exec into ingress pod | SRE break-glass with ticket | Unknown user or SA, external source IP, followed by secret reads |
| SA token from external IP | Known CI runner using IRSA/OIDC | IP outside cluster/CI, token used for `secrets list -A` |
| Shell from runc/containerd-shim | Known debug container (kubectl debug) | `nsenter --target 1`, writes to core_pattern or `/proc/self/exe`, new host cron/ssh keys |
| Old kernel node | Backported distro kernel confirmed in vendor advisory | Unpatched kernel and unexpected setuid/root process in a container |

## 9. If confirmed (first response)
- Isolate the pod/node: cordon, apply a deny-all NetworkPolicy, snapshot the node disk, collect `kubectl get -o yaml` and audit logs before deleting.
- Revoke the stolen identity: delete/rotate the ServiceAccount tokens, bound tokens, rotate kubeconfig and cluster CA if control-plane credentials were exposed; rotate all secrets readable by the compromised SA.
- Remove attacker-created pods, DaemonSets, CronJobs, ClusterRoleBindings and ingress annotations.
- Upgrade ingress-nginx to a fixed release (or replace it); set `allow-snippet-annotations=false`; patch node kernels and runc/containerd.
- Check cloud audit logs for node-role/IRSA abuse and rotate cloud credentials (see H27/H28).
- Rebuild affected nodes from a clean image; re-pull images by digest.
- Review the registry and CI for tampered images.

## 10. Detection engineering follow-up
- Rule: Ingress create/update with snippet/auth-url annotations by a non-platform identity.
- Rule: privileged/hostPath/hostPID pod created outside allow-listed namespaces.
- Rule: `pods/exec` into ingress-nginx or kube-system; SA `secrets list` across namespaces.
- Rule: SA token used from non-cluster IP.
- Rule: runtime-spawned `nsenter`/`chroot /host`.
- **Hardening:** upgrade or replace ingress-nginx; disable snippet annotations; restrict Ingress RBAC; Pod Security Admission `restricted`; block hostPath/privileged with Kyverno/Gatekeeper; short-lived bound SA tokens, `automountServiceAccountToken: false`; IMDSv2 with hop limit 1 / workload identity; patch kernels and container runtimes; runtime detection (Falco/Defender for Containers); image pinning by digest and SHA-pinned CI actions.
- **Unverified items:** keep "NGINX Rift" / "nginx-poolslip" on a watch list only until a primary advisory exists.

## 11. References
- https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-012/
- https://groups.google.com/g/kubernetes-security-discuss/c/iuFRvvKMMwg
- https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/
- https://www.helpnetsecurity.com/2026/03/11/google-cloud-environments-cyber-threats-report/
- https://www.wiz.io/blog/cloud-threat-highlights-h1-2026
- https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild
- Copy Fail CVE-2026-31431 entry in `research/02 §14`
