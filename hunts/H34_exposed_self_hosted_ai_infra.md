# H34 — Exploitation of exposed self-hosted AI/ML infrastructure (Langflow, LiteLLM, n8n, Ray, Ollama, ComfyUI)

| Field | Value |
|---|---|
| Hunt ID | H34 |
| Category | AI |
| Priority | **P1** |
| Intel basis | Langflow: CVE-2026-33017 (CVSS 9.3) exploited ~20 h after 2026-03-17 disclosure; CVE-2026-0768 (9.8) RCE exploited ~Sep 2026; CVE-2026-9198 added to CISA KEV 2026-08-05; also CVE-2026-0769, CVE-2026-5027, CVE-2025-3248; CSA counts ~12 exploited Langflow flaws in 2026, VulnCheck 15,000+ successful attempts. 2026 KEV adds for Langflow x4, LiteLLM x4, n8n, Marimo, Ray, MLflow, GPUStack, Kestra. ComfyUI: 1,000+ exposed instances with malicious custom nodes and miners (Censys, Mar 2026). NadMesh Go botnet (Jul 2026) hunts ComfyUI, Ollama, n8n, Open WebUI, Langflow, Gradio via Shodan. Ollama CVE-2026-7482 "Bleeding Llama" (CVSS 9.1; details not read, unverified); 54.8% of sampled exposed Ollama servers showed third-party use (CSA 2026-11-30). Refs: `research/05 §3.1, §3.2, §2.2`, `research/02 §1` (KEV observations, rows for AI/dev tooling) |
| Intel confidence | High for Langflow KEV entries (CISA) and the fact of mass exploitation; Medium for other KEV AI tools (named in a list, CVE IDs not given in research); Low for Ollama CVE-2026-7482 (unverified) and the NadMesh key count (self-reported) |
| Preconditions | We run, or any team might have spun up, self-hosted AI tooling (Langflow, LiteLLM proxy, n8n, Marimo, Ray, MLflow, GPUStack, Ollama, ComfyUI, Open WebUI, Gradio) on VMs, containers, GPU boxes or cloud instances, especially with a public IP or an internet-reachable security group. Skip only if an asset inventory and external scan confirm none exist |
| Time window | 2026-03-01 → today (Langflow CVE-2026-33017 exploitation began ~2026-03-18). Network exposure history as far back as flow logs allow |

## 1. Hypothesis
An internet-reachable AI/ML service in our estate (Langflow, LiteLLM, n8n, Ray, MLflow, Ollama, ComfyUI or similar) has been exploited or abused through an unauthenticated RCE, an unauthenticated API, or a malicious custom node. The attacker now runs commands as the service account, steals the AI provider API keys, cloud credentials (including from the instance metadata service) and workflow secrets it holds, and may run a miner or use the host as a proxy node. This would be visible as external requests to known vulnerable endpoints, the AI service process spawning `sh`/`curl`/`python -c`, reads of environment/`.env` files, IMDS access from the container, new cloud API activity from the host's role, and GPU/CPU spikes with mining-pool connections.

## 2. Threat intel summary
- **Langflow:** CVE-2026-33017 (9.3) was exploited about 20 hours after disclosure on 2026-03-17. CVE-2026-0768 (9.8) RCE was exploited around September 2026. CVE-2026-9198 was added to KEV on 2026-08-05. Others: CVE-2026-0769, CVE-2026-5027 and CVE-2025-3248. CSA says this is about the 12th exploited Langflow flaw of 2026; VulnCheck counts 15,000+ successful attempts. CSA reports a zero-day used to harvest AI and cloud credentials. Target endpoints in reporting include `/api/v1/validate/code` and `/api/v1/build_public_tmp/*` (public flow build), plus custom component endpoints.
- **KEV additions for AI/dev tooling in 2026:** Langflow x4, LiteLLM x4, n8n, Marimo, Ray, MLflow, GPUStack, Kestra (research 02). The research does not list the CVE IDs for LiteLLM, n8n, Marimo, Ray, MLflow, GPUStack; pull them from CISA KEV before scoping versions.
- **ComfyUI:** Censys (Mar 2026) found 1,000+ exposed instances; attackers install malicious custom nodes through ComfyUI Manager and deploy XMRig/lolMiner and proxy botnet nodes.
- **NadMesh (Jul 2026):** Go botnet hunting ComfyUI, Ollama, n8n, Open WebUI, Langflow and Gradio found via Shodan; claims 3,811 AWS keys (self-reported, unverified).
- **Ollama:** CVE-2026-7482 "Bleeding Llama" CVSS 9.1, details not read (unverified). CSA (2026-11-30): 54.8% of Rapid7-sampled exposed Ollama servers showed third-party use. Sysdig (Jun 2026) saw an Ollama server used as the reasoning engine of an attacker framework.
- **Post-exploitation:** harvest of AI-provider keys and cloud credentials; AWS use of stolen keys within minutes to hours (Qualys sub-10-minute takeover; AWS cryptomining campaign with `ModifyInstanceAttribute disableApiTermination`); LLMjacking (Bedrock `InvokeModel` spikes). From research 05 §2.2.
- **Ports to watch:** 11434 (Ollama), 8188 (ComfyUI), 7860 (Gradio/Langflow), 5678 (n8n), 8265 (Ray dashboard). Langflow often runs on 7860, LiteLLM proxy on 4000 (default, from tool knowledge, not the research).

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Reconnaissance | T1595.002 Vulnerability Scanning | Scan for open 7860/5678/11434/8188/8265 and probe Langflow/LiteLLM/n8n/Ray endpoints from Shodan lists |
| 2 | Initial Access | T1190 Exploit Public-Facing Application | POST crafted code to `/api/v1/validate/code` or `/api/v1/build_public_tmp/<flow>`, or hit an unauthenticated Ray/MLflow/n8n API, for RCE |
| 3 | Execution | T1059.004 Unix Shell, T1059.006 Python | The service process (`python`, `uvicorn`, `node`) spawns `sh -c`, `curl`, `wget`, `python -c` |
| 4 | Persistence | T1505 Server Software Component (T1505.003 web-shell-like custom components), T1053.003 Cron | Add a malicious Langflow custom component or ComfyUI custom node; cron or systemd service for a miner |
| 5 | Credential Access | T1552.001 Credentials In Files, T1552.005 Cloud Instance Metadata API | Read `.env`, `LANGFLOW_*`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*` env vars; curl `169.254.169.254` for role credentials |
| 6 | Discovery / Lateral | T1078.004 Cloud Accounts, T1580 Cloud Infrastructure Discovery | Use stolen keys: `GetCallerIdentity`, `ListBuckets`, `ListRoles`, enumerate Bedrock/SageMaker |
| 7 | Impact | T1496 Resource Hijacking | Deploy XMRig/lolMiner on GPU hosts; use stolen LLM keys (LLMjacking); proxy botnet node |
| 8 | Command and Control / Exfiltration | T1071.001 Web Protocols, T1567 Exfiltration Over Web Service | Beacon from the host, upload flow definitions, workflow credentials and model data |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Asset inventory and external attack-surface scan | CMDB, cloud inventory, Shodan/Censys, `DeviceNetworkInfo` | 1 |
| Web/proxy/WAF/reverse-proxy logs | `CommonSecurityLog`, nginx/ALB logs, `W3CIISLog` | 1, 2 |
| Cloud network | VPC/NSG flow logs, Security Groups config | 1, 2 |
| Host process/network telemetry | `DeviceProcessEvents`, `DeviceNetworkEvents`, Sysmon for Linux, auditd, container runtime logs | 3, 4, 5, 7, 8 |
| Container/K8s | K8s audit log, container logs | 3, 4 |
| Cloud audit | `AWSCloudTrail`, `AzureActivity`, GuardDuty | 5, 6, 7 |
| Billing/usage | Bedrock / OpenAI / Azure OpenAI usage, GPU utilisation metrics | 7 |

## 5. What to look for (detailed)
**Step 1 — exposure inventory (do first)**
- Hosts listening on 11434, 8188, 7860, 5678, 8265, 4000, 5000 (MLflow default), 8000, 3000, plus any container image whose name contains `langflow`, `litellm`, `n8n`, `ollama`, `comfyui`, `ray`, `mlflow`, `gpustack`, `marimo`, `open-webui`. Use `ss -tlnp`, `docker ps`, `kubectl get svc -A`, cloud security group rules with `0.0.0.0/0` on those ports.
- External view: scan our public ranges and cloud IPs for those ports and for HTTP banners/titles (Langflow, ComfyUI, Open WebUI, n8n, Ray Dashboard). Anything that answers is in scope.
- Versions: record each product version against the vendor/CISA advisory for the 2026 CVEs. Langflow versions affected by CVE-2026-33017/0768/9198 should come from the CISA KEV/vendor advisory (not in the research).

**Step 2 — exploit requests**
- Langflow paths: `POST /api/v1/validate/code`, `POST /api/v1/build_public_tmp/{flow_id}/flow`, `/api/v1/custom_component`, `/api/v1/login` (unauthenticated login/auto-login settings), `/api/v1/store` as relevant. Body contains Python source with `exec(`, `__import__`, `os.system`, `subprocess`, `eval`, `compile`, function decorators or default-argument code (the code validator parses and runs code).
- Other: n8n `POST /rest/...`, `/webhook/` calls with expression injection; Ray `POST /api/jobs/` on 8265 (job submit = RCE) from non-corporate IPs; MLflow `/api/2.0/mlflow/...` plus unauthenticated artifact paths; Ollama `POST /api/pull`, `/api/create` with attacker-controlled model references, `GET /api/tags` scans; ComfyUI `POST /prompt`, `/manager/*` (ComfyUI Manager install of custom nodes); Gradio `/queue/join`, `/run/predict`.
- Source IPs that are hosting providers, Tor exits, or scanners; a burst of 404/422/500 against the AI paths followed by a 200 and a spike in response size; user agents `python-requests`, `curl`, `Go-http-client`, `zgrab`, `Nuclei`.

**Step 3/4 — host behaviour**
- Process lineage: `langflow`/`uvicorn`/`gunicorn`/`python` (or `node` for n8n, `ray::` workers, `ollama serve`, `python main.py` for ComfyUI) → `sh`/`bash` → `curl`/`wget`/`python -c`/`base64 -d`/`chmod +x`. Container variant: `containerd-shim` → app → `sh`.
- File writes: new files in `/tmp`, `/dev/shm`, `/var/tmp`, `~/.cache`, ComfyUI `custom_nodes/` directory (new directories or `.py` files not from your image), Langflow `~/.langflow/` components, n8n `~/.n8n/` node folders; new cron entries, systemd units, `authorized_keys` changes.
- Miner behaviour: processes named `xmrig`, `lolMiner`, `kinsing`-style random names with `--donate-level`, `stratum+tcp://`, `-o pool.`, GPU util at 100% with no scheduled job; outbound to mining pool ports 3333/4444/5555/7777/14444.

**Step 5/6 — credential theft and cloud pivot**
- Reads of `/proc/self/environ`, `.env`, `~/.aws/credentials`, `printenv`, `env` by the AI service's child processes. Requests from the host or container to `169.254.169.254` (IMDSv1 `GET /latest/meta-data/iam/security-credentials/`; IMDSv2 `PUT /latest/api/token`) — a container that has no business with IMDS reaching it is the sign. Azure: `169.254.169.254/metadata/identity/oauth2/token`, GCP: `metadata.google.internal`.
- CloudTrail: role session of the AI host calling `GetCallerIdentity`, `ListBuckets`, `ListSecrets`, `GetSecretValue`, `ListRoles`, `DescribeInstances`, `GetCostAndUsage` from an IP outside our VPC/NAT (use of exfiltrated creds from a new IP) — Qualys and AWS reports show miners within ~10 min. `RunInstances` in unused regions, `ModifyInstanceAttribute` with `disableApiTermination=true`, `CreateRole`/`AttachRolePolicy`, Bedrock `InvokeModel` spikes (LLMjacking), SageMaker/Lightsail launches. GuardDuty `CryptoCurrency:*` and `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.*` findings.
- LiteLLM proxy: master key use, new virtual keys, spend spikes by one key, requests from new IPs; LiteLLM holds many provider keys, so its database is a prize.

## 6. Hunt queries
**Q1 — external requests to Langflow and other AI endpoints (KQL / Sentinel, reverse proxy or WAF logs)**
```kql
let aiPaths = dynamic(["/api/v1/validate/code","/api/v1/build_public_tmp","/api/v1/custom_component","/api/jobs/","/api/pull","/api/create","/prompt","/manager/","/queue/join"]);
CommonSecurityLog
| where TimeGenerated > ago(270d)
| where RequestURL has_any (aiPaths)
| extend Method = tostring(RequestMethod)
| summarize Requests=count(), Paths=make_set(RequestURL,15), Codes=make_set(DeviceCustomString2,10), First=min(TimeGenerated), Last=max(TimeGenerated)
          by SourceIP, DestinationHostName
| order by Requests desc
```
How to read it: field names for URL, method and status differ by device (use `RequestURL`, `DeviceCustomString*`, `EventOutcome` as available). A source IP that hits `validate/code` or `build_public_tmp` and is not our scanner or developer is suspect. Any 200 response followed by a process event on the destination host (Q2) is a likely exploit. For hosts without a proxy, use cloud flow logs on the listed ports.

**Q2 — AI service spawning shells or downloaders (KQL / Defender XDR for Linux)**
```kql
DeviceProcessEvents
| where Timestamp > ago(270d)
| where InitiatingProcessCommandLine has_any ("langflow","litellm","uvicorn","gunicorn","n8n","ray::","raylet","ollama","comfyui","main.py --listen","mlflow","gpustack","marimo")
| where FileName in~ ("sh","bash","dash","curl","wget","python","python3","nc","ncat","chmod","base64","perl","busybox")
| where ProcessCommandLine has_any ("curl ","wget ","base64 -d","| sh","| bash","/dev/tcp","169.254.169.254","python -c","chmod +x","nohup","crontab","xmrig","stratum","/tmp/","/dev/shm/")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp asc
```
How to read it: AI frameworks sometimes run `sh` to install dependencies (`pip`), but not `curl | sh`, `base64 -d` or IMDS calls. First hit time ± minutes is the start of the compromise; search Q1 for the preceding request.

**Q3 — IMDS access and mining-pool connections from AI hosts (KQL / Defender XDR)**
```kql
let aiHosts = DeviceProcessEvents | where Timestamp > ago(30d) | where InitiatingProcessCommandLine has_any ("langflow","litellm","n8n","ollama","comfyui","ray","mlflow") | distinct DeviceId;
DeviceNetworkEvents
| where Timestamp > ago(270d) and DeviceId in (aiHosts)
| where RemoteIP == "169.254.169.254" and InitiatingProcessFileName !in~ ("aws","amazon-ssm-agent","cloud-init","waagent")
   or RemotePort in (3333,4444,5555,7777,14444,14433)
   or RemoteUrl has_any ("pool.","xmr","nanopool","hashvault","supportxmr","minexmr")
| summarize Conns=count(), Ports=make_set(RemotePort,10), Urls=make_set(RemoteUrl,10) by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Conns desc
```
How to read it: IMDS calls by `python`/`node`/`curl` within an AI service tree indicate credential theft attempts (confirm whether the app legitimately uses an instance role via boto3). Mining ports or pool names are conclusive. Combine with GPU utilisation metrics.

**Q4 — CloudTrail: AI host role used from outside our network, and cryptojacking indicators (KQL / Sentinel)**
```kql
let aiRoles = dynamic(["langflow","litellm","n8n","ollama","comfy","gpu","ai-","ml-"]); // tune to role/instance naming
let ourIps = dynamic([]); // NAT / VPC egress
AWSCloudTrail
| where TimeGenerated > ago(270d)
| where (UserIdentityArn has_any (aiRoles) or UserIdentityPrincipalid has_any (aiRoles))
| where SourceIpAddress !in (ourIps) and SourceIpAddress !endswith "amazonaws.com"
| where EventName in ("GetCallerIdentity","ListBuckets","ListSecrets","GetSecretValue","ListRoles","DescribeInstances","RunInstances","ModifyInstanceAttribute","CreateRole","AttachRolePolicy","CreateAccessKey","InvokeModel","InvokeModelWithResponseStream","StartInstances")
| summarize Calls=count(), Events=make_set(EventName,15), Regions=make_set(AWSRegion,10) by UserIdentityArn, SourceIpAddress
| order by Calls desc
```
How to read it: role credentials taken from IMDS and replayed from an external IP show up as the same session ARN with a foreign source IP. `RunInstances` in regions you do not use, `disableApiTermination` changes and Bedrock invocations from external IPs match the miner/LLMjacking pattern.

**Q5 — Splunk: inbound exposure and exploit requests**
```spl
(index=proxy OR index=waf OR index=nginx) earliest=-270d
  (uri_path="/api/v1/validate/code" OR uri_path="/api/v1/build_public_tmp*" OR uri_path="/api/v1/custom_component" OR uri_path="/api/jobs/*" OR uri_path="/api/pull" OR uri_path="/prompt")
| stats count values(uri_path) as paths values(status) as status values(http_user_agent) as ua min(_time) as first max(_time) as last by src_ip, dest
| where count > 0
| sort - count
```
How to read it: same as Q1. Add `status=200` rows first. Compare `src_ip` against known scanners (Shodan, Censys ranges) and our own test tooling.

**On-box check (Linux AI host)**
```bash
ss -tlnp | grep -E ':(11434|8188|7860|5678|8265|4000|5000)\b'
docker ps --format '{{.Names}} {{.Image}} {{.Ports}}' | grep -Ei 'langflow|litellm|n8n|ollama|comfy|ray|mlflow|gpustack'
find / -xdev -newermt 2026-03-01 \( -path '*/custom_nodes/*' -o -path '*/.langflow/*' -o -path '*/.n8n/*' \) -type f -name '*.py' 2>/dev/null | head -100
crontab -l; ls -la /etc/cron.* /tmp /dev/shm; ps aux | grep -Ei 'xmrig|lolminer|stratum' | grep -v grep
```
How to read it: unexpected `.py` in `custom_nodes` or `.langflow` components, unknown cron entries, files in `/tmp` and `/dev/shm`, and listeners on internet-facing interfaces without a reverse proxy and auth are the findings.

## 7. Checklist
**Scoping**
- [ ] Build the inventory of all AI/ML services (cloud, on-prem, containers, laptops forwarding ports) and owners; run an external scan of our public IPs and cloud accounts.
- [ ] Record product and version for each; match against 2026 KEV/vendor advisories for Langflow, LiteLLM, n8n, Marimo, Ray, MLflow, GPUStack, Ollama, ComfyUI.
- [ ] Confirm which hosts have an IAM role, mounted secrets or provider API keys, so blast radius is known.
- [ ] Confirm log availability: reverse proxy/WAF, flow logs, EDR on Linux, CloudTrail with data events where needed.

**Execution**
- [ ] For every internet-reachable instance, check authentication is enabled and that it is not exposed directly (should be behind SSO proxy or VPN).
- [ ] Run Q1/Q5 for requests to the exploit paths from external IPs since 2026-03-01.
- [ ] Run Q2 on every AI host; manually review any shell, downloader, base64 or IMDS execution.
- [ ] Run Q3 for IMDS access and mining-pool connections; check GPU utilisation history for unexplained sustained load.
- [ ] Run Q4 and review GuardDuty for `InstanceCredentialExfiltration` and `CryptoCurrency` findings.
- [ ] Check ComfyUI `custom_nodes` and Langflow custom components against the container image; look at modification times.
- [ ] Review LiteLLM and other gateway key stores for new virtual keys, spend spikes and requests from new IPs.
- [ ] Check provider usage (OpenAI, Anthropic, Bedrock, Azure OpenAI) for unexplained spend or new IPs.
- [ ] Check Ollama: `ollama list`, exposed 11434, unexpected models, third-party use in logs.

**Close-out**
- [ ] Record: instances exposed, instances exploited, secrets held, credentials rotated.
- [ ] Remove public exposure, patch or retire each instance; get owner sign-off.
- [ ] Hand detection ideas to engineering (section 10).
- [ ] Log the outcome: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Requests to `/api/v1/validate/code` | From a developer using the Langflow UI on an internal IP | External IP, hosting ASN, body includes `exec`/`os.system`/`subprocess`, followed by child processes |
| AI service spawns `sh` | `pip install`/`npm install` of a component at build or deploy time | `curl | sh`, `base64 -d`, `python -c`, `/dev/tcp`, writes under `/tmp` or `/dev/shm` |
| Access to `169.254.169.254` | App uses an instance role via the SDK and is documented | `curl` or `python` from the AI app's tree, container without a role need, followed by cloud API use from an external IP |
| Exposed 11434/8188/7860/5678/8265 | Internal network only, behind SSO or VPN | Reachable from the internet, no auth, unknown version, any outbound mining pool connection |
| GPU/CPU spike | Scheduled training/inference job with owner ticket | Sustained 100% with no job, unfamiliar process name, mining ports |
| New custom node/component | Pulled from your image/repo with a reviewed commit | Created at runtime by the service user, not in image, recent mtime, calls `os.system` or network |

## 9. If confirmed (first response)
- Block the instance from the internet (security group or firewall) and snapshot the disk/memory before changes.
- Rotate everything the process could read: `.env` values, AI provider keys (OpenAI, Anthropic, Bedrock), LiteLLM master and virtual keys, database passwords, n8n credentials, cloud access keys. Revoke the instance role sessions (IAM deny policy with `aws:TokenIssueTime`) and review CloudTrail from the first exploit request.
- Enforce IMDSv2 with hop limit 1 on the instance so containers cannot read role credentials.
- Remove miners, malicious nodes/components, cron/systemd persistence; rebuild from a clean image rather than cleaning in place.
- Check for lateral movement: other instances reachable from the host, secrets stores, data buckets.
- Review billing and provider usage for abuse and request refunds if needed.
- Patch to a fixed version, or take the service offline until it is behind authentication.

## 10. Detection engineering follow-up
- Analytic rule: external request to Langflow `validate/code` or `build_public_tmp` with a 200 response; Ray `/api/jobs` from non-corporate IPs.
- Analytic rule: AI service process tree spawning shell/downloader or IMDS access.
- Analytic rule: AI host role session used from external IP (Q4); GuardDuty exfiltration findings routed to SOC.
- Analytic rule: outbound mining-pool connections from any GPU host.
- **Hardening:**
  - Never expose these services directly; put them behind SSO reverse proxy or VPN, turn authentication on, disable Langflow auto-login and public flow build unless needed.
  - Enforce IMDSv2, hop limit 1; least-privilege roles for AI hosts; move provider keys to a secrets manager with scoped, rotatable keys.
  - Subscribe to CISA KEV and vendor advisories for these products; patch within days given 20-hour exploitation (CVE-2026-33017).
  - Restrict ComfyUI Manager and custom nodes to an allow-list; run containers read-only, non-root, with egress allow-listing.
  - Maintain the AI service inventory and run a recurring external scan for the ports above.

## 11. References
- https://darkreading.com/vulnerabilities-threats/critical-langflow-flaw-exploited-attacks-rise
- https://www.vulncheck.com/blog/pwning-the-ai-stack
- https://labs.cloudsecurityalliance.org/research/csa-research-note-langflow-sustained-exploitation-20260830-c/
- https://thehackernews.com/2026/04/over-1000-exposed-comfyui-instances.html
- https://blog.xlab.qianxin.com/nadmesh-botnet-analysis-a-product-grade-threat-for-the-ai-service-era-en/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ollama-third-party-occupation-2026/
- https://aws.amazon.com/blogs/security/cryptomining-campaign-targeting-amazon-ec2-and-amazon-ecs
- https://blog.qualys.com/product-tech/2026/07/27/the-sub-10-minute-cloud-takeover-how-exposed-iam-keys-misconfiguration-and-ai-are-rewriting-the-rules-of-cloud-breaches
- CISA KEV catalogue entries for the Langflow, LiteLLM, n8n, Marimo, Ray, MLflow, GPUStack CVEs (see `research/02` observations)
