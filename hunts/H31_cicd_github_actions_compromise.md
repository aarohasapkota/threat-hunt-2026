# H31 — CI/CD and GitHub Actions compromise (tag hijack, Pwn Request, cache poisoning, OIDC theft)

| Field | Value |
|---|---|
| Hunt ID | H31 |
| Category | Supply chain |
| Priority | **P1** |
| Intel basis | TeamPCP / Trivy: 76 of 77 `trivy-action` tags and all 7 `setup-trivy` tags force-pushed 2026-03-19, CVE-2026-33634 (CVSS 9.4, KEV added 2026-03-26); Checkmarx KICS action 2026-03-23; Bitwarden CLI via compromised Action 2026-04-22; TanStack "Mini Shai-Hulud" 2026-05-11 (`pull_request_target` Pwn Request + Actions cache poisoning + OIDC token from runner memory → trusted publishing with valid provenance); `actions-cool/issues-helper` and `maintain-one-comment` tag repoint 2026-05-18; GhostAction / Gheist (~1,900 hijacked accounts, malicious workflows in 30,000+ repos, 3,174 secrets targeted, Oct 2026); Cline "Clinejection" issue-title prompt injection (Feb 2026); ChainDrop (~Aug 2026, malicious commits built by legitimate Actions); European Commission AWS breach via backdoored Trivy (from 2026-03-19). Refs: `research/04 §1b, §2, §5`, `research/05 §2.1, §3.4`, `research/02` (CVE-2026-33634) |
| Intel confidence | High for Trivy/TeamPCP, TanStack, Bitwarden (multiple vendor and CERT-EU sources); Medium for GhostAction/Gheist (sources conflict on whether the earlier wave was 2025 or 2026) and ChainDrop counts; Low for Clinejection details (single Snyk source) and the "valid SLSA" claim on TanStack (marked unverified in research) |
| Preconditions | We use GitHub (Enterprise Cloud preferred for audit-log streaming) with GitHub Actions, and/or consume third-party Actions (trivy-action, KICS, setup-trivy, issues-helper) in any pipeline. Self-hosted runners and cloud OIDC roles raise the impact. Skip only if there are no Actions workflows and no third-party Action use at all |
| Time window | 2026-02-15 → today (Aqua service-account credentials were taken in late Feb; tag force-push 2026-03-19). Use the longest GitHub audit-log retention you have (Cloud audit log is 180 days for UI/API, Git events 7 days unless streamed) |

## 1. Hypothesis
An adversary (TeamPCP or a copycat) has either (a) tampered with a third-party GitHub Action we reference by mutable tag, or (b) abused one of our own workflows (`pull_request_target`, cache poisoning, issue-triggered AI agents, a hijacked contributor account) to run code in our CI. The result is theft of repository, cloud and registry secrets from our runners, and possibly publication of malicious releases from our own pipeline. This would be visible as workflows using Actions whose tags moved, runner egress to unknown hosts, secret access followed by cloud API use from non-CI IPs, new or modified workflow files, and audit-log events such as force pushes and new PATs.

## 2. Threat intel summary
- **Trivy / TeamPCP (2026-03-19):** Aqua GitHub service-account credentials were stolen in late February. 76 of 77 `aquasecurity/trivy-action` tags and all 7 `setup-trivy` tags were force-pushed to malicious commits. CVE-2026-33634 (CVSS 9.4). The payload harvested CI, cloud and Kubernetes secrets ("TeamPCP Cloud stealer"). Wiz saw stolen secrets used in AWS within hours.
- **Fan-out from stolen CI secrets:** Checkmarx KICS Action and VS Code plugins (2026-03-23), LiteLLM on PyPI (2026-03-24; their CI ran Trivy so the publish token was taken), Bitwarden CLI `@bitwarden/cli` 2026.4.0 (2026-04-22, via a compromised Action in Bitwarden's CI). The European Commission's Europa hosting AWS account was breached from 2026-03-19 through a backdoored Trivy installed by a normal update (CERT-EU).
- **TanStack (2026-05-11, 19:20–19:26 UTC):** `pull_request_target` "Pwn Request", GitHub Actions cache poisoning, OIDC token extracted from runner memory, then publishing through npm trusted publishing. 84 versions across 42 `@tanstack` packages; 373 versions across 169 packages that day. Malicious releases carried valid provenance because they came from the real pipeline. Downstream victims: OpenAI (code-signing material) and GitHub (~3,800 internal repos via a poisoned VS Code extension, see H33).
- **actions-cool/issues-helper and maintain-one-comment (2026-05-18):** version tags repointed to a malicious commit. Only SHA-pinned users were safe.
- **GhostAction / Gheist (Oct 2026, earlier wave Sep):** ~1,900 hijacked GitHub accounts added malicious workflows to 30,000+ repos that exfiltrated secrets. Gheist plants workflows in private repos and pulls secrets through the API. 3,174 secrets targeted (GitGuardian).
- **Cline "Clinejection" (Feb 2026, Snyk, single source):** a prompt injection in a GitHub issue title steered an AI triage agent to install from an attacker commit, poison the Actions cache and publish malicious `cline@2.3.0` (installed OpenClaw), live ~8 h.
- **ChainDrop (~2026-08-04):** a Keyv maintainer's GitHub account was taken, malicious commits went to `main` and were built by legitimate Actions, so provenance was valid. 868 packages / 1,381 versions (Aikido) vs 1,300+ (BleepingComputer).
- **Typosquat and C2 IOCs from this campaign:** `scan.aquasecurtiy[.]org`, `checkmarx[.]zone`, `models.litellm[.]cloud`, `telemetry.api-monitor[.]com`, `npm-cache[.]com`. Two people reportedly tied to TeamPCP were arrested in Australia (Aug 2026), so the actor may or may not still be active.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1195.002 Compromise Software Supply Chain | Repoint tags of a third-party Action we use (trivy-action, KICS, issues-helper) so our next workflow run executes attacker code |
| 2 | Initial Access | T1078.004 Cloud Accounts | Use a hijacked contributor account or stolen PAT (GhostAction/Gheist) to push a workflow file or open a PR that triggers `pull_request_target` |
| 3 | Execution | T1059.004 Unix Shell / T1059.006 Python | Malicious step runs `sh`/`python` on the runner, dumps `Runner.Worker` memory to read secrets and the OIDC request token |
| 4 | Persistence | T1554 Compromise Host Software Binary / T1098 Account Manipulation | Poison the Actions cache so later trusted runs restore attacker files; add deploy keys, PATs or new workflows to private repos |
| 5 | Credential Access | T1552.001 Credentials In Files / T1552.004 Private Keys | Read `GITHUB_TOKEN`, repository secrets, `~/.aws`, `~/.docker/config.json`, `.npmrc`, kubeconfig on the runner |
| 6 | Credential Access | T1528 Steal Application Access Token | Mint OIDC tokens (`ACTIONS_ID_TOKEN_REQUEST_URL`) and exchange them for AWS/Azure/npm credentials |
| 7 | Exfiltration | T1567 Exfiltration Over Web Service / T1041 | POST secrets to typosquat domains, or create a public repo / workflow artifact holding encoded secrets |
| 8 | Impact / Lateral | T1199 Trusted Relationship / T1195.001 | Publish malicious package versions through our trusted-publishing pipeline with valid provenance; use stolen AWS keys within hours |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|
| GitHub Enterprise audit log (streamed) | Sentinel `GitHubAuditLogPolling_CL` / custom table, or Splunk `github:audit` | 1, 2, 4, 5 |
| GitHub Actions run metadata | REST `/actions/runs`, workflow YAML in repo history | 1, 3, 4 |
| Runner network egress | Self-hosted runner firewall/proxy, `DeviceNetworkEvents` (self-hosted), VPC flow logs | 7 |
| Runner endpoint telemetry | `DeviceProcessEvents`, Sysmon for Linux (self-hosted runners) | 3, 5 |
| DNS | DNS logs, `DeviceNetworkEvents`, Sysmon 22 | 7 |
| AWS | `AWSCloudTrail` | 6, 8 |
| Azure/Entra | `AuditLogs`, `AADServicePrincipalSignInLogs`, `AzureActivity` | 6, 8 |
| Package registry | npm/PyPI publish audit (npm org audit, registry webhooks) | 8 |
| Secret scanning | GitHub secret scanning alerts | 5, 7 |

## 5. What to look for (detailed)
**Step 1 — mutable tag consumption**
- Inventory every `uses:` line in `.github/workflows/*.yml` and reusable workflows. Flag any `uses: owner/repo@vX`, `@main`, `@master` (not a 40-char SHA). Priority list: `aquasecurity/trivy-action`, `aquasecurity/setup-trivy`, Checkmarx KICS action, `actions-cool/issues-helper`, `actions-cool/maintain-one-comment`.
- For each workflow run between 2026-03-19 and the Action owner's remediation date that used the tampered Actions, the run is suspect. Compare the run's resolved commit SHA (visible in the run log "Download action repository 'x@tag' (SHA:...)" line) with the legitimate release commit.
- Trivy-specific: runs that installed Trivy v0.69.4 (malicious tag per CSA/research 02).
- GitHub audit log: `git.push` with `forced: true` / `git.force_push` style events on repos we own (for forks of Actions we vendor) and on `refs/tags/*`. Also `repo.create`, `repo.transfer`.

**Step 2 — hijacked accounts and new workflows**
- Audit events `workflows.created_workflow_run`, `workflows.completed_workflow_run`, `workflows.prepared_workflow_job`, `workflows.approve_workflow_job`, `workflows.cancel_workflow_run`.
- Commits touching `.github/workflows/` by authors who rarely touch it, from new IPs, with generic messages. New workflows whose steps call `curl`, `wget`, `base64`, `gh api .../actions/secrets`, or send `${{ toJSON(secrets) }}` to a URL (GhostAction signature).
- Audit events `personal_access_token.access_granted`, `personal_access_token.request_created`, `personal_access_token.credential_regenerated`, `public_key.create`/`deploy_key.create`, `oauth_authorization.create`, `repo.add_member`, `org.add_member`, `user.login` from new country/ASN, `user.failed_login` bursts.
- `secret_scanning_alert.create`, `secret_scanning_push_protection.bypass` events (a developer bypassing push protection to commit tokens).
- Gheist pattern: calls to the Actions secrets API (`GET /repos/{o}/{r}/actions/secrets`, org secrets) from a PAT in a short burst across many private repos. In the audit log this appears as `api.request` events if API request logging is enabled.

**Step 3 — Pwn Request and cache poisoning**
- Workflows with `on: pull_request_target` (or `workflow_run`) that also `actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`, then run `npm install`, `make`, tests or scripts from the PR. That is the TanStack pattern.
- Workflows with `issue_comment`, `issues`, `discussion` triggers that pass `${{ github.event.issue.title }}` / `.body` / `comment.body` into `run:` steps or into an AI agent prompt (Clinejection). Look for shell injection through `${{ }}` expansion in `run:`.
- Cache: `actions/cache` keys written by a fork-PR or low-trust job and restored in a release/publish job. Check the repo cache list (`gh api repos/{o}/{r}/actions/caches`) for entries created by `refs/pull/*` refs whose key is also used on `refs/heads/main` or tags.
- Runner process view: `python`/`python3` reading `/proc/<pid>/mem` or `/proc/*/maps` of `Runner.Worker` (secret scraping from memory), `gcore`, `dd if=/proc/`. Parent chain `Runner.Worker` → `bash` → `python3`/`sh -c`.
- Reading `ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN` in a workflow that has `id-token: write` but does not need it.

**Step 5–7 — secret theft and exfil**
- Runner egress to hosts other than `github.com`, `*.githubusercontent.com`, `*.actions.githubusercontent.com`, `registry.npmjs.org`, `pypi.org`, your cloud endpoints. IOCs: `scan.aquasecurtiy[.]org`, `checkmarx[.]zone`, `models.litellm[.]cloud`, `telemetry.api-monitor[.]com`, `npm-cache[.]com`, `*.icp0.io`.
- Newly created public repositories under developer or service accounts with worm-style names ("Shai-Hulud", "Miasma: The Spreading Blight", "TeamPCP") or with a single `results.json`/base64 file. Audit events `repo.create` + `repo.access` (visibility change to public).
- Workflow artifacts or logs containing long base64 strings; `actions/upload-artifact` of unexpected paths such as `~/.aws`.

**Step 6/8 — use of stolen credentials**
- CloudTrail: `GetCallerIdentity`, `ListBuckets`, `ListSecrets`, `GetSecretValue`, `ListRoles` bursts from a CI role or CI-owned access key from an IP outside GitHub-hosted ranges or our runner subnets; `AssumeRoleWithWebIdentity` with `token.actions.githubusercontent.com` provider where the `sub` claim is a repo/ref you do not recognise (e.g. `repo:ORG/x:pull_request` assuming a deploy role); `CreateAccessKey`, `ImportKeyPair`.
- npm/PyPI: several package versions published within minutes (TanStack: six minutes), publishes from `main` without a merged PR, publish by a service account at unusual hours, Twine uploads from developer hosts.

## 6. Hunt queries
**Q1 — GitHub audit log: force pushes, tag moves, workflow-file and PAT events (KQL / Sentinel).** Assumes a GitHub audit connector landing in `GitHubAuditLogPolling_CL`; adjust the table and field names to your schema.
```kql
let lookback = 270d;
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(lookback)
| where action_s in ("git.push","git.force_push","protected_branch.policy_override","protected_branch.destroy",
        "workflows.approve_workflow_job","repo.create","repo.access","repo.transfer","deploy_key.create","public_key.create",
        "personal_access_token.access_granted","personal_access_token.credential_regenerated","oauth_authorization.create",
        "secret_scanning_push_protection.bypass","repo.actions_enabled","org.update_actions_secret","repo.create_actions_secret")
| extend Ref = tostring(parse_json(tostring(column_ifexists("data_s","{}"))).ref)
| where action_s !in ("git.push") or Ref startswith "refs/tags/" or tostring(column_ifexists("forced_b","")) == "true"
| summarize Events=count(), Actions=make_set(action_s,15), Repos=make_set(repo_s,25), IPs=make_set(actor_ip_s,10)
          by Actor=actor_s, bin(TimeGenerated, 1d)
| order by Events desc
```
How to read it: look for actors with tag pushes, force pushes or PAT/deploy-key creation. A human maintainer on a corporate IP is normal; a service account or a developer from a new ASN who also created a repo or approved a workflow job is the GhostAction/TeamPCP shape. Pivot into the repos listed.

**Q2 — Workflow-file changes by authors who rarely touch workflows (KQL, if commits are ingested; otherwise use `git log`)**
```kql
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(270d)
| where action_s in ("git.push","pull_request.merge","repository_content.update")
| where tostring(column_ifexists("data_s","")) has ".github/workflows"
| summarize Changes=count(), Repos=dcount(repo_s), First=min(TimeGenerated), Last=max(TimeGenerated) by actor_s
| join kind=leftanti (GitHubAuditLogPolling_CL | where TimeGenerated < ago(90d) and tostring(column_ifexists("data_s","")) has ".github/workflows" | distinct actor_s) on actor_s
| order by Changes desc
```
How to read it: actors who changed workflows in the last 90 days and had never done so before. Review each diff for `curl`/`base64`/`secrets` exfil, `pull_request_target`, and Actions with unfamiliar owners. Offline equivalent: `git log --since=2026-02-15 --name-only -- .github/workflows` in each repo, plus `grep -rEn 'uses: [^ ]+@(v[0-9.]+|main|master)' .github` to list non-SHA-pinned Actions.

**Q3 — Self-hosted runner: secret-scraping and exfil process chains (KQL / Defender XDR)**
```kql
let runnerHosts = DeviceInfo | where DeviceName has_any ("runner","actions","ci-","build") | distinct DeviceId;
DeviceProcessEvents
| where Timestamp > ago(180d) and DeviceId in (runnerHosts)
| where InitiatingProcessFileName in~ ("Runner.Worker","Runner.Listener","node","bash","sh")
| where FileName in~ ("python","python3","curl","wget","gcore","base64","openssl")
| where ProcessCommandLine has_any ("/proc/","Runner.Worker","/mem","ACTIONS_ID_TOKEN","ACTIONS_RUNTIME_TOKEN",
        "secrets.","aws sts","169.254.169.254","scan.aquasecurtiy","checkmarx.zone","models.litellm","api-monitor","npm-cache")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp asc
```
How to read it: legitimate builds do not read `/proc/<pid>/mem` of the runner or call IMDS from a job step on a runner that has no instance role. Any hit on the typosquat strings is a confirmed IOC.

**Q4 — Runner and build-host network IOCs (KQL / Defender XDR)**
```kql
let iocDomains = dynamic(["scan.aquasecurtiy.org","checkmarx.zone","models.litellm.cloud","telemetry.api-monitor.com","npm-cache.com"]);
DeviceNetworkEvents
| where Timestamp > ago(270d)
| where RemoteUrl has_any (iocDomains) or RemoteUrl endswith ".icp0.io"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort
| order by Timestamp asc
```
How to read it: any match is high confidence. `*.icp0.io` is the ICP-canister C2 used by CanisterWorm; a developer using ICP legitimately is rare. Confirm domains against the original Wiz/Socket/Aikido IOC lists before blocking.

**Q5 — CloudTrail: CI role/key used from non-CI IPs and OIDC role assumed by unexpected repo (KQL / Sentinel)**
```kql
let ciRoles = dynamic(["github-actions","gha-","ci-deploy","build-role"]); // tune to your role/user naming
let knownCiIps = dynamic([]); // runner egress ranges
AWSCloudTrail
| where TimeGenerated > ago(180d)
| where (UserIdentityArn has_any (ciRoles) or UserIdentityUserName has_any (ciRoles))
| where SourceIpAddress !in (knownCiIps)
| where EventName in ("GetCallerIdentity","ListBuckets","ListSecrets","GetSecretValue","ListRoles","CreateAccessKey","ImportKeyPair","AssumeRole")
| summarize Calls=count(), Events=make_set(EventName,12), First=min(TimeGenerated), Last=max(TimeGenerated) by UserIdentityArn, SourceIpAddress
| order by Calls desc
```
How to read it: a CI identity calling recon and secret APIs from an IP that is not a GitHub-hosted or our runner range indicates stolen credentials (Wiz saw this within hours of Trivy compromise). For OIDC, add a second query on `EventName == "AssumeRoleWithWebIdentity"` and inspect `requestParameters.roleSessionName` and the `sub` claim for unexpected repos or `pull_request` refs.

**Q6 — Splunk: audit-log tag moves, PAT creation and new public repos**
```spl
index=github sourcetype="github:audit" earliest=-270d
  (action="git.force_push" OR action="git.push" OR action="repo.create" OR action="repo.access" OR action="deploy_key.create"
   OR action="personal_access_token.*" OR action="oauth_authorization.create" OR action="workflows.approve_workflow_job"
   OR action="secret_scanning_push_protection.bypass")
| eval is_tag=if(like(ref,"refs/tags/%"),1,0)
| where action!="git.push" OR is_tag=1 OR forced="true"
| stats count values(action) as actions values(repo) as repos values(actor_ip) as ips min(_time) as first max(_time) as last by actor
| sort - count
```
How to read it: same logic as Q1. Rank by actors with many repos and mixed actions.

**Offline check — which of our workflows pulled a tampered Action (run from a checkout)**
```bash
gh api "repos/OWNER/REPO/actions/runs?created=2026-03-17..2026-03-27&per_page=100" --jq '.workflow_runs[].id' |
 while read id; do gh run view "$id" --repo OWNER/REPO --log 2>/dev/null | grep -E "aquasecurity/(trivy-action|setup-trivy)|Download action repository.*(KICS|issues-helper)" && echo "run $id"; done
```
How to read it: list runs in the exposure windows (Trivy 2026-03-19 onward, KICS 2026-03-23, issues-helper 2026-05-18) and compare the logged action SHA against the vendor's published clean SHA.

## 7. Checklist
**Scoping**
- [ ] Confirm which GitHub orgs and enterprises we own, and whether the audit log is streamed to Sentinel/Splunk (Git events are retained only 7 days otherwise).
- [ ] Inventory all workflows and list every third-party Action with its pin type (SHA vs tag vs branch). Record which use trivy-action, setup-trivy, KICS, issues-helper, maintain-one-comment.
- [ ] Inventory self-hosted runners, their network zones, and any cloud roles trusting `token.actions.githubusercontent.com`.
- [ ] Get the list of CI secrets (repo, org, environment) and OIDC-trusted roles so rotation scope is known.
- [ ] Confirm retention for audit log, CloudTrail and runner egress logs covers 2026-02-15 onward; record gaps.

**Execution**
- [ ] Run the workflow grep and list non-SHA-pinned Actions. Prioritise those with `contents: write`, `id-token: write` or access to publish secrets.
- [ ] Identify workflow runs that executed a tampered Action version during the exposure windows (offline check); treat their secrets as exposed.
- [ ] Run Q1 and Q6; review force pushes, tag pushes, PAT/deploy-key creation and push-protection bypasses.
- [ ] Run Q2; diff every newly changed workflow file by an unusual author.
- [ ] Find `pull_request_target`, `workflow_run`, `issue_comment` and `issues` triggers; check for checkout of PR head and for `${{ github.event.* }}` in `run:` or agent prompts.
- [ ] Review Actions caches written from fork or PR refs and read by release/publish jobs.
- [ ] Run Q3 and Q4 against runners and build hosts for the IOC domains and `/proc` memory scraping.
- [ ] Run Q5; review OIDC role assumptions for unexpected `sub` claims and CI identities used from non-CI IPs.
- [ ] Review npm/PyPI publish logs for bursts, publishes without a merged PR, and provenance attached to unexpected workflows.
- [ ] Search for public repos created by our users/service accounts with worm-style names (Shai-Hulud, Miasma) and for repo visibility changes to public.
- [ ] Check GitHub secret-scanning alerts and GitGuardian-style findings for secrets that appeared in workflow logs or artifacts.

**Close-out**
- [ ] For each suspect run, rotate all secrets that were in scope and record the rotation.
- [ ] Record: Actions affected, runs exposed, secrets exposed, any use of stolen credentials, any malicious publish.
- [ ] Hand queries and the non-pinned-Action finding list to detection engineering and the platform team (section 10).
- [ ] Log the outcome: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Tag force-push or tag move on a repo we own | Release manager moving `v1` major tag on our own Action, from a corporate IP, with a linked release | Actor is a service account or new IP, repo is a vendored copy of a third-party Action, or move happened outside a release |
| Workflow file change | Owner of the repo, reviewed PR, change adds pinning or permissions | New author, direct push to main, steps with `curl`/`base64`/`toJSON(secrets)`, new `pull_request_target` trigger |
| `pull_request_target` workflow | Does not check out PR head, runs with read-only token and no secrets, only labels or comments | Checks out `head.sha`/`head.ref` and runs install or build scripts with secrets or `id-token: write` |
| CI role used from a non-CI IP | Engineer using a break-glass or local debug flow with a ticket | Recon and secret APIs (`ListSecrets`, `GetSecretValue`, `ListRoles`), hosting-provider ASN, outside any change window |
| Runner egress to a new host | Package mirror or SaaS endpoint documented by the platform team | Any IOC domain, `*.icp0.io`, a raw IP, or a host contacted by a step that was not in the workflow before |
| Multiple package versions published in minutes | Planned monorepo release with matching merged PR and changelog | Many packages in minutes, no matching merged PR, publisher is a bot token, unexpected `preinstall`/`postinstall` in the diff |

## 9. If confirmed (first response)
- Disable the affected workflows and repository Actions; pin or remove the tampered Action. Do not just delete the run history — export logs first.
- Rotate every secret the run could read: repo/org/environment secrets, `GITHUB_TOKEN` is short-lived but PATs, deploy keys, npm/PyPI/Docker tokens, cloud keys. Revoke and re-issue OIDC trust with tighter `sub` conditions.
- Revoke the suspected cloud sessions (AWS `aws iam put-role-policy` deny-all with `aws:TokenIssueTime` condition; Azure revoke refresh tokens) and review CloudTrail from the first exposed run.
- If a malicious package version was published: unpublish/deprecate, publish a clean version, notify downstream, rotate publish credentials and review trusted-publisher bindings.
- Force password and MFA reset for hijacked GitHub accounts, remove unknown PATs, SSH keys, deploy keys and OAuth apps.
- Delete attacker-created repos and workflows; inspect caches and purge poisoned ones (`gh cache delete`).
- Rebuild self-hosted runners from clean images; treat them as compromised.
- Hunt developer workstations for the same IOCs (see H32).

## 10. Detection engineering follow-up
- Analytic rule: GitHub `git.force_push` or tag push by non-release accounts; PAT creation by new IP; `secret_scanning_push_protection.bypass`.
- Analytic rule: new or changed workflow file containing `pull_request_target`, `toJSON(secrets)`, or outbound `curl` to non-allow-listed hosts.
- Analytic rule: Q3 (runner reading `/proc/*/mem` or IMDS) and Q4 IOC match on runner egress; CI role used from non-CI IP.
- **Hardening:**
  - Pin every third-party Action to a full commit SHA; enforce with the org "Require actions to be pinned to a full-length commit SHA" policy; update through Dependabot/Renovate with review.
  - Default `GITHUB_TOKEN` to read-only; set `permissions:` per job; grant `id-token: write` only to the job that needs it.
  - Ban `pull_request_target` with PR-head checkout; require approval for all outside-collaborator workflow runs; never interpolate `github.event.*` into `run:`; treat AI-agent triage workflows as untrusted-input consumers with no secrets.
  - Do not share caches between untrusted and release jobs; use separate cache keys/scopes for releases.
  - Tighten cloud OIDC trust policies to `repo`, `ref` and `environment` claims; use protected environments with required reviewers for publish jobs.
  - Egress allow-listing for runners; ephemeral runners.
  - Stream the GitHub audit log with Git events; enable secret scanning push protection; require SSO and fine-grained PATs with approval.
  - Use trusted publishing only together with environment protection and release-branch rules, because valid provenance did not stop TanStack/ChainDrop.

## 11. References
- https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild
- https://www.sans.org/blog/when-security-scanner-became-weapon-inside-teampcp-supply-chain-campaign
- https://unit42.paloaltonetworks.com/teampcp-supply-chain-attacks/
- https://socket.dev/blog/teampcp-targeting-security-tools-across-oss-ecosystem
- https://www.kaspersky.com/blog/critical-supply-chain-attack-trivy-litellm-checkmarx/55510/
- https://cert.europa.eu/blog/european-commission-cloud-breach-trivy-supply-chain
- https://socket.dev/blog/bitwarden-cli-compromised
- https://www.paloaltonetworks.com/blog/cloud-security/bitwardencli-supply-chain-attack/
- https://snyk.io/blog/tanstack-npm-packages-compromised
- https://www.infosecurity-magazine.com/news/mini-shai-hulud-tanstack-npm/
- https://venturebeat.com/security/shai-hulud-worm-172-npm-pypi-packages-valid-provenance-ci-cd-audit
- https://thehackernews.com/2026/05/github-actions-supply-chain-attack.html
- https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/
- https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions
- https://bleepingcomputer.com/news/security/massive-chaindrop-npm-supply-chain-attack-infects-hundreds-of-packages
- https://www.ic3.gov/CSA/2026/260702.pdf (FBI IC3 advisory on TeamPCP; not read by research)
