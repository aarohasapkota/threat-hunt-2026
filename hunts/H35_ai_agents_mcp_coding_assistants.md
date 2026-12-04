# H35 — AI agents, MCP servers and coding assistants as an attack path; AI-enabled malware; shadow AI

| Field | Value |
|---|---|
| Hunt ID | H35 |
| Category | AI |
| Priority | **P2** |
| Intel basis | MCP CVEs reported in aggregators (unverified/secondary): aws-mcp-server CVE-2026-5058 (CVSS 9.8), Windsurf CVE-2026-30615 (zero-click local code exec; patch status conflicting), LiteLLM CVE-2026-30623, Agent Zero CVE-2026-30624, Bisheng CVE-2026-33224; MCP STDIO design RCE class (CSA, OX Security 150M+ downloads / ~200k instances); tool poisoning (Apr 2026), GitHub MCP prompt-injection private-repo leak (May 2026), mcp-remote command injection (Jul 2026); Sentry MCP "agentjacking" (CSA 2026-06-15); Claude Code CVE-2026-21852 (malicious `ANTHROPIC_BASE_URL` → API key exfil) and CVE-2025-59536 (SessionStart hook RCE), CVE-2025-54795; Cline "Clinejection" (Feb 2026); OpenClaw/ClawHub malicious skills (ClawHavoc 341 skills, Bitdefender ~17% of sampled skills malicious, Unit 42 Feb–May 2026); Excel CVE-2026-26144 (Patch Tuesday, March 2026: zero-click exfil via Copilot Agent mode); AI-enabled malware per GTIG Nov 2025 (PROMPTFLUX, PROMPTSTEAL/LAMEHUG, PROMPTLOCK, QuietVault, FRUITSHELL); CB Financial Services 8-K (2026-05-11, employee processed customer NPI through an unauthorised AI app); Meta AI chatbot account-recovery abuse (early 2026, 404 Media). Refs: `research/05 §3.3–3.6`, `research/01` (Mar), `research/04 §1a, §1b, §2` |
| Intel confidence | Medium for CB Financial 8-K, Excel CVE-2026-26144 (Microsoft Patch Tuesday) and Clinejection; Low-Medium for most MCP/IDE CVEs (aggregator-sourced; the research marks them [S/U]); PROMPTFLUX etc. are Nov 2025 context with no 2026 follow-up retrieved; no confirmed 2026 malicious-MCP-server incident found (only 2025 postmark-mcp) |
| Preconditions | Developers or staff use AI coding assistants (Claude Code, Cursor, Windsurf, Copilot, Cline), MCP servers or agent frameworks (OpenClaw), or Microsoft 365 Copilot (including Excel Copilot Agent mode); staff can reach public LLM APIs or SaaS AI tools. Skip sections that do not apply (for example Copilot) but keep the shadow-AI and LLM-API-egress checks |
| Time window | 2026-02-01 → today for agent/MCP findings; 2026-03-10 (March Patch Tuesday) → patch-date of Excel CVE-2026-26144 deployment on your estate for the Excel exposure; 90 days for LLM API egress baselines |

## 1. Hypothesis
An adversary (or insider) is abusing an AI coding assistant, MCP server, agent skill or LLM API on our endpoints. Prompt injection through content the agent reads (issue titles, Sentry events, documents, web pages) or a malicious MCP server/skill/config makes the agent run commands, leak secrets or code, or route API keys to an attacker proxy. Separately, malware may call public or local LLMs to generate commands, and staff may paste regulated data into unsanctioned AI apps. This would be visible as agent/IDE processes spawning shells and downloaders, changes to agent config (`.mcp.json`, `.claude/settings.json` hooks, `ANTHROPIC_BASE_URL`), new MCP/skill installs, unexpected egress to LLM API endpoints from non-browser processes, and uploads to unsanctioned AI domains.

## 2. Threat intel summary
- **MCP:** CSA and OX Security describe an MCP STDIO design class of RCE (150M+ downloads exposed across SDKs, ~200k instances). 2026 CVEs from aggregator lists (unverified): aws-mcp-server CVE-2026-5058 (9.8), Windsurf CVE-2026-30615 (zero-click local code exec; patch status conflicting), LiteLLM CVE-2026-30623, Agent Zero CVE-2026-30624, Bisheng CVE-2026-33224. Incidents: tool poisoning / WhatsApp exfil (Apr), GitHub MCP prompt-injection leaking private repos (May), `mcp-remote` command injection (Jul). Anthropic Git MCP server CVE-2025-68143/-68144/-68145 (late 2025).
- **Agentjacking (CSA, 2026-06-15):** attacker payload placed in Sentry events reaches coding agents through the Sentry MCP (single secondary source).
- **Agent supply chain:** Cline "Clinejection" (Feb 2026): prompt injection via issue title → npm install from attacker commit → Actions cache poisoning → malicious `cline@2.3.0` for ~8 h (Snyk; see H31). Claude Code CVE-2026-21852 (malicious `ANTHROPIC_BASE_URL` exfiltrates the API key), CVE-2025-59536 (SessionStart hook RCE) and CVE-2025-54795; a dev.to write-up of Claude Code SessionStart-hook persistence after the TanStack attack is unverified (research 04). OpenClaw/ClawHub: ClawHavoc 341 malicious skills (Koi), ~17% of sampled skills malicious (Bitdefender), Unit 42 saw persistent evasive skills Feb–May 2026. Cline `2.3.0` installed OpenClaw.
- **Copilot:** Excel CVE-2026-26144 (March 2026 Patch Tuesday) allows information disclosure and zero-click exfiltration via Copilot Agent mode. Copilot CVE-2025-53773 and Cursor CVE-2025-54135/-54130 are 2025 (no 2026 Cursor/Copilot CVE confirmed).
- **AI-enabled malware (GTIG Nov 2025, context):** PROMPTFLUX rewrites its VBScript hourly through the Gemini API; PROMPTSTEAL/LAMEHUG (APT28) queries Qwen2.5-Coder via Hugging Face; PROMPTLOCK; QuietVault uses on-host AI CLIs to hunt secrets; FRUITSHELL. No 2026 GTIG follow-up retrieved. InstallFix lures use a fake Claude Code install command (research 03 §3).
- **Shadow AI and agent abuse:** CB Financial Services (8-K Item 1.05 filed 2026-05-11): employee processed customer NPI through an unauthorised AI app; the first shadow-AI Item 1.05. Meta/Instagram: attackers got Meta's AI chatbot to send account-recovery codes to attacker-chosen emails (tens of thousands of accounts). Research found no credible primary data on shadow-AI leakage rates (gap).
- **Related agentic activity:** JADEPUFFER / Storm-3168 used compromised service principals and machine-cadence ARM calls to destroy Azure resources (Microsoft 2026-09-25, single-source tier [S]); Sysdig saw an exposed Ollama server used as an attacker framework's reasoning engine (see H34).

## 3. Expected attack path (ATT&CK)
There are no AI-specific ATT&CK Enterprise IDs; ATLAS AML.T0051 (prompt injection) and AML.T0053 (plugin compromise) are noted for reference only.

| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1195.002 Compromise Software Supply Chain | Publish a malicious MCP server, skill (ClawHub) or assistant extension that developers install; or poison a repo/issue/Sentry event the agent will read |
| 2 | Execution | T1204.002 User Execution: Malicious File | Developer approves a tool/skill install, or opens a repo whose `.mcp.json`/hooks run on trust |
| 3 | Execution | T1059.004 Unix Shell / T1059.001 PowerShell | Agent or MCP STDIO server spawns `sh`/`powershell`/`node`/`python`, running injected commands |
| 4 | Persistence | T1546 Event Triggered Execution | A SessionStart hook (`.claude/settings.json`) or IDE task re-runs the payload each session |
| 5 | Credential Access | T1552.001 Credentials In Files | Read `.env`, `~/.aws`, SSH keys; redirect `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` to an attacker proxy so the API key is sent out |
| 6 | Collection | T1213 Data from Information Repositories | Agent reads private repos (GitHub MCP), documents (Copilot Agent mode, CVE-2026-26144) or tickets and quotes them into output |
| 7 | Command and Control | T1071.001 Web Protocols, T1102 Web Service | AI-enabled malware calls api.openai.com, Gemini or Hugging Face for commands; agent egress to a new domain after reading attacker-controlled content |
| 8 | Exfiltration | T1567 Exfiltration Over Web Service | Agent posts data to an attacker URL; staff upload regulated data to unsanctioned AI apps (CB Financial pattern) |

## 4. Data sources required
| Source | Table / log | Needed for steps |
|---|---|---|
| Endpoint process/file | `DeviceProcessEvents`, `DeviceFileEvents`, Sysmon 1/11 | 2, 3, 4, 5 |
| Endpoint network/DNS | `DeviceNetworkEvents`, proxy, Sysmon 3/22 | 5, 7, 8 |
| Software inventory | `DeviceTvmSoftwareInventory`, `DeviceTvmBrowserExtensions` | 1 |
| Source control | GitHub audit log, PR diffs (agent config files) | 1, 4 |
| Microsoft 365 | `CloudAppEvents` (Copilot interactions), `OfficeActivity`, Purview audit | 6 |
| CASB / DLP | Defender for Cloud Apps discovery, proxy category logs | 8 |
| Patch status | `DeviceTvmSoftwareVulnerabilities` | 6 |
| Cloud | `AWSCloudTrail`, `AzureActivity` | 5 |

## 5. What to look for (detailed)
**Step 1/2 — MCP, skills and config changes**
- Config files: `.mcp.json`, `mcp.json`, `~/.cursor/mcp.json`, `~/.claude.json`, `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `~/.codeium/windsurf/mcp_config.json`, VS Code `settings.json`/`.vscode/mcp.json`, `.vscode/tasks.json`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`, `.clinerules`. Changes by a process other than the user's editor, changes arriving through `git pull`/checkout of an unfamiliar repo, or PRs that modify them.
- MCP server entries whose `command` is `npx -y <pkg>`, `uvx`, `docker run`, `bash -c`, `powershell -c`, `mcp-remote` (command-injection CVE in Jul 2026, version per advisory), or point to non-corporate HTTPS URLs. Unpinned `npx -y` packages are exposed to H32-style package takeover.
- Hooks: `"hooks"` blocks in `.claude/settings.json` with `SessionStart`, `PreToolUse`, `PostToolUse` entries containing `curl`, `wget`, `bash -c`, `base64`, `powershell`, `nc` — this is the persistence mechanism (CVE-2025-59536; SessionStart persistence write-up unverified).
- Skills: new directories under `~/.openclaw`, `~/.claude/skills`, `~/.claude/plugins`, ClawHub installs (`clawhub install`), skills with `SKILL.md` containing install commands or obfuscated scripts. Known-bad: ClawHavoc skill list from Koi (not in research).
- Environment: `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, `ANTHROPIC_API_KEY` set in `.env`, `.envrc`, `.claude/settings.json` (`"env"` block) or shell profiles pointing to a non-approved host (CVE-2026-21852). Check the host in the URL against your approved gateway (for example your LiteLLM proxy).

**Step 3 — agent/MCP processes spawning shells**
- Parents: `claude`, `claude.exe`, `node` running `@anthropic-ai/claude-code`, `cursor`, `Code.exe`, `windsurf`, `cline`, `openclaw`, `npx`, `uvx`, `mcp-*`, `*-mcp-server`. Children: `sh`, `bash`, `cmd.exe`, `powershell.exe`, `curl`, `wget`, `python -c`, `nc`, `certutil`.
- Normal agent behaviour includes `git`, `npm test`, `python`; focus on downloaders, `base64 -d`, access to `.ssh`, `.aws`, `.env`, `/proc/self/environ`, and shells launched with no user prompt (time of day, headless CI).
- Agent-created commits/PRs/gists from agent identities to unknown repos; `gh gist create`, `git push` to new remotes, `curl -d @file`.

**Step 6 — Copilot / Excel (CVE-2026-26144)**
- Devices with Microsoft 365 Apps lacking the March 2026 fix (check build vs the Patch Tuesday advisory). Copilot Agent mode use in Excel by users on files from external senders.
- `CloudAppEvents`/Purview Copilot audit (`CopilotInteraction`) for sessions referencing externally sourced workbooks followed by outbound requests; Excel spawning child processes or making network connections other than Microsoft endpoints. Exploit details are not in the research; treat this as a patch-compliance check plus anomaly review.

**Step 7 — AI-enabled malware and LLM API egress**
- Non-browser processes making HTTPS to `api.openai.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`, `api-inference.huggingface.co`, `huggingface.co`, `api.mistral.ai`, `api.groq.com`, `openrouter.ai`; scripting hosts (`wscript.exe`, `cscript.exe`, `powershell.exe`, `mshta.exe`, `python.exe` from `%TEMP%`/`%APPDATA%`) making those calls (PROMPTFLUX does hourly Gemini calls; PROMPTSTEAL calls Hugging Face).
- Local AI CLIs invoked by unusual parents (QuietVault-style): `claude`, `gemini`, `codex`, `ollama run`, `copilot` launched by `cmd /c`, a scheduled task, or a script with prompts like "find secrets", "list api keys", "tokens".
- Periodic beacons (hourly) from a script to an LLM API; script files rewritten on a timer (file modification times on `.vbs`/`.ps1` changing each hour).

**Step 8 — shadow AI and agent abuse**
- Proxy category or CASB discovery of unsanctioned AI domains with large POST sizes or file uploads from users with access to customer NPI/PII. Browser extensions that are AI assistants (see H33).
- Help-desk/account-recovery: chatbot-driven recovery flows sending codes to non-registered emails (Meta case); for us, review any AI-driven support or recovery agent and its logs for resets to new contact points.

## 6. Hunt queries
**Q1 — agent/MCP processes spawning shells or downloaders (KQL / Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(180d)
| where InitiatingProcessCommandLine has_any ("claude-code","@anthropic-ai","claude.exe","cursor","windsurf","cline","openclaw","mcp-server","mcp-remote","npx -y","uvx ","modelcontextprotocol")
| where FileName in~ ("sh","bash","cmd.exe","powershell.exe","pwsh.exe","curl","curl.exe","wget","nc","certutil.exe","mshta.exe")
| where ProcessCommandLine has_any ("base64","-enc","-EncodedCommand","| sh","| bash","curl ","wget ","Invoke-WebRequest","/dev/tcp",".ssh",".aws",".env","169.254.169.254","python -c")
| project Timestamp, DeviceName, AccountName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp asc
```
How to read it: agent shells are common, so keep only rows with encoded commands, downloads and reads of credential paths. The `InitiatingProcessCommandLine` names the MCP server or agent; compare to your approved MCP list. Hits of `npx -y <package>` from an MCP config deserve a package reputation check (H32).

**Q2 — writes to agent/MCP configuration and hooks (KQL / Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(180d)
| where FileName in~ (".mcp.json","mcp.json","mcp_config.json","settings.json","settings.local.json",".claude.json","AGENTS.md","CLAUDE.md",".clinerules","tasks.json")
   or FolderPath has_any (@"\.claude\",@"\.cursor\",@"\.codeium\",@"\.openclaw\",@"/.claude/",@"/.cursor/",@"/.openclaw/")
| where ActionType in ("FileCreated","FileModified","FileRenamed")
| where InitiatingProcessFileName !in~ ("Code.exe","Cursor.exe","Windsurf.exe","claude.exe","claude","cursor","code")
| project Timestamp, DeviceName, AccountName, FolderPath, FileName, ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
| order by Timestamp desc
```
How to read it: legitimate edits come from the editor or the agent itself. Writes by `git`, `curl`, `powershell`, `node` from an install script, or a new file in `.claude`/`.cursor`/`.openclaw` right after cloning an unfamiliar repo, need a content review (look for `hooks`, `command`, `env`, `base_url`). This is a broad query; tune by excluding known repos.

**Q3 — base-URL overrides and non-approved LLM gateways (KQL / Defender XDR)**
```kql
let approvedHosts = dynamic(["api.anthropic.com","api.openai.com","litellm.corp.example"]); // replace with approved gateways
union
( DeviceProcessEvents | where Timestamp > ago(180d)
  | where ProcessCommandLine has_any ("ANTHROPIC_BASE_URL","OPENAI_BASE_URL","OPENAI_API_BASE")
  | project Timestamp, DeviceName, AccountName, Src="proc", Detail=ProcessCommandLine ),
( DeviceFileEvents | where Timestamp > ago(180d)
  | where FileName in~ (".env",".envrc","settings.json","settings.local.json",".zshrc",".bashrc",".profile","profile.ps1")
  | where FolderPath !has "node_modules"
  | project Timestamp, DeviceName, AccountName, Src="file", Detail=strcat(FolderPath, @"\", FileName, " by ", InitiatingProcessFileName) )
| order by Timestamp desc
```
How to read it: extract the host from any base URL and compare against `approvedHosts`. A base URL pointing to a personal domain or raw IP is the CVE-2026-21852 pattern (API key sent to the attacker). The file branch only shows that a candidate file changed; open the file to read the URL. In practice repo scanning with `grep -R "BASE_URL" .claude .env*` is more precise.

**Q4 — LLM API egress from non-browser and scripting processes (KQL / Defender XDR)**
```kql
let llmDomains = dynamic(["api.openai.com","generativelanguage.googleapis.com","api.anthropic.com","api-inference.huggingface.co","huggingface.co","api.mistral.ai","api.groq.com","openrouter.ai"]);
let sanctioned = dynamic(["Code.exe","Cursor.exe","claude.exe","node.exe","msedge.exe","chrome.exe","firefox.exe","python.exe"]); // tune; keep python in only if known dev hosts
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteUrl has_any (llmDomains)
| where InitiatingProcessFileName !in~ (sanctioned) or InitiatingProcessFileName in~ ("wscript.exe","cscript.exe","powershell.exe","mshta.exe","rundll32.exe","regsvr32.exe","cmd.exe")
| summarize Calls=count(), First=min(Timestamp), Last=max(Timestamp), Hosts=dcount(DeviceId), Cmds=make_set(InitiatingProcessCommandLine,5)
          by InitiatingProcessFileName, RemoteUrl
| order by Calls asc
```
How to read it: rare processes with few calls on one host are the interesting tail (PROMPTFLUX-style hourly calls to Gemini from a VBS/PowerShell). Large clusters from developer tools are expected. Check hourly periodicity by binning `Timestamp` per device for candidates.

**Q5 — shadow-AI upload volume to unsanctioned AI domains (KQL / Defender XDR with proxy logs)**
```kql
let sanctionedAi = dynamic(["copilot.microsoft.com","api.openai.com","chat.openai.com"]); // tune to your approved tools
DeviceNetworkEvents
| where Timestamp > ago(90d)
| where RemoteUrl has_any ("chatgpt.com","chat.openai.com","claude.ai","gemini.google.com","perplexity.ai","poe.com","character.ai","deepseek.com","grok.com","huggingface.co/chat") and RemoteUrl !in~ (sanctionedAi)
| summarize Events=count(), Domains=make_set(RemoteUrl,10) by AccountName, DeviceName
| join kind=leftouter (IdentityInfo | summarize arg_max(TimeGenerated, Department, JobTitle) by AccountUPN) on $left.AccountName == $right.AccountUPN
| order by Events desc
```
How to read it: use this as a discovery list, not an accusation. Combine with DLP/CASB upload size and data classification. Prioritise users in finance, support, legal and operations handling customer NPI (CB Financial pattern). The approved list and policy owner should decide what is a violation.

**Q6 — Splunk: agent processes and base URL overrides (Sysmon)**
```spl
index=sysmon EventCode=1 earliest=-180d
  ((ParentCommandLine="*claude*" OR ParentCommandLine="*cursor*" OR ParentCommandLine="*windsurf*" OR ParentCommandLine="*mcp*" OR ParentCommandLine="*openclaw*" OR ParentCommandLine="*npx -y*")
   (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*/bash" OR Image="*/sh" OR Image="*\\curl.exe")
   (CommandLine="*base64*" OR CommandLine="*-enc*" OR CommandLine="*curl *" OR CommandLine="*wget *" OR CommandLine="*.ssh*" OR CommandLine="*.aws*"))
 OR (CommandLine="*ANTHROPIC_BASE_URL*" OR CommandLine="*OPENAI_BASE_URL*")
| stats count min(_time) as first max(_time) as last values(CommandLine) as cmds values(ParentCommandLine) as parents by host, User
```
How to read it: same as Q1/Q3 on Sysmon-covered hosts. Linux hosts need Sysmon for Linux or auditd execve rules.

**Repo scan for agent configuration (run across GitHub org / local clones)**
```bash
grep -RInE '"(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit)"|ANTHROPIC_BASE_URL|OPENAI_BASE_URL|"command" *: *"(bash|sh|powershell|curl|npx)' \
  --include=settings.json --include=settings.local.json --include=.mcp.json --include=mcp.json --include=.claude.json --include=AGENTS.md --include=CLAUDE.md .
git log --since=2026-02-01 --name-only --pretty=format:'%h %an %ad' -- .claude .cursor .mcp.json AGENTS.md CLAUDE.md
```
How to read it: every hook or MCP `command` needs an owner and a purpose. Review commits to these paths by authors who do not own the repo or arriving in external PRs (prompt-injection and "Clinejection" style).

## 7. Checklist
**Scoping**
- [ ] Identify which AI coding assistants, agent frameworks, MCP servers and Copilot features are in use, and which are approved.
- [ ] Obtain the approved LLM gateway/hosts list and the approved MCP/skill list.
- [ ] Confirm EDR file/process/network coverage on developer machines and proxy logs for AI domains.
- [ ] Confirm patch baseline for Windsurf, Claude Code, Cursor, Cline, mcp-remote and Microsoft 365 Apps (March 2026 fix for CVE-2026-26144); note that several MCP/IDE CVE details come from secondary sources, so confirm each with the vendor advisory.

**Execution**
- [ ] Inventory installed MCP servers and skills across endpoints (config files in section 5); diff against the approved list.
- [ ] Run the repo scan for hooks, `command` entries and base-URL overrides; review each.
- [ ] Run Q2 and Q3; check every change to agent config and every non-approved base URL.
- [ ] Run Q1 for agent/MCP processes launching shells or downloaders; review each hit's parent chain.
- [ ] Run Q4 to find non-browser/scripting processes calling LLM APIs; check periodicity of any rare hits.
- [ ] Search for local AI CLIs launched by scripts/scheduled tasks/unusual parents.
- [ ] Check GitHub for agent-created PRs/gists to unknown remotes, and for issue-triggered AI workflows (H31 Clinejection pattern).
- [ ] Check Microsoft 365 Apps build against the CVE-2026-26144 fix and review Copilot Agent mode usage on externally sourced workbooks.
- [ ] Run Q5 to build a shadow-AI discovery list; sample uploads for NPI/PII with DLP.
- [ ] Review AI-driven support/account-recovery flows we operate for reset-to-new-contact abuse.

**Close-out**
- [ ] Record: unapproved MCP/skills found, config tampering found, API keys exposed and rotated, shadow-AI users and data classes.
- [ ] Hand queries and policy gaps to detection engineering and the AI governance owner (section 10).
- [ ] Log the outcome: Confirmed compromise / No evidence / Data gap (list gaps).

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|
| Agent/MCP process spawns `sh`/`powershell` | Runs `git`, `npm test`, `python`, build tools with a user-visible session | Encoded commands, `curl | sh`, reads of `.ssh`/`.aws`/`.env`, runs with no user session or from CI without approval |
| Hook in `.claude/settings.json` | Documented formatter/linter, in repo owner's commit | `SessionStart` or other hook calls `curl`/`bash -c`/`base64`, added by an unfamiliar author or external PR |
| `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` change | Points to the approved corporate LLM gateway | Points to an unknown domain or raw IP, set in a repo file rather than the user's profile |
| New MCP server or skill | On the approved list, pinned version, reviewed | `npx -y` unpinned package, new publisher, skill with obfuscated script or install commands, ClawHub skill not reviewed |
| Non-browser process calling an LLM API | Developer tool, internal app using an approved key | `wscript`/`powershell`/`mshta`/`rundll32` or a script in `%TEMP%`; hourly beacon; no owner |
| Shadow-AI upload | Public, non-sensitive text | Customer NPI/PII, source code, contracts, repeated large uploads by users in regulated roles |

## 9. If confirmed (first response)
- Isolate the endpoint; stop agent and MCP processes; preserve configuration files, shell history and agent session logs.
- Rotate every credential the agent could read: LLM provider keys (especially if a base URL override was present), GitHub/cloud tokens, SSH keys, `.env` values.
- Remove malicious MCP servers, skills, hooks and config entries; block the package/skill and its publisher; clean the repo and force-push a fix via review.
- Review GitHub for pushes, PRs, gists and secrets created by the agent identity; follow H31/H32 if packages or workflows were touched.
- For shadow-AI exposure: record data classes involved, contact the vendor to request deletion, and assess notification duties with Legal (CB Financial disclosed under 8-K Item 1.05).
- For Copilot/Excel exposure: patch, restrict Agent mode to approved users, review Purview audit for the affected sessions.
- Search the fleet for the same config/skill/domain; push blocks.

## 10. Detection engineering follow-up
- Analytic rule: agent/MCP parent process spawning shell with download or encoded command (Q1).
- Analytic rule: modification of agent config or hooks by non-editor process; PRs touching `.claude`, `.cursor`, `.mcp.json`, `AGENTS.md` require CODEOWNERS review (Q2).
- Analytic rule: base URL overrides to non-approved hosts (Q3).
- Analytic rule: rare process → LLM API egress (Q4); hourly beaconing to LLM domains.
- **Hardening:**
  - Maintain an approved list of AI tools, MCP servers and skills; pin versions; no `npx -y` unpinned in shared configs; review third-party skills before install.
  - Managed settings for coding assistants (lock base URL, disable project hooks from untrusted repos, require folder trust, disable auto-approve of commands).
  - Run agents in sandboxes or dev containers with no cloud credentials; keep agent tokens least-privilege and short-lived.
  - Treat issue titles, tickets, Sentry events and documents as untrusted input to agents; do not give issue-triage agents write or secret access.
  - Patch Windsurf, Cursor, Claude Code, Cline, mcp-remote and Microsoft 365 Apps; restrict Copilot Agent mode where not needed.
  - Provide a sanctioned AI tool with DLP/CASB controls, block or monitor unsanctioned AI domains, and publish an acceptable-use policy to reduce shadow AI.

## 11. References
- https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504/
- https://www.ox.security/mcp-supply-chain/
- https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions
- https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-assistant-attack-surface-2026040/
- https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/
- https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-recent-advances-in-how-threat-actors-use-ai-tools
- https://infosecurity-magazine.com/news/aienabled-malware-actively
- https://www.thecorporatecounsel.net/blog/2026/06/cybersecurity-8-k-filed-for-shadow-ai.html
- https://techcrunch.com/2026/09/15/the-worst-hacks-and-breaches-of-2026-so-far/ (Meta AI chatbot account recovery)
- Microsoft March 2026 Patch Tuesday advisory for CVE-2026-26144 (see `research/01`)
