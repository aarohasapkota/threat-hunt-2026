# Using this playbook with an AI coding agent

> **On a small plan (such as a $20/month quota)?** Read [SAVING_TOKENS.md](SAVING_TOKENS.md) first.

These hunts work with any AI coding assistant: Cursor, Claude Code, GitHub Copilot, OpenAI Codex, Gemini CLI, Windsurf, Cline, Aider, Zed and others. The agent instructions live in [`AGENTS.md`](../AGENTS.md). Each tool picks them up automatically from the file it reads:

| Tool | File it reads |
|---|---|
| OpenAI Codex, Aider, Zed, Jules, Amp and most others | `AGENTS.md` |
| Cursor | `AGENTS.md` (native) |
| Claude Code | `CLAUDE.md` (imports `AGENTS.md`) |
| GitHub Copilot | `.github/copilot-instructions.md` (and `AGENTS.md`) |
| Gemini CLI | `GEMINI.md` (imports `AGENTS.md`) |
| Windsurf | `.windsurf/rules/threat-hunt.md` |
| Cline | `.clinerules/threat-hunt.md` |

**The easy way:** type `/hunt` (Claude Code, Cursor, Gemini CLI, Copilot in VS Code, Windsurf) or `/hunt.md` (Cline). In Codex, Aider or anything else, type "start a hunt". The agent follows `docs/START_HUNT.md`. The prompts below are for doing individual steps by hand.

If your tool isn't listed, tell it: *"Read AGENTS.md and follow it."*

## Before you start
1. **Check your organization's AI policy.** Log data contains personal and sensitive information, so confirm your AI tool is approved for it. Turn on any privacy or no-training setting your tool offers, and mask data when your policy requires it.
2. **Clone the repo and open it in your tool.**
3. **Describe your environment.** Copy `environment.example.md` to `environment.local.md` and fill it in: your SIEM, tables and fields, technology stack and constraints. It's gitignored, so it never gets committed. You can also ask the agent: *"Interview me and fill in environment.local.md."*
4. **Keep results out of git.** Reports go to `results/`, which is gitignored.

## Two ways to work
### Mode 1: the agent writes queries, you run them
This works anywhere with no integrations. The agent adapts and triages; you run the queries in your SIEM and paste results back (masked if needed).

### Mode 2: the agent runs queries itself
Give the agent **read-only** query access through either:
- **An MCP server for your log platform.** Several SIEM and XDR vendors publish one; check your vendor's documentation and your tool's MCP settings.
- **A command-line tool the agent can call from its terminal**, for example `az monitor log-analytics query` for Sentinel or Log Analytics, the Splunk REST API through `curl`, or the `gcloud` / `aws` CLIs for cloud audit logs.

Use an account that can search but can't change anything. `AGENTS.md` tells the agent never to take response actions, but credentials are the real control.

## Prompts
**Pick hunts**
> Read hunts/INDEX.md and environment.local.md. List which hunts apply to us, which don't (and why), and the order to run them.

**Adapt a hunt**
> Adapt hunt H22 to our environment. Rewrite every section 6 query for our platform and field names, list each query's assumptions, and flag any data source we're missing as a data gap.

**Check data sources first**
> For H38, turn the section 4 data sources and the first checklist items into availability checks I can run, so we know what we can actually hunt on.

**Triage pasted results**
> I saved H22 Q2 results to results/h22_q2.csv. Run `tools/hunt.py summarize` on it. Triage each row using H22 section 8 (benign / needs follow-up / escalate) and give me the next pivot query for anything not benign.

**Run a hunt end to end (Mode 2)**
> Run hunt H38 for the last 30 days. Do the data-source checks first, then the queries one at a time. Triage using section 8, stop and tell me right away on any "Escalate if" condition, and take no response actions.

**Write it up**
> Write the outcome of this hunt to results/ using docs/HUNT_REPORT_TEMPLATE.md.

**Build detections**
> Turn H22 section 10 into [Sentinel analytics rules in YAML / Splunk saved searches / Sigma rules], with thresholds and expected false positives.

**Translate queries**
> Convert all the KQL queries in H03 to [SPL / ES|QL / YARA-L / LogScale].

**Add a new hunt**
> A new campaign was reported: [link/summary]. Write a new hunt using hunts/_TEMPLATE.md, following workflow F in AGENTS.md.
