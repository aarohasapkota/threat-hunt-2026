---
trigger: always_on
---
This repo is a threat hunting playbook. Read and follow `AGENTS.md` at the repo root: it holds all agent instructions (repo map, safety rules, workflows). Key rules: read-only queries only, never take containment or response actions; never write log data or environment details into tracked files (use the gitignored `environment.local.md` and `results/`); never invent CVEs, IOCs or field names.
