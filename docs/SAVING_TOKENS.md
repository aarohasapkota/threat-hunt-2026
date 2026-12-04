# Saving tokens: running hunts on a small AI plan

All 40 hunts together are about **230k tokens**. One careless prompt ("look through the hunts and tell me which apply") can use up a monthly quota in minutes. Cost comes from four places: instruction files loaded on every message, files the agent opens, tool and query output, and conversation length (every new message re-sends the whole chat). This repo is set up to keep all four small. You need to do your part too.

## What the repo already does
| Cost source | Fix in this repo |
|---|---|
| Instruction files sent every turn | `AGENTS.md` is about 650 tokens and holds only the rules. Detailed workflows are in `docs/AGENT_WORKFLOWS.md` and only read when needed. Tool-specific files are one-line pointers, and Cursor reads `AGENTS.md` natively, so there's no duplicate rule. |
| Agent opening big files | `tools/hunt.py` prints one section or one query, for example `show H22 queries` (about 1k tokens, not 4–6k). `hunts/INDEX.md` (about 4k tokens) replaces reading all 40 hunts (about 230k) when picking hunts. |
| Codebase indexing / search pulling in files | `.cursorindexingignore` keeps hunts, research and the catalog out of automatic context. `.cursorignore`, `.geminiignore` and `.aiderignore` hide the 48 KB Navigator JSON and CSV exports. |
| Long query output | The agent is told to aggregate first, cap rows, and send large output to `results/*.csv` read through `tools/hunt.py summarize` (top values per column plus 5 sample rows). |
| Long chats and rolling summaries | One hunt per chat. Progress is saved to `results/<date>_<HuntID>.md`, so a new chat picks up from that file and not from a long history. |

## What you should do
1. **Start a new chat for each hunt, and for each phase of a big hunt.** Long chats are the biggest hidden cost, because every message re-sends everything above it. When a chat gets long, say *"save progress to results/"* and open a new one: *"Continue H38 from results/2026-12-04_H38.md."*
2. **Name exact sections, not folders.** Say *"tools/hunt.py show H22 queries"*, or `@hunts/INDEX.md`. Never `@hunts/`, `@research/` or "look at the repo".
3. **Don't paste big results into chat.** Export to `results/x.csv` and say *"summarize results/x.csv with tools/hunt.py"*. Paste at most about 20 rows.
4. **Ask for aggregated queries.** *"Rewrite Q1 to return counts by user and app, top 20"*, then look at raw rows only for the suspicious ones.
5. **Use a cheaper model for mechanical work** like adapting field names, translating KQL to SPL or filling in the report. Save the premium model for triage judgment. In Cursor, avoid Max / long-context modes for this repo.
6. **Use chat or ask mode when you run queries yourself** (mode 1). Agent mode makes many tool calls and each one costs tokens. Use agent mode only when the agent actually runs queries (mode 2).
7. **Keep `environment.local.md` short.** Delete the sections and rows that don't apply. It's read at the start of every session.
8. **Do the cheap steps without AI.** Picking hunts from `hunts/INDEX.md`, copying a query with `python3 tools/hunt.py query H22 Q1`, and summarizing a CSV are all plain scripts. Run them yourself and give the AI only what needs judgment.

## Cheap prompts
| Goal | Prompt | Approx. load |
|---|---|---|
| Pick hunts | "Read hunts/INDEX.md and environment.local.md. Which hunts apply? Table only." | ~5k |
| Adapt one query | "Run `tools/hunt.py query H22 Q2`, adapt it to environment.local.md, return only the query." | ~2k |
| Triage | "Run `tools/hunt.py summarize results/h22_q2.csv` and `tools/hunt.py show H22 triage`. Classify." | ~2k |
| Write up | "Fill docs/HUNT_REPORT_TEMPLATE.md into results/ from our notes. Be brief." | ~2k |
