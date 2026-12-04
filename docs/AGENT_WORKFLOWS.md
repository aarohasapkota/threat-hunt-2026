# Agent workflows (read only the one you need)

The always-on rules are in `AGENTS.md`. Every workflow below follows the token budget rules there, so use `tools/hunt.py` and don't open whole files.

## A. Adapt a hunt to the environment
Run `tools/hunt.py show HNN data queries` and read `environment.local.md`, then rewrite the section 6 queries for the user's platform, tables and fields. For each query, list its assumptions and any data sources that are missing. Translate between KQL, SPL and other languages (for example EQL, ES|QL, YARA-L, CrowdStrike LogScale or Sumo) as needed.

## B. Run a hunt (only if you have query access)
1. Do the data-source checks first (`tools/hunt.py show HNN data check`).
2. Fetch and run the queries one at a time (`tools/hunt.py query HNN Q1`), fixing syntax errors as you go. Aggregate first, cap rows, and send large output to a CSV in `results/` and read it with `tools/hunt.py summarize`.
3. Triage each result against section 8 (`tools/hunt.py show HNN triage`).
4. Pivot only along the attack path in section 3.
5. Stop and alert the human right away if you see an "Escalate if" condition from section 8.

## C. Triage results the user pastes
If the result has more than about 20 rows, ask the user to save it as a CSV in `results/` and run `tools/hunt.py summarize` on it, rather than pasting it into chat. Classify each row as **benign**, **needs follow-up** or **escalate**, citing the matching row of the hunt's section 8 table. List the next pivot query for anything that isn't benign.

## D. Write up a hunt outcome
Write the report to `results/<date>_<HuntID>.md` (gitignored) using `docs/HUNT_REPORT_TEMPLATE.md`. Every hunt ends with one of three outcomes:
- **Confirmed compromise**
- **No evidence**
- **Data gap**

## E. Turn a hunt into detections
Turn section 10 into rules in the format the user's platform takes, such as Sentinel analytics rules (YAML), Splunk saved searches, Sigma or Defender custom detections. Include the threshold, schedule and expected false positives.

## F. Add or update a hunt (changes to the repo itself)
1. Copy `hunts/_TEMPLATE.md` and keep all 11 sections.
2. Cite sources in section 11 and add the intel to `research/` with source URLs.
3. Add the techniques to `hunts/_techniques/HNN.json` and run `python3 tools/build_navigator_layer.py` and `python3 tools/hunt.py index`.
4. Add a row for the hunt to `00_THREAT_CATALOG_2026.md` and to the README index.
5. Keep the content vendor-neutral and environment-neutral, with no organization-specific details.
