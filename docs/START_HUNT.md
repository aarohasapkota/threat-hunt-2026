# Start-hunt procedure (for agents)

Triggered by `/hunt`, "start a hunt", "next hunt", "continue the hunt" or similar. ARG is whatever follows: empty, a hunt ID like `H22`, or `continue`. Keep every step cheap: use `tools/hunt.py`, never open whole hunt files, and keep replies short.

## Step 0: environment (first time only)
If `environment.local.md` doesn't exist, interview the user with at most 8 short questions (SIEM and query language, EDR, identity provider, email, perimeter/VPN vendors, cloud, whether you can run queries or they will paste results, and any limits). Write the answers into `environment.local.md` using the headings from `environment.example.md`, and keep it under about 40 lines. Then continue.

## Step 1: pick the hunt
- **ARG empty or "next":** run `python3 tools/hunt.py next 8`. Drop hunts whose "needs" don't match `environment.local.md`. Show the user at most 3 recommendations (ID, title, one-line reason), and suggest marking the rest N/A. Wait for them to choose.
- **ARG "continue":** run `python3 tools/hunt.py status`, open the IN PROGRESS report in `results/`, and resume from its "Next step" line.
- **ARG is a hunt ID:** go to step 2.

## Step 2: open the report
Run `python3 tools/hunt.py start <ID>`. If a report already exists, read it and resume from "Next step". The report in `results/` is the hunt's memory: update it after every step so that a new chat can continue.

## Step 3: data-source check
Run `python3 tools/hunt.py show <ID> hyp data`. Compare it with `environment.local.md`, fill in the report's "Data source checks" table, and tell the user in one line what's missing. If a critical source is missing, offer to finish the hunt as **Data gap**.

## Step 4: queries, one at a time
For each query (list them with `python3 tools/hunt.py queries <ID>`, then get one with `query <ID> Qn`):
1. Adapt it to the user's platform and fields, with aggregation first and a row cap.
2. **If the user runs queries themselves:** give them only the query, and ask them to reply with "0 hits", ≤20 rows, or a CSV saved in `results/`. **If you can run queries (read-only):** run it.
3. Triage the results with `python3 tools/hunt.py show <ID> triage`. For a CSV, use `python3 tools/hunt.py summarize`.
4. Add a row to the report's Queries and Findings tables, and update "Next step".
5. On any "Escalate if" match, **stop and tell the user right away**, recommend the section 9 actions (`show <ID> respond`), and don't take them yourself.

## Step 5: close
Run `python3 tools/hunt.py show <ID> check detect`. Tick the checklist and set **Outcome** to one of: Confirmed compromise, No evidence, Data gap, or N/A. List the data gaps as logging requests and the detections worth creating. Then tell the user: *"Done. Start a new chat and type `/hunt` for the next one."* A fresh chat keeps costs low.
