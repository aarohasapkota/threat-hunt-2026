# HXX — <Short hunt title>

| Field | Value |
|---|---|
| Hunt ID | HXX |
| Category | Edge / Server app / Endpoint / Identity / Cloud-SaaS / Supply chain / AI / Email-Insider / Actor |
| Priority | P1 (hunt this week) / P2 (this month) / P3 (quarterly) |
| Intel basis | CVEs, campaigns, actors (with date + source file ref, e.g. `research/02 §4`) |
| Intel confidence | High (primary/KEV) / Medium (secondary) / Low (single-source, marked unverified) |
| Preconditions | What must exist in our environment for this to matter (e.g. "we run PAN-OS with GlobalProtect exposed") |
| Time window | Look-back to use (e.g. 90 days, or since vuln disclosure date) |

## 1. Hypothesis
One or two sentences in the form: *"An adversary [who/what capability] has [initial access via X] and is [doing Y] in our environment, which would be visible as [Z]."*

## 2. Threat intel summary
3-8 bullets: what happened in the wild in 2026, who did it, what they did after access.

## 3. Expected attack path (ATT&CK)
| Step | Tactic | Technique (ID) | What the attacker would do in OUR environment |
|---|---|---|---|
| 1 | Initial Access | T1190 Exploit Public-Facing Application | ... |

## 4. Data sources required
| Source | Table / index / log | Needed for steps |
|---|---|---|

## 5. What to look for (detailed)
Grouped by attack step. Concrete: process names, parent/child, command-line substrings, event IDs + fields, registry keys, file paths, URLs, header names, log fields, thresholds, timing correlations.

## 6. Hunt queries
KQL (Microsoft Defender XDR / Sentinel) first; Splunk SPL where useful. Each query: purpose, query, how to read results. Queries are starting points — tune table/field names to your schema.

## 7. Checklist
- [ ] Scoping item ...
- [ ] Data-source availability confirmed ...
- [ ] Query / check ...
- [ ] Triage step ...
- [ ] Document outcome ...

## 8. Triage: benign vs malicious
| Observation | Likely benign if | Escalate if |
|---|---|---|

## 9. If confirmed (first response)
Containment steps specific to this threat (≤8 bullets).

## 10. Detection engineering follow-up
Which queries become analytics rules; hardening controls that close the gap.

## 11. References
Source URLs (from research files).
