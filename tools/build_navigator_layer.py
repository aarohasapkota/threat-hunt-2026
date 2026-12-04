#!/usr/bin/env python3
"""Build an ATT&CK Navigator layer from hunts/_techniques/*.json.

Each technique is scored by how many hunts cover it. The comment lists the
hunt IDs, and the metadata carries the P1/P2/P3 split.

Usage: python3 tools/build_navigator_layer.py
Output: navigator/threat_hunt_2026_layer.json  (Navigator: Open Existing Layer -> Upload from local)
"""
import json
import pathlib
from collections import defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "hunts" / "_techniques"
OUT = ROOT / "navigator" / "threat_hunt_2026_layer.json"

cover = defaultdict(list)       # technique -> [hunt ids]
prio = defaultdict(set)         # technique -> {P1, P2, ...}
hunts = []
for f in sorted(SRC.glob("H*.json")):
    d = json.loads(f.read_text())
    hunts.append(d)
    for t in sorted(set(d["techniques"])):
        cover[t].append(d["id"])
        prio[t].add(d.get("priority", "P2"))

techniques = []
for t, ids in sorted(cover.items()):
    techniques.append({
        "techniqueID": t,
        "score": len(ids),
        "comment": "Hunts: " + ", ".join(ids),
        "enabled": True,
        "showSubtechniques": True,
        "metadata": [{"name": "priority", "value": "/".join(sorted(prio[t]))}],
    })

max_score = max((x["score"] for x in techniques), default=1)
layer = {
    "name": "Threat Hunt Program 2026",
    "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": "18"},
    "domain": "enterprise-attack",
    "description": f"{len(hunts)} hunt hypotheses built from the 2026 threat landscape. Score = number of hunts covering the technique.",
    "techniques": techniques,
    "gradient": {"colors": ["#fff3b0", "#f4a261", "#d62828"], "minValue": 1, "maxValue": max_score},
    "legendItems": [
        {"label": "Covered by 1 hunt", "color": "#fff3b0"},
        {"label": f"Covered by {max_score} hunts", "color": "#d62828"},
    ],
    "showTacticRowBackground": True,
    "selectSubtechniquesWithParent": False,
    "layout": {"layout": "side", "showID": True, "showName": True},
}
OUT.parent.mkdir(exist_ok=True)
OUT.write_text(json.dumps(layer, indent=2))

# Also write a coverage table in markdown for the README
md = ["| Technique | # hunts | Hunts |", "|---|---|---|"]
for x in sorted(techniques, key=lambda x: (-x["score"], x["techniqueID"])):
    md.append(f"| {x['techniqueID']} | {x['score']} | {x['comment'][7:]} |")
(ROOT / "navigator" / "technique_coverage.md").write_text(
    "# ATT&CK technique coverage across hunts\n\n" + "\n".join(md) + "\n")
print(f"{len(hunts)} hunts, {len(techniques)} techniques -> {OUT}")
