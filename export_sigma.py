#!/usr/bin/env python3
"""
export_sigma.py  -  Convert our YAML detections into Sigma rules.

Sigma is the industry-standard, SIEM-agnostic detection format ("the YARA for
logs"). Exporting to it means these detections could be converted to Splunk
SPL, Elastic, Sentinel, or QRadar with the standard `sigma` CLI. This is what
makes a detection library portable and credible to a SOC team.

Writes one .yml per rule into sigma_rules/.
"""
import os, yaml

os.makedirs("sigma_rules", exist_ok=True)
rules = yaml.safe_load(open("rules/detections.yaml"))

LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

def to_sigma(rule):
    lg = rule["logic"]
    where = lg.get("where", {})
    # Build a Sigma detection block from our where-clause (best-effort mapping).
    selection = {k: v for k, v in where.items()}
    sigma = {
        "title": rule["name"],
        "id": rule["id"],
        "status": "experimental",
        "description": rule["rationale"],
        "references": [f"https://attack.mitre.org/techniques/{rule['mitre'].split()[0]}/"],
        "author": "mini-soc",
        "tags": [f"attack.{rule['mitre'].split()[0].lower()}",
                 f"attack.{rule['kill_chain'].lower().replace(' ', '_').replace('&','and')}"],
        "logsource": {"product": "mini-soc", "service": where.get("source", "any")},
        "detection": {
            "selection": selection,
            "condition": "selection"
        },
        "falsepositives": [rule["fp_notes"]],
        "level": LEVEL[rule["severity"]],
    }
    # Note thresholds/sequences that Sigma's base grammar can't fully express.
    if lg["type"] in ("count", "distinct_count", "field_threshold",
                      "threshold_then_success", "regular_interval"):
        sigma["detection"]["condition"] = (
            f"selection | {lg['type']}  # requires correlation/aggregation backend")
    return sigma

count = 0
for rule in rules:
    doc = to_sigma(rule)
    path = f"sigma_rules/{rule['id'].lower()}_{rule['name'].lower().replace(' ', '_').replace('(', '').replace(')', '')}.yml"
    with open(path, "w") as f:
        yaml.safe_dump(doc, f, sort_keys=False, default_flow_style=False)
    count += 1

print(f"[+] Exported {count} Sigma rules -> sigma_rules/")
print(f"[+] Convert to a real SIEM with, e.g.:  sigma convert -t splunk sigma_rules/")
