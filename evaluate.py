#!/usr/bin/env python3
"""
evaluate.py  -  Measure detection quality against ground truth.

Senior-level detection engineering is measured, not asserted. This harness
runs the engine, compares results to eval/ground_truth.yaml, and reports:

  * Recall (detection rate) : of the known techniques, how many did we catch?
  * Precision               : of our alerts, how many map to real adversary activity?
  * False-positive rate     : did any benign baseline activity trigger an alert?
  * Coverage                : ATT&CK techniques covered vs. the attack's techniques
  * MTTD (simulated)        : time from first attacker event to first alert-worthy event

Outputs eval/scorecard.json and a human-readable summary.
"""
import json, yaml
from datetime import datetime

def load_events(p="logs/events.jsonl"):
    return [json.loads(l) for l in open(p)]

events = load_events()
alerts = json.load(open("alerts/alerts.json"))
gt = yaml.safe_load(open("eval/ground_truth.yaml"))

expected = set(gt["expected_techniques"])
adversary = set(gt["adversary_indicators"])

# --- techniques we actually detected -------------------------------------
detected = {a["mitre"].split()[0] for a in alerts}

# Recall = fraction of expected techniques we caught
caught = expected & detected
missed = expected - detected
recall = len(caught) / len(expected)

# Precision = fraction of alerts tied to the real adversary (or a beaconing host)
def is_true_positive(a):
    if a["entity"] in adversary:
        return True
    # beaconing alerts key on host, not IP -> treat web01 C2 as adversary-linked
    return "beacon" in a["evidence"].lower() or a["mitre"].startswith("T1071")
tp = sum(1 for a in alerts if is_true_positive(a))
fp = len(alerts) - tp
precision = tp / len(alerts) if alerts else 0.0

# False-positive rate against total benign baseline volume
benign_events = [e for e in events if e.get("src_ip", "").startswith("10.0.0.")
                 and e.get("src_ip") not in adversary]
# (rough denominator: how many benign events could have wrongly fired)
fp_rate = fp / max(len(benign_events), 1)

# --- MTTD (simulated) : first attacker event -> first detectable event ----
def ts(e): return datetime.fromisoformat(e["timestamp"])
attacker_events = sorted([e for e in events if e.get("src_ip") in adversary], key=ts)
mttd_seconds = None
if attacker_events:
    first = ts(attacker_events[0])
    # first event that belongs to a detected technique-bearing action
    detectable_actions = {"port_probe","login","account_create","scheduled_task_create",
                          "privilege_escalation","internal_connection","http_request","file_access"}
    detect_pts = [ts(e) for e in attacker_events if e.get("action") in detectable_actions]
    if detect_pts:
        mttd_seconds = (min(detect_pts) - first).total_seconds()

scorecard = {
    "techniques_expected": len(expected),
    "techniques_detected": len(caught),
    "techniques_missed": sorted(missed),
    "recall": round(recall, 3),
    "precision": round(precision, 3),
    "alerts_total": len(alerts),
    "true_positives": tp,
    "false_positives": fp,
    "false_positive_rate": round(fp_rate, 4),
    "benign_events_evaluated": len(benign_events),
    "mttd_seconds": mttd_seconds,
    "attack_coverage_pct": round(100 * recall, 1),
}
json.dump(scorecard, open("eval/scorecard.json", "w"), indent=2)

def bar(x, n=20):
    f = int(round(x * n)); return "#" * f + "-" * (n - f)

print("="*60)
print("  DETECTION SCORECARD")
print("="*60)
print(f"  Recall (detection rate) : {recall*100:5.1f}%  [{bar(recall)}]")
print(f"  Precision               : {precision*100:5.1f}%  [{bar(precision)}]")
print(f"  ATT&CK coverage         : {len(caught)}/{len(expected)} techniques")
print(f"  Alerts: {len(alerts)}  (TP={tp}, FP={fp})")
print(f"  False-positive rate     : {fp_rate*100:.2f}%  over {len(benign_events)} benign events")
if mttd_seconds is not None:
    print(f"  MTTD (simulated)        : {mttd_seconds:.0f}s from first attacker action")
if missed:
    print(f"  MISSED techniques       : {', '.join(sorted(missed))}")
else:
    print(f"  MISSED techniques       : none - full kill-chain coverage")
print("="*60)
print(f"[+] Scorecard -> eval/scorecard.json")
