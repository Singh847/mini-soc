#!/usr/bin/env python3
"""
engine.py  -  Rule-driven detection engine (detection-as-code).

Unlike detect.py (rules hardcoded in Python), this engine loads declarative
rules from rules/detections.yaml and evaluates them with generic logic
handlers. Adding a detection = adding YAML. This is the architecture real
detection teams use: the engine is stable; the rules are data that analysts
own, version-control, and peer-review.

Emits alerts to alerts/alerts.json (same schema as before, plus rule_id).
"""
import json, yaml
from collections import defaultdict
from datetime import datetime

def load_events(path="logs/events.jsonl"):
    with open(path) as f:
        return [json.loads(line) for line in f]

def load_rules(path="rules/detections.yaml"):
    with open(path) as f:
        return yaml.safe_load(f)

def ts(e):
    return datetime.fromisoformat(e["timestamp"])

def matches(event, where):
    """Generic predicate: event matches if all where-fields equal."""
    return all(event.get(k) == v for k, v in where.items())

# --- one handler per logic 'type' ----------------------------------------
def h_match(events, lg):
    return [e for e in events if matches(e, lg["where"])]

def h_count(events, lg):
    groups = defaultdict(list)
    for e in events:
        if matches(e, lg["where"]):
            key = tuple(e.get(g) for g in lg["group_by"])
            groups[key].append(e)
    hits = []
    for key, evs in groups.items():
        if len(evs) >= lg["threshold"]:
            hits.append(evs[-1] | {"_count": len(evs), "_group": key})
    return hits

def h_distinct_count(events, lg):
    groups = defaultdict(set)
    sample = {}
    for e in events:
        if matches(e, lg["where"]):
            g = e.get(lg["group_by"])
            groups[g].add(tuple(e.get(f) for f in lg["count_distinct"]))
            sample[g] = e
    return [sample[g] | {"_count": len(s)} for g, s in groups.items()
            if len(s) >= lg["threshold"]]

def h_field_threshold(events, lg):
    return [e for e in events
            if matches(e, lg["where"]) and e.get(lg["field"], 0) >= lg["threshold"]]

def h_threshold_then_success(events, lg):
    fails = defaultdict(int); hits = []
    for e in sorted(events, key=ts):
        if not matches(e, lg["where"]):
            continue
        key = tuple(e.get(g) for g in lg["group_by"])
        if e.get("outcome") == "failure":
            fails[key] += 1
        elif e.get("outcome") == "success" and fails.get(key, 0) >= lg["fail_threshold"]:
            hits.append(e | {"_count": fails[key]})
    return hits

def h_count_suppress(events, lg):
    """Count failures per group, but suppress groups that later succeeded."""
    fails = defaultdict(int); succeeded = set(); sample = {}
    for e in sorted(events, key=ts):
        if not matches(e, {k: v for k, v in lg["where"].items() if k != "outcome"}):
            continue
        key = tuple(e.get(g) for g in lg["group_by"])
        if e.get("outcome") == "failure":
            fails[key] += 1; sample[key] = e
        elif e.get("outcome") == "success":
            succeeded.add(key)
    return [sample[k] | {"_count": n} for k, n in fails.items()
            if n >= lg["threshold"] and k not in succeeded]

def h_regular_interval(events, lg):
    groups = defaultdict(list)
    for e in events:
        if matches(e, lg["where"]) and str(e.get("dest", "")).endswith(lg["dest_suffix"]):
            groups[tuple(e.get(g) for g in lg["group_by"])].append(ts(e))
    hits = []
    for key, times in groups.items():
        if len(times) < lg["min_events"]:
            continue
        times.sort()
        gaps = sorted((times[i+1]-times[i]).total_seconds() for i in range(len(times)-1))
        # Use the MEDIAN gap as the expected interval, then require that a strong
        # majority of gaps cluster around it. This tolerates a few outlier gaps
        # (e.g. an exfil burst to the same host) without losing the beacon signal.
        median = gaps[len(gaps)//2]
        regular = sum(1 for g in gaps if abs(g-median) < lg["jitter_seconds"])
        if median > 0 and regular >= max(lg["min_events"]-2, len(gaps)*0.6):
            hits.append({"host": key[0], "dest": key[1], "src_ip": "-",
                         "_count": len(times), "_avg": median})
    return hits

HANDLERS = {
    "match": h_match, "count": h_count, "distinct_count": h_distinct_count,
    "field_threshold": h_field_threshold,
    "threshold_then_success": h_threshold_then_success,
    "regular_interval": h_regular_interval,
}

def build_evidence(rule, hit):
    lg = rule["logic"]
    t = lg["type"]
    if t == "threshold_then_success":
        return f"{hit.get('_count')} failures then SUCCESS on {hit.get('host')} (user={hit.get('user')})"
    if t == "distinct_count":
        return f"{hit.get('_count')} unique probes from {hit.get('src_ip')}"
    if t == "regular_interval":
        return f"{hit['_count']} beacons to {hit['dest']} every ~{hit['_avg']:.0f}s"
    if t == "field_threshold":
        f = lg["field"]; return f"{hit.get(f)} {f} on {hit.get('host')}"
    if t == "count":
        return f"{hit.get('_count')} failed logins on {hit.get('host')}"
    # match
    extra = hit.get("new_user") or hit.get("task") or hit.get("dest_host") or hit.get("to") or ""
    return f"{rule['name']} on {hit.get('host')} {('('+str(extra)+')') if extra else ''}".strip()

def run(events, rules):
    alerts = []
    for rule in rules:
        lg = rule["logic"]
        handler = HANDLERS[lg["type"]] if not lg.get("suppress_if_success") else h_count_suppress
        for hit in handler(events, lg):
            alerts.append({
                "rule_id": rule["id"], "severity": rule["severity"],
                "title": rule["name"], "mitre": rule["mitre"],
                "kill_chain": rule["kill_chain"],
                "entity": hit.get("src_ip", "-"),
                "evidence": build_evidence(rule, hit),
            })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: order[a["severity"]])
    return alerts

if __name__ == "__main__":
    events = load_events()
    rules = load_rules()
    alerts = run(events, rules)
    json.dump(alerts, open("alerts/alerts.json", "w"), indent=2)
    print(f"[+] Loaded {len(rules)} YAML rules; evaluated {len(events)} events.")
    print(f"[+] {len(alerts)} alerts -> alerts/alerts.json\n")
    for a in alerts:
        print(f"  {a['rule_id']}  [{a['severity']:8}] {a['title']:34} | {a['mitre']}")
