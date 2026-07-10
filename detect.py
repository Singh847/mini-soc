#!/usr/bin/env python3
"""
detect.py  -  The SIEM correlation engine.

Loads the normalized event stream and runs a set of detection rules.
Each rule = a precise, countable condition (threshold + grouping + window)
that turns a fuzzy worry into a machine-evaluable pattern. Every alert is
tagged with its MITRE ATT&CK technique and its Cyber Kill Chain stage, so an
analyst instantly knows what the attacker did and what they'll try next.
"""
import json
from collections import defaultdict
from datetime import datetime

def load_events(path="logs/events.jsonl"):
    with open(path) as f:
        return [json.loads(line) for line in f]

def ts(e):
    return datetime.fromisoformat(e["timestamp"])

events = load_events()
alerts = []

def alert(sev, title, technique, kc_stage, entity, evidence):
    alerts.append({
        "severity": sev, "title": title, "mitre": technique,
        "kill_chain": kc_stage, "entity": entity, "evidence": evidence,
    })

# --- Rule 1: Port scan (Recon) -------------------------------------------
# Pattern: one src_ip hitting MANY distinct ports/hosts via denied probes.
probes = defaultdict(set)
for e in events:
    if e["action"] == "port_probe":
        probes[e["src_ip"]].add((e["host"], e.get("dest_port")))
for ip, hits in probes.items():
    if len(hits) >= 10:
        alert("MEDIUM", "Port scan detected", "T1046 Network Service Discovery",
              "Reconnaissance", ip, f"{len(hits)} unique host:port probes denied")

# --- Rule 2: Brute force + SUCCESS (Initial Access) ----------------------
# The high-value correlation: many failures THEN a success from same IP+host.
fails = defaultdict(int)
success_after = {}
for e in sorted(events, key=ts):
    if e["action"] == "login" and e["source"] == "ssh":
        key = (e["src_ip"], e["host"])
        if e["outcome"] == "failure":
            fails[key] += 1
        elif e["outcome"] == "success" and fails.get(key, 0) >= 10:
            success_after[key] = fails[key]
for (ip, host), n in success_after.items():
    alert("CRITICAL", "Successful brute-force login", "T1110 Brute Force",
          "Initial Access", ip, f"{n} failures then SUCCESS on {host} (user=admin)")
for (ip, host), n in fails.items():
    if n >= 10 and (ip, host) not in success_after:
        alert("MEDIUM", "Brute-force attempt (no success)", "T1110 Brute Force",
              "Credential Access", ip, f"{n} failed logins on {host}")

# --- Rule 3: Persistence -------------------------------------------------
for e in events:
    if e["action"] == "account_create":
        alert("HIGH", "New account created post-compromise", "T1136 Create Account",
              "Persistence", e["src_ip"], f"new_user={e.get('new_user')} on {e['host']}")
    if e["action"] == "scheduled_task_create":
        alert("HIGH", "Scheduled task created", "T1053 Scheduled Task",
              "Persistence", e["src_ip"], f"task={e.get('task')} on {e['host']}")

# --- Rule 4: Privilege escalation ----------------------------------------
for e in events:
    if e["action"] == "privilege_escalation":
        alert("HIGH", "Privilege escalation to root", "T1068 Privilege Escalation",
              "Privilege Escalation", e["src_ip"], f"{e['user']} -> {e.get('to')} on {e['host']}")

# --- Rule 5: Lateral movement --------------------------------------------
# web01 is a web server; it should NOT initiate connections to db/file hosts.
for e in events:
    if e["action"] == "internal_connection" and e["host"] == "web01":
        alert("HIGH", "Lateral movement from web01", "T1021 Remote Services",
              "Lateral Movement", e["src_ip"], f"web01 -> {e.get('dest_host')} (unusual east-west)")

# --- Rule 6: C2 beaconing ------------------------------------------------
# Regular, evenly-spaced connections to one external dest = machine, not human.
beacons = defaultdict(list)
for e in events:
    if e["action"] == "http_request" and e.get("dest", "").endswith(".ru"):
        beacons[(e["host"], e["dest"])].append(ts(e))
for (host, dest), times in beacons.items():
    if len(times) >= 5:
        gaps = [(times[i+1]-times[i]).total_seconds() for i in range(len(times)-1)]
        avg = sum(gaps)/len(gaps)
        regular = all(abs(g-avg) < 5 for g in gaps)  # near-constant interval
        if regular:
            alert("HIGH", "C2 beaconing detected", "T1071 Application Layer Protocol",
                  "Command & Control", host, f"{len(times)} beacons to {dest} every ~{avg:.0f}s")

# --- Rule 7: Exfiltration ------------------------------------------------
for e in events:
    if e.get("files_touched", 0) >= 1000:
        alert("CRITICAL", "Mass file access (staging)", "T1005 Data from Local System",
              "Collection", e["src_ip"], f"{e['files_touched']} files touched on {e['host']}")
    if e.get("bytes", 0) >= 10_000_000:
        alert("CRITICAL", "Large data exfiltration", "T1041 Exfiltration Over C2",
              "Exfiltration", e["src_ip"], f"{e['bytes']/1e6:.0f} MB to {e.get('dest')}")

# --- Output --------------------------------------------------------------
order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
alerts.sort(key=lambda a: order[a["severity"]])
with open("alerts/alerts.json", "w") as f:
    json.dump(alerts, f, indent=2)

print(f"[+] Ran 7 detection rules over {len(events)} events.")
print(f"[+] {len(alerts)} alerts written -> alerts/alerts.json\n")
for a in alerts:
    print(f"  [{a['severity']:8}] {a['title']:38} | {a['mitre']}")
