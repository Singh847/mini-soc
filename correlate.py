#!/usr/bin/env python3
"""
correlate.py  -  From scattered alerts to ONE incident.

Nine alerts on a screen are just dots. The analyst's real skill is joining
them: same adversary, one campaign, a timeline. This engine groups alerts by
the shared adversary indicator (the attacker IP and the pivoted internal IP it
became), orders them by kill-chain stage, and emits a single incident with a
recommended, evidence-preserving response -- the lived version of the IR
lifecycle (Identify -> Contain -> Eradicate -> Recover -> Lessons Learned).
"""
import json

alerts = json.load(open("alerts/alerts.json"))

# The adversary used one external IP for recon+access, then pivoted onto an
# internal IP (10.0.0.51 = web01) for everything post-compromise. Correlation
# means recognizing those two identities are the SAME campaign.
ADVERSARY = {"203.0.113.45", "10.0.0.51"}

KILL_CHAIN_ORDER = [
    "Reconnaissance", "Initial Access", "Credential Access", "Persistence",
    "Privilege Escalation", "Lateral Movement", "Command & Control",
    "Collection", "Exfiltration",
]

campaign = [a for a in alerts if a["entity"] in ADVERSARY]
campaign.sort(key=lambda a: KILL_CHAIN_ORDER.index(a["kill_chain"])
              if a["kill_chain"] in KILL_CHAIN_ORDER else 99)

incident = {
    "incident_id": "INC-2025-0212-001",
    "title": "Full kill-chain intrusion via SSH brute force on web01",
    "severity": "CRITICAL",
    "adversary_indicators": sorted(ADVERSARY),
    "stages_observed": len({a["kill_chain"] for a in campaign}),
    "alert_count": len(campaign),
    "timeline": [
        {"stage": a["kill_chain"], "action": a["title"],
         "mitre": a["mitre"], "evidence": a["evidence"]}
        for a in campaign
    ],
    "recommended_response": [
        "CONTAIN: network-isolate web01 (keep powered on to preserve volatile "
        "memory evidence -- do NOT pull the plug and tip off the attacker).",
        "CONTAIN: block 203.0.113.45 at the perimeter firewall.",
        "CONTAIN: block egress to cdn-analytics.ru at the proxy (kills C2 + exfil).",
        "ERADICATE: disable the rogue 'svc_backup' account and remove the "
        "'sys_update' scheduled task (the persistence footholds).",
        "ERADICATE: force password reset for 'admin' and rotate SSH keys.",
        "RECOVER: rebuild web01 from known-good backup -- but ONLY after the "
        "entry vector (exposed SSH + weak admin password) is closed, or they walk back in.",
        "LESSONS LEARNED: convert these 7 detections into standing SIEM rules; "
        "enforce MFA + key-only SSH; restrict web01 east-west traffic.",
    ],
}

json.dump(incident, open("alerts/incident.json", "w"), indent=2)

print(f"[+] Correlated {len(campaign)} alerts into 1 incident: {incident['incident_id']}")
print(f"[+] Adversary linked across indicators: {', '.join(sorted(ADVERSARY))}")
print(f"[+] Kill-chain stages reconstructed: {incident['stages_observed']}/7\n")
print("    ATTACK TIMELINE (kill-chain order)")
print("    " + "-"*60)
for i, step in enumerate(incident["timeline"], 1):
    print(f"    {i}. [{step['stage']:20}] {step['action']}")
print(f"\n[+] Incident + response playbook -> alerts/incident.json")
