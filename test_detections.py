#!/usr/bin/env python3
"""
test_detections.py  -  Proves each detection rule works.

Run with:  python -m pytest -v   (or just: pytest)

Strategy: build tiny, purpose-made event streams in memory, feed them through
the SAME detection logic detect.py uses, and assert the right alert fires --
and, just as importantly, that benign baselines do NOT (false-positive guard).
"""
import json, subprocess, sys, os
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))

def run_detection_on(events):
    """Write events to the real logs path, run detect.py, return alerts."""
    os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
    os.makedirs(os.path.join(HERE, "alerts"), exist_ok=True)
    with open(os.path.join(HERE, "logs/events.jsonl"), "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    subprocess.run([sys.executable, "detect.py"], cwd=HERE,
                   check=True, capture_output=True)
    return json.load(open(os.path.join(HERE, "alerts/alerts.json")))

def titles(alerts):
    return {a["title"] for a in alerts}

def mitres(alerts):
    return {a["mitre"].split()[0] for a in alerts}

# --- helpers to build events ----------------------------------------------
def ev(**kw):
    base = {"timestamp": kw.pop("timestamp", "2025-02-12T10:00:00"),
            "source": "test", "host": "web01", "action": "x",
            "outcome": "success", "src_ip": "203.0.113.45", "user": "admin"}
    base.update(kw)
    return base

def clock(start_sec):
    from datetime import datetime, timedelta
    t = datetime(2025, 2, 12, 10, 0, 0) + timedelta(seconds=start_sec)
    return t.isoformat()

# --- Rule 1: port scan -----------------------------------------------------
def test_port_scan_fires():
    events = [ev(source="firewall", action="port_probe", outcome="deny",
                 host=f"h{i%5}", dest_port=20+i, timestamp=clock(i))
              for i in range(15)]
    assert "T1046" in mitres(run_detection_on(events))

def test_port_scan_below_threshold_is_quiet():
    events = [ev(source="firewall", action="port_probe", outcome="deny",
                 host="web01", dest_port=20+i, timestamp=clock(i))
              for i in range(5)]  # only 5 probes -> under threshold
    assert "T1046" not in mitres(run_detection_on(events))

# --- Rule 2: brute force + success ----------------------------------------
def test_brute_force_success_is_critical():
    events = [ev(source="ssh", action="login", outcome="failure",
                 timestamp=clock(i)) for i in range(12)]
    events.append(ev(source="ssh", action="login", outcome="success",
                     timestamp=clock(13)))
    alerts = run_detection_on(events)
    hit = [a for a in alerts if a["title"] == "Successful brute-force login"]
    assert hit and hit[0]["severity"] == "CRITICAL"

def test_normal_failed_logins_do_not_alert():
    # 3 scattered fat-fingered failures = normal noise, must stay silent.
    events = [ev(source="ssh", action="login", outcome="failure",
                 user="alice", src_ip="10.0.0.22", timestamp=clock(i*30))
              for i in range(3)]
    assert titles(run_detection_on(events)) == set()

# --- Rule 3: persistence ---------------------------------------------------
def test_account_creation_fires():
    events = [ev(source="edr", action="account_create", new_user="svc_backup")]
    assert "T1136" in mitres(run_detection_on(events))

def test_scheduled_task_fires():
    events = [ev(source="edr", action="scheduled_task_create", task="sys_update")]
    assert "T1053" in mitres(run_detection_on(events))

# --- Rule 4: privilege escalation -----------------------------------------
def test_priv_esc_fires():
    events = [ev(action="privilege_escalation", to="root")]
    assert "T1068" in mitres(run_detection_on(events))

# --- Rule 5: lateral movement ---------------------------------------------
def test_lateral_movement_fires():
    events = [ev(action="internal_connection", host="web01", dest_host="db01")]
    assert "T1021" in mitres(run_detection_on(events))

# --- Rule 6: C2 beaconing --------------------------------------------------
def test_beaconing_fires_on_regular_interval():
    events = [ev(source="proxy", action="http_request", outcome="allow",
                 dest="cdn-analytics.ru", bytes=512, timestamp=clock(i*60))
              for i in range(8)]  # evenly spaced 60s apart
    assert "T1071" in mitres(run_detection_on(events))

# --- Rule 7: exfiltration --------------------------------------------------
def test_mass_file_access_fires():
    events = [ev(source="fileserver", action="file_access", files_touched=4200)]
    assert "T1005" in mitres(run_detection_on(events))

def test_large_transfer_fires():
    events = [ev(source="proxy", action="http_request", outcome="allow",
                 dest="cdn-analytics.ru", bytes=90_000_000)]
    assert "T1041" in mitres(run_detection_on(events))

# --- End-to-end: the full simulator should yield the full campaign --------
def test_full_pipeline_reconstructs_seven_stages():
    subprocess.run([sys.executable, "generate_logs.py"], cwd=HERE,
                   check=True, capture_output=True)
    subprocess.run([sys.executable, "detect.py"], cwd=HERE,
                   check=True, capture_output=True)
    subprocess.run([sys.executable, "correlate.py"], cwd=HERE,
                   check=True, capture_output=True)
    incident = json.load(open(os.path.join(HERE, "alerts/incident.json")))
    assert incident["stages_observed"] == 7


# ---------------------------------------------------------------------------
# Upgrade tests: YAML engine + evaluation harness (the top-1% additions)
# ---------------------------------------------------------------------------
def test_yaml_engine_matches_hardcoded_coverage():
    """The rule-driven engine must catch all 9 kill-chain techniques."""
    subprocess.run([sys.executable, "generate_logs.py"], cwd=HERE, check=True, capture_output=True)
    subprocess.run([sys.executable, "engine.py"], cwd=HERE, check=True, capture_output=True)
    alerts = json.load(open(os.path.join(HERE, "alerts/alerts.json")))
    techniques = {a["mitre"].split()[0] for a in alerts}
    for t in ["T1046","T1110","T1136","T1053","T1068","T1021","T1071","T1005","T1041"]:
        assert t in techniques, f"engine missed {t}"

def test_every_alert_has_a_rule_id():
    """Detection-as-code: every alert must trace to a YAML rule id."""
    alerts = json.load(open(os.path.join(HERE, "alerts/alerts.json")))
    assert all(a.get("rule_id", "").startswith("SOC-") for a in alerts)

def test_evaluation_achieves_perfect_scores():
    """Regression guard: recall/precision must stay at 100% with zero FPs."""
    subprocess.run([sys.executable, "evaluate.py"], cwd=HERE, check=True, capture_output=True)
    sc = json.load(open(os.path.join(HERE, "eval/scorecard.json")))
    assert sc["recall"] == 1.0
    assert sc["precision"] == 1.0
    assert sc["false_positives"] == 0
