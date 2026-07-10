#!/usr/bin/env python3
"""
generate_logs.py  -  Telemetry simulator for the Mini-SOC.

Produces a single normalized JSON-lines event stream (logs/events.jsonl)
containing a realistic 'normal' baseline plus one embedded intrusion that
walks the Cyber Kill Chain. Every attacker action leaves a log shadow --
that is what the detection engine will later hunt for.
"""
import json, random, ipaddress
from datetime import datetime, timedelta

random.seed(1337)  # deterministic runs, so results are reproducible

START = datetime(2025, 2, 12, 8, 0, 0)
EMPLOYEES = ["alice", "bob", "carol", "dave", "erin"]
INTERNAL_HOSTS = ["ws-alice", "ws-bob", "ws-carol", "ws-dave", "web01", "db01", "fileserver"]
CORP_SUBNET = "10.0.0."
events = []

def ev(ts, source, host, action, outcome, src_ip, user, extra=None):
    """Emit one normalized event -- the common schema every log is coerced into."""
    e = {
        "timestamp": ts.isoformat(),
        "source": source,          # which sensor produced it (ssh, firewall, edr, proxy...)
        "host": host,              # where it happened
        "action": action,          # what happened
        "outcome": outcome,        # success / failure / allow / deny
        "src_ip": src_ip,          # who
        "user": user,
    }
    if extra:
        e.update(extra)
    events.append(e)

# ---------------------------------------------------------------------------
# 1. NORMAL BASELINE  -- you cannot recognize 'bad' until you know 'normal'.
# ---------------------------------------------------------------------------
t = START
for _ in range(400):
    t += timedelta(seconds=random.randint(20, 90))
    user = random.choice(EMPLOYEES)
    host = f"ws-{user}"
    internal_ip = CORP_SUBNET + str(random.randint(20, 60))
    roll = random.random()
    if roll < 0.55:  # routine successful logins during work hours
        ev(t, "ssh", host, "login", "success", internal_ip, user)
    elif roll < 0.75:  # normal web browsing via proxy
        ev(t, "proxy", host, "http_request", "allow", internal_ip, user,
           {"dest": random.choice(["cdn.company.com", "docs.google.com", "github.com"])})
    elif roll < 0.90:  # occasional fat-fingered password (normal noise!)
        ev(t, "ssh", host, "login", "failure", internal_ip, user)
    else:  # normal internal file access from own workstation
        ev(t, "fileserver", "fileserver", "file_access", "success", internal_ip, user,
           {"files_touched": random.randint(1, 8)})

# ---------------------------------------------------------------------------
# 2. THE INTRUSION  -- one attacker, walking the kill chain.
#    ATT_IP is the adversary's external address; we tag nothing as "evil"
#    in the data -- the detection engine must *earn* every alert.
# ---------------------------------------------------------------------------
ATT_IP = "203.0.113.45"
t = START + timedelta(hours=2, minutes=15)

# --- Stage 1: Reconnaissance (port scan) -> fan-out across many ports/hosts
for i in range(30):
    t += timedelta(seconds=2)
    ev(t, "firewall", random.choice(INTERNAL_HOSTS), "port_probe", "deny", ATT_IP, "-",
       {"dest_port": random.choice([21, 22, 23, 25, 80, 443, 3306, 3389, 8080])})

# --- Stage 2: Initial access (SSH brute force that SUCCEEDS)
t += timedelta(minutes=3)
for i in range(25):
    t += timedelta(seconds=1)
    ev(t, "ssh", "web01", "login", "failure", ATT_IP, "admin")
t += timedelta(seconds=2)
ev(t, "ssh", "web01", "login", "success", ATT_IP, "admin")   # <-- the transition

# --- Stage 3: Persistence (new account + scheduled task created)
t += timedelta(minutes=1)
ev(t, "edr", "web01", "account_create", "success", ATT_IP, "admin", {"new_user": "svc_backup"})
ev(t, "edr", "web01", "scheduled_task_create", "success", ATT_IP, "admin", {"task": "sys_update"})

# --- Stage 4: Privilege escalation (normal-looking user does admin action)
t += timedelta(minutes=2)
ev(t, "edr", "web01", "privilege_escalation", "success", ATT_IP, "admin", {"to": "root"})

# --- Stage 5: Lateral movement (web01 reaches hosts it never talks to)
t += timedelta(minutes=4)
for dst in ["db01", "fileserver"]:
    t += timedelta(seconds=30)
    ev(t, "netflow", "web01", "internal_connection", "success", "10.0.0.51", "admin",
       {"dest_host": dst})

# --- Stage 6: Command-and-Control (regular beacon to unknown host)
t += timedelta(minutes=1)
for i in range(12):
    t += timedelta(seconds=60)  # metronome-like -> the tell
    ev(t, "proxy", "web01", "http_request", "allow", "10.0.0.51", "admin",
       {"dest": "cdn-analytics.ru", "bytes": 512})

# --- Stage 7: Exfiltration (bulk file access + large outbound transfer)
t += timedelta(minutes=2)
ev(t, "fileserver", "fileserver", "file_access", "success", "10.0.0.51", "admin",
   {"files_touched": 4200})
ev(t, "proxy", "web01", "http_request", "allow", "10.0.0.51", "admin",
   {"dest": "cdn-analytics.ru", "bytes": 90_000_000})

# ---------------------------------------------------------------------------
# 3. SHUFFLE + WRITE  -- real logs arrive interleaved, not neatly ordered.
# ---------------------------------------------------------------------------
events.sort(key=lambda e: e["timestamp"])

with open("logs/events.jsonl", "w") as f:
    for e in events:
        f.write(json.dumps(e) + "\n")

print(f"[+] Generated {len(events)} normalized events -> logs/events.jsonl")
print(f"[+] Baseline noise + a 7-stage intrusion from {ATT_IP} are now buried in the stream.")
