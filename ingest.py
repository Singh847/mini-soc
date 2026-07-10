#!/usr/bin/env python3
"""
ingest.py  -  Turn REAL log formats into the normalized schema.

The simulator is great for demos, but a SOC ingests real sources. This parser
reads two common ones and normalizes them into the exact JSON schema detect.py
expects -- proving the engine works on genuine telemetry, not just synthetic.

Supported:
  * Linux /var/log/auth.log  (SSH login successes/failures)
  * Sysmon-style JSON lines  (process create, network connect)

Usage:
  python ingest.py samples/auth.log samples/sysmon.jsonl
  python detect.py            # then hunt the normalized output as usual
"""
import json, re, sys
from datetime import datetime

OUT = "logs/events.jsonl"
normalized = []

# --- Parser 1: Linux auth.log (syslog) ------------------------------------
# Example lines:
#   Feb 12 10:22:01 web01 sshd[2451]: Failed password for admin from 203.0.113.45 port 51988 ssh2
#   Feb 12 10:22:14 web01 sshd[2455]: Accepted password for admin from 203.0.113.45 port 52001 ssh2
AUTH_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+password\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+\d+"
)
MONTHS = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1)}

def parse_auth_log(path, year=2025):
    n = 0
    for line in open(path):
        m = AUTH_RE.search(line)
        if not m:
            continue
        ts = datetime(year, MONTHS[m["mon"]], int(m["day"]),
                      *map(int, m["time"].split(":")))
        normalized.append({
            "timestamp": ts.isoformat(),
            "source": "ssh",
            "host": m["host"],
            "action": "login",
            "outcome": "success" if m["result"] == "Accepted" else "failure",
            "src_ip": m["ip"],
            "user": m["user"],
        })
        n += 1
    return n

# --- Parser 2: Sysmon-style JSON lines ------------------------------------
# Maps Windows Sysmon Event IDs to our normalized actions.
#   EventID 1  = process create   -> we surface admin/priv actions
#   EventID 3  = network connect   -> internal_connection / http_request
#   EventID 4720 (Security) = account create -> account_create
def parse_sysmon(path):
    n = 0
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        eid = r.get("EventID")
        ts = r.get("UtcTime") or r.get("timestamp")
        host = r.get("Computer", "unknown")
        user = r.get("User", "-")
        ip = r.get("SourceIp") or r.get("src_ip", "-")
        base = {"timestamp": ts, "source": "edr", "host": host,
                "outcome": "success", "src_ip": ip, "user": user}
        if eid == 4720:
            base.update({"action": "account_create",
                         "new_user": r.get("TargetUserName", "?")})
        elif eid == 3:
            dst = r.get("DestinationHostname") or r.get("DestinationIp", "?")
            if r.get("DestinationPort") in (80, 443):
                base.update({"source": "proxy", "action": "http_request",
                             "outcome": "allow", "dest": dst,
                             "bytes": r.get("bytes", 0)})
            else:
                base.update({"source": "netflow", "action": "internal_connection",
                             "dest_host": dst})
        elif eid == 1 and "escalat" in (r.get("CommandLine", "").lower()):
            base.update({"action": "privilege_escalation", "to": "root"})
        else:
            continue
        normalized.append(base)
        n += 1
    return n

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python ingest.py <auth.log> [sysmon.jsonl]")
        sys.exit(1)
    total = 0
    for path in sys.argv[1:]:
        if path.endswith(".log"):
            c = parse_auth_log(path); print(f"[+] auth.log  : {c} SSH events from {path}")
        else:
            c = parse_sysmon(path);   print(f"[+] sysmon     : {c} events from {path}")
        total += c
    normalized.sort(key=lambda e: e["timestamp"])
    with open(OUT, "w") as f:
        for e in normalized:
            f.write(json.dumps(e) + "\n")
    print(f"[+] Normalized {total} real-format events -> {OUT}")
    print(f"[+] Now run:  python detect.py")
