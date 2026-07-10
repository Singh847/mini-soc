# Mini-SOC-in-a-Box

A self-contained detection-and-response pipeline that simulates a full
kill-chain intrusion, hunts it with a SIEM-style correlation engine, maps every
finding to MITRE ATT&CK, correlates the alerts into one incident with a response
playbook, and renders an analyst dashboard. Built to exercise the whole
cybersecurity workflow end to end.

## Run it

### Windows + VS Code (recommended)
1. Unzip the project and open the `mini-soc` folder in VS Code
   (File -> Open Folder).
2. Install the **Python** extension (Microsoft) if prompted.
3. Press **Ctrl+Shift+B** (Run Build Task) -> runs the full pipeline via the
   pre-configured `Run full SOC pipeline` task. No bash needed.
4. Open `dashboard/index.html` (right-click -> Open with Live Server, or just
   open it in a browser).

Debugging: press **F5** and pick any `Debug: ...` config to step through a
script with breakpoints.

### Windows without VS Code
- Double-click **`run_soc.bat`**, OR
- In PowerShell: `./run_soc.ps1` (if blocked, first run
  `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`).
- Verify evidence integrity anytime: `./verify_integrity.ps1`

### macOS / Linux
```bash
./run_soc.sh
```

> Requires **Python 3** only (standard library — no pip installs needed).
> Check with `python --version` (Windows) or `python3 --version`.


## Architecture (data flows left to right)
```
generate_logs.py  ->  detect.py   ->  correlate.py   ->  build_dashboard.py
   telemetry          SIEM rules      incident +          analyst
 (baseline+attack)   (MITRE-mapped)   IR playbook         dashboard
```

## Components & why each exists
| File | Role | Cyber concept it demonstrates |
|------|------|-------------------------------|
| `generate_logs.py` | Telemetry simulator | Logging, normalization, baseline vs. anomaly |
| `detect.py` | SIEM correlation engine | Detection engineering, thresholds, MITRE ATT&CK, false-positive tuning |
| `correlate.py` | Incident builder | Alert correlation, kill-chain reconstruction, IR lifecycle |
| `build_dashboard.py` | Analyst UI | SOC single-pane-of-glass, triage view |
| `run_soc.sh` | Orchestration + hardening | Automation (SOAR-style), integrity hashing, least privilege |

## Defensive controls on the pipeline itself
- **Integrity baseline** (`integrity.sha256`) — SHA-256 of every artifact; run
  `sha256sum -c integrity.sha256` to detect tampering (verified: catches edits).
- **Least privilege** — evidence files set to read-only (`0444`).

## The intrusion it catches (7 kill-chain stages)
Reconnaissance -> Initial Access -> Persistence -> Privilege Escalation ->
Lateral Movement -> Command & Control -> Exfiltration — all detected from raw
logs, none pre-labelled as malicious in the data.
```
```
