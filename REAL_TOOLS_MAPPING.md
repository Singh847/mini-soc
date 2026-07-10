# From-Scratch → Real Tools: How This Project Maps to Production

This project is built entirely from custom Python — **no Splunk, Wazuh, or
Sentinel are used.** That is deliberate: building the logic from first
principles makes the internals visible and proves you understand *why* these
tools work, not just which buttons to click. This document maps every piece to
its production equivalent so you can speak to it confidently.

## The mapping

| What we built | What it does | Real-world tool it emulates |
|---------------|--------------|------------------------------|
| `generate_logs.py` | Produces endpoint/network telemetry | **Sysmon** (Windows), **auditd** (Linux), **Winlogbeat** — real log generators on endpoints |
| `ingest.py` | Parses raw log formats → normalized schema | **Logstash / Elastic Beats**, **Wazuh decoders**, Splunk field extractions |
| `detect.py` | Correlation rules, thresholds, MITRE mapping | **Splunk** (SPL), **Elastic (ELK)**, **Microsoft Sentinel**, **Wazuh** rules |
| `correlate.py` | Groups alerts into one incident + playbook | **TheHive** (case mgmt) + **Cortex/SOAR**, Splunk SOAR |
| `build_dashboard.py` | Analyst single-pane-of-glass | **Kibana**, **Splunk dashboards**, **Sentinel workbooks** |
| `run_soc.sh` / `.ps1` | Orchestrates pipeline + auto-response | **SOAR** playbooks (Shuffle, Splunk SOAR, Tines) |
| `integrity.sha256` + verify | Tamper-evidence on evidence | **AIDE**, **Tripwire**, **Wazuh FIM** (File Integrity Monitoring) |
| MITRE tags in `detect.py` | Technique classification | **MITRE ATT&CK Navigator** |
| `test_detections.py` | Validates rules fire correctly | **Atomic Red Team**, detection-as-code CI pipelines |

## The interview framing (use this)

> "I built a full detection pipeline from scratch in Python — telemetry
> generation, log normalization, a MITRE-mapped correlation engine, incident
> correlation, and an analyst dashboard — specifically so I'd understand the
> internals that Splunk and Wazuh abstract away. Then I validated it with a
> pytest suite and pointed the ingester at real auth.log and Sysmon formats.
> The next step is deploying Wazuh to run the same detections on live agents."

That sentence turns "it's not the real tool" into evidence of depth.

## Concept parity — you already learned the real skills

| Real-tool skill | Where you did it here |
|-----------------|------------------------|
| Writing SPL / KQL detection queries | The `search→filter→group→threshold` logic in `detect.py` |
| Tuning out false positives | The FP-guard tests + baseline design |
| Building correlation rules | `correlate.py` linking IP → pivot → campaign |
| Mapping detections to ATT&CK | Every alert's `mitre` field |
| File Integrity Monitoring | `integrity.sha256` + `verify_integrity.ps1` |
| Incident response lifecycle | The playbook in `correlate.py` |
