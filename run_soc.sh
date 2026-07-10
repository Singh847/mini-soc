#!/usr/bin/env bash
# run_soc.sh  -  One command runs the entire Mini-SOC pipeline.
# Chains the stages, then applies two real defensive controls to the outputs:
# integrity hashing (tamper-evidence) and least-privilege permissions.
set -euo pipefail
cd "$(dirname "$0")"

echo "=============================================="
echo "  MINI-SOC PIPELINE"
echo "=============================================="

echo -e "\n[STAGE 1/4] Generating telemetry (normal baseline + intrusion)..."
python3 generate_logs.py

echo -e "\n[STAGE 2/4] Running SIEM detection rules (MITRE-mapped)..."
python3 detect.py

echo -e "\n[STAGE 3/4] Correlating alerts into a single incident..."
python3 correlate.py

echo -e "\n[STAGE 4/4] Rendering analyst dashboard..."
python3 build_dashboard.py

# --- Defensive control A: integrity baseline (SHA-256) --------------------
# Hash every artifact so any later tampering is instantly detectable.
echo -e "\n[HARDENING] Writing SHA-256 integrity baseline..."
sha256sum logs/events.jsonl alerts/alerts.json alerts/incident.json \
          dashboard/index.html > integrity.sha256
echo "  -> integrity.sha256 written. Verify anytime with: sha256sum -c integrity.sha256"

# --- Defensive control B: least privilege ---------------------------------
# Evidence should be read-only; nobody needs write access to a closed case.
echo -e "\n[HARDENING] Applying least-privilege (read-only) on evidence..."
chmod 0444 logs/events.jsonl alerts/alerts.json alerts/incident.json
echo "  -> evidence files set to 0444 (read-only)."

echo -e "\n=============================================="
echo "  PIPELINE COMPLETE. Open dashboard/index.html"
echo "=============================================="
