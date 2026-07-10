#!/usr/bin/env bash
# run_soc.sh  -  One command runs the entire Mini-SOC pipeline.
set -euo pipefail
cd "$(dirname "$0")"

echo "=============================================="
echo "  MINI-SOC PIPELINE"
echo "=============================================="

echo -e "\n[STAGE 1/6] Generating telemetry (normal baseline + intrusion)..."
python3 generate_logs.py

echo -e "\n[STAGE 2/6] Running YAML rule engine (detection-as-code)..."
python3 engine.py

echo -e "\n[STAGE 3/6] Evaluating detections against ground truth..."
python3 evaluate.py

echo -e "\n[STAGE 4/6] Correlating alerts into a single incident..."
python3 correlate.py

echo -e "\n[STAGE 5/6] Exporting Sigma rules (SIEM-portable)..."
python3 export_sigma.py

echo -e "\n[STAGE 6/6] Rendering analyst dashboard..."
python3 build_dashboard.py

echo -e "\n[HARDENING] Writing SHA-256 integrity baseline..."
sha256sum logs/events.jsonl alerts/alerts.json alerts/incident.json \
          eval/scorecard.json dashboard/index.html > integrity.sha256
echo "  -> integrity.sha256 written."

echo -e "\n[HARDENING] Applying least-privilege (read-only) on evidence..."
chmod 0444 logs/events.jsonl alerts/alerts.json alerts/incident.json eval/scorecard.json
echo "  -> evidence files set to 0444 (read-only)."

echo -e "\n=============================================="
echo "  PIPELINE COMPLETE. Open dashboard/index.html"
echo "=============================================="
