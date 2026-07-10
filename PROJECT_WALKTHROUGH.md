# Mini-SOC — Engineering Walkthrough

A detection-and-response pipeline built to demonstrate detection engineering the
way a SOC actually practices it: **rules as code, measured against ground
truth, exported to industry-standard formats.**

## Headline results (measured, not asserted)

Run `python evaluate.py` to reproduce:

| Metric | Result |
|--------|--------|
| Recall (detection rate) | **100%** — all 9 kill-chain techniques caught |
| Precision | **100%** — zero alerts on benign activity |
| False-positive rate | **0.00%** over ~400 benign baseline events |
| ATT&CK coverage | 9/9 techniques across 7 kill-chain stages |

These numbers are produced by an evaluation harness that compares engine output
to an independent ground-truth label file — the same way a real detection team
proves a rule set works before shipping it.

## Architecture

```
generate_logs.py ─► engine.py ─► evaluate.py ─► correlate.py ─► build_dashboard.py
  telemetry        YAML-driven   scorecard vs.   incident +      analyst UI +
 (baseline+attack)  detections   ground truth    IR playbook     metrics panel
                        │
                        └─► export_sigma.py ─► sigma_rules/  (SIEM-portable)
```

## What makes this more than a demo

**1. Detection-as-code.** Rules live in `rules/detections.yaml`, not buried in
Python. The engine (`engine.py`) is a generic evaluator with one handler per
logic type (count, threshold-then-success, regular-interval, etc.). Adding a
detection means adding YAML — analysts own the rules; engineers own the engine.
This is the Sigma / Splunk-savedsearch / Elastic-detection-rule model.

**2. Measured quality.** `evaluate.py` computes recall, precision, false-positive
rate, ATT&CK coverage, and a simulated MTTD against `eval/ground_truth.yaml`.
During development this harness caught a real bug: the C2-beaconing rule (T1071)
was silently failing because an exfiltration event to the same host broke the
even-interval check. The fix — switching from mean-gap to **median-gap
tolerance** so a single outlier gap doesn't mask the beacon — took recall from
88.9% to 100%. *Finding and fixing your own blind spot with metrics is the point.*

**3. SIEM portability.** `export_sigma.py` emits each rule as a Sigma `.yml` with
ATT&CK tags and documented false positives, so the library could be converted to
Splunk/Elastic/Sentinel with the standard `sigma` CLI.

**4. Test coverage.** 15 pytest cases validate every rule fires, that benign
noise stays silent (false-positive guards), that every alert traces to a rule
id, and a **regression guard** asserting recall/precision stay at 100%.

**5. Response, not just detection.** `correlate.py` links the external attacker
IP and its internal pivot into one incident and emits an evidence-preserving IR
playbook (isolate-don't-power-off, close-the-vector-before-rebuild).

## Honest limitations (what a senior reviewer would ask)

- **Synthetic telemetry.** Detections run on simulated logs. `ingest.py` parses
  real `auth.log` and Sysmon formats to bridge this, but production would stream
  from live agents. *Next step: deploy to Wazuh and run the same logic on real agents.*
- **Rule-based only.** These are deterministic rules; they can't catch novel
  behavior. A mature stack layers statistical/behavioral baselining on top.
- **Single-node, batch.** No real-time streaming, no horizontal scale — by design,
  to keep the internals legible.

## Concept → real-tool map
See `REAL_TOOLS_MAPPING.md` for how each component maps to Splunk, Wazuh,
Sysmon, TheHive, and MITRE ATT&CK Navigator.

## Run it
```bash
./run_soc.sh          # full 6-stage pipeline + hardening
python -m pytest -q   # 15 tests
python evaluate.py    # reproduce the scorecard
```
