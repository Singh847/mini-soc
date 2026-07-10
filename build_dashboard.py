#!/usr/bin/env python3
"""
build_dashboard.py  -  The SOC 'single pane of glass'.

Renders alerts + the correlated incident into one self-contained HTML file
an analyst would triage from. No external dependencies -- everything inline.
"""
import json

alerts = json.load(open("alerts/alerts.json"))
incident = json.load(open("alerts/incident.json"))
try:
    scorecard = json.load(open("eval/scorecard.json"))
except FileNotFoundError:
    scorecard = None

SEV_COLOR = {"CRITICAL": "#d13438", "HIGH": "#e07a54", "MEDIUM": "#c9a227", "LOW": "#4a9"}
counts = {s: sum(1 for a in alerts if a["severity"] == s) for s in ["CRITICAL","HIGH","MEDIUM","LOW"]}

cards = "".join(f"""
  <div class="stat" style="border-top:3px solid {SEV_COLOR[s]}">
    <div class="num" style="color:{SEV_COLOR[s]}">{counts[s]}</div>
    <div class="lbl">{s}</div></div>""" for s in counts if counts[s])

rows = "".join(f"""
  <tr>
    <td><span class="pill" style="background:{SEV_COLOR[a['severity']]}">{a['severity']}</span></td>
    <td>{a['title']}</td>
    <td class="mono">{a['mitre']}</td>
    <td>{a['kill_chain']}</td>
    <td class="mono">{a['entity']}</td>
    <td class="ev">{a['evidence']}</td>
  </tr>""" for a in alerts)

timeline = "".join(f"""
  <div class="tl-item">
    <div class="tl-dot"></div>
    <div class="tl-body"><b>{i}. {s['stage']}</b> &mdash; {s['action']}
      <span class="mono tl-mitre">{s['mitre']}</span>
      <div class="ev">{s['evidence']}</div></div>
  </div>""" for i, s in enumerate(incident["timeline"], 1))

response = "".join(f"<li>{r}</li>" for r in incident["recommended_response"])

# --- detection-quality metrics panel (the senior touch) ------------------
if scorecard:
    def metric(label, val, good=True):
        color = "#3fb950" if good else "#e07a54"
        return (f'<div class="metric"><div class="mval" style="color:{color}">{val}</div>'
                f'<div class="mlbl">{label}</div></div>')
    missed = scorecard["techniques_missed"]
    metrics_panel = f"""
 <div class="panel"><h2>Detection quality (measured vs. ground truth)</h2>
  <div class="metrics">
    {metric("Recall", f"{scorecard['recall']*100:.0f}%", scorecard['recall']>=0.9)}
    {metric("Precision", f"{scorecard['precision']*100:.0f}%", scorecard['precision']>=0.9)}
    {metric("ATT&CK coverage", f"{scorecard['techniques_detected']}/{scorecard['techniques_expected']}")}
    {metric("False positives", scorecard['false_positives'], scorecard['false_positives']==0)}
    {metric("FP rate", f"{scorecard['false_positive_rate']*100:.2f}%", scorecard['false_positive_rate']<0.01)}
  </div>
  <div class="ev" style="margin-top:8px">Evaluated over {scorecard['benign_events_evaluated']} benign baseline events.
  {"Missed: " + ", ".join(missed) if missed else "Full kill-chain coverage - no techniques missed."}</div>
 </div>"""
else:
    metrics_panel = ""

html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Mini-SOC Dashboard</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0e1621;color:#e6edf3;margin:0;padding:24px}}
 h1{{font-size:22px;margin:0 0 4px}} .sub{{color:#8b98a5;margin-bottom:20px;font-size:13px}}
 .stats{{display:flex;gap:14px;margin-bottom:24px;flex-wrap:wrap}}
 .stat{{background:#16202c;border-radius:8px;padding:14px 22px;min-width:96px;text-align:center}}
 .num{{font-size:30px;font-weight:700}} .lbl{{font-size:11px;letter-spacing:1px;color:#8b98a5;margin-top:2px}}
 .panel{{background:#16202c;border-radius:8px;padding:18px 20px;margin-bottom:20px}}
 .panel h2{{font-size:15px;margin:0 0 12px;color:#e07a54}}
 table{{width:100%;border-collapse:collapse;font-size:13px}}
 th{{text-align:left;color:#8b98a5;font-weight:600;padding:8px 10px;border-bottom:1px solid #2a3744}}
 td{{padding:8px 10px;border-bottom:1px solid #1e2a36;vertical-align:top}}
 .pill{{color:#fff;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700}}
 .mono{{font-family:ui-monospace,Menlo,monospace;font-size:12px;color:#9fd0ff}}
 .ev{{color:#8b98a5;font-size:12px}}
 .tl-item{{display:flex;gap:12px;margin-bottom:14px}}
 .tl-dot{{width:12px;height:12px;border-radius:50%;background:#e07a54;margin-top:4px;flex:none;box-shadow:0 0 0 3px #2a1a12}}
 .tl-body{{font-size:13px}} .tl-mitre{{margin-left:8px}}
 .metrics{{display:flex;gap:24px;flex-wrap:wrap}}
 .metric{{text-align:center}} .mval{{font-size:26px;font-weight:700}}
 .mlbl{{font-size:11px;color:#8b98a5;letter-spacing:0.5px;margin-top:2px}}
 ol{{margin:0;padding-left:20px}} ol li{{margin-bottom:8px;font-size:13px;line-height:1.5}}
 .crit{{color:#d13438;font-weight:700}}
</style></head><body>
 <h1>Mini-SOC &mdash; Analyst Dashboard</h1>
 <div class="sub">Incident <b>{incident['incident_id']}</b> &nbsp;|&nbsp;
   <span class="crit">{incident['severity']}</span> &nbsp;|&nbsp;
   {incident['stages_observed']}/7 kill-chain stages &nbsp;|&nbsp;
   adversary: <span class="mono">{', '.join(incident['adversary_indicators'])}</span></div>

 <div class="stats">{cards}</div>

 {metrics_panel}

 <div class="panel"><h2>Correlated attack timeline</h2>{timeline}</div>

 <div class="panel"><h2>All alerts (MITRE ATT&CK mapped)</h2>
  <table><tr><th>Severity</th><th>Detection</th><th>MITRE</th><th>Kill chain</th><th>Entity</th><th>Evidence</th></tr>
  {rows}</table></div>

 <div class="panel"><h2>Recommended response playbook</h2><ol>{response}</ol></div>
</body></html>"""

open("dashboard/index.html", "w").write(html)
print(f"[+] Dashboard rendered -> dashboard/index.html ({len(html)} bytes)")
print(f"[+] {counts['CRITICAL']} CRITICAL / {counts['HIGH']} HIGH / {counts['MEDIUM']} MEDIUM alerts on the board.")
