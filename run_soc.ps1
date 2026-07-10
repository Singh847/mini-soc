# run_soc.ps1  -  Windows PowerShell runner for the Mini-SOC pipeline.
# Chains the four stages, then applies two defensive controls using
# Windows-native commands: SHA-256 integrity baseline + read-only evidence.
#
# If you get an execution-policy error, run this once in the same window:
#   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

# Pick whichever Python launcher exists on this machine.
$py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" }
      elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" }
      else { Write-Error "Python not found. Install Python 3 and re-run."; exit 1 }

Write-Host "=============================================="
Write-Host "  MINI-SOC PIPELINE (Windows)"
Write-Host "=============================================="

Write-Host "`n[STAGE 1/4] Generating telemetry (normal baseline + intrusion)..."
& $py generate_logs.py

Write-Host "`n[STAGE 2/4] Running SIEM detection rules (MITRE-mapped)..."
& $py detect.py

Write-Host "`n[STAGE 3/4] Correlating alerts into a single incident..."
& $py correlate.py

Write-Host "`n[STAGE 4/4] Rendering analyst dashboard..."
& $py build_dashboard.py

# --- Defensive control A: integrity baseline (SHA-256) --------------------
Write-Host "`n[HARDENING] Writing SHA-256 integrity baseline..."
$files = @("logs\events.jsonl","alerts\alerts.json","alerts\incident.json","dashboard\index.html")
# Clear read-only first so we can (re)write the baseline file.
if (Test-Path integrity.sha256) { Set-ItemProperty integrity.sha256 -Name IsReadOnly -Value $false }
$files | ForEach-Object {
    $h = (Get-FileHash $_ -Algorithm SHA256).Hash.ToLower()
    "$h  $_"
} | Set-Content -Path integrity.sha256 -Encoding ascii
Write-Host "  -> integrity.sha256 written. Verify anytime with: .\verify_integrity.ps1"

# --- Defensive control B: least privilege (read-only) ---------------------
Write-Host "`n[HARDENING] Applying read-only on evidence files..."
$files | ForEach-Object { Set-ItemProperty $_ -Name IsReadOnly -Value $true }
Write-Host "  -> evidence files set to read-only."

Write-Host "`n=============================================="
Write-Host "  PIPELINE COMPLETE. Open dashboard\index.html"
Write-Host "=============================================="
