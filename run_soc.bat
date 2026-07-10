@echo off
REM run_soc.bat  -  Double-click or run from cmd.exe to run the pipeline.
REM Uses the Python launcher; falls back to python if 'py' is unavailable.
cd /d "%~dp0"

where py >nul 2>&1 && (set PY=py) || (set PY=python)

echo ==============================================
echo   MINI-SOC PIPELINE (Windows)
echo ==============================================

echo.
echo [STAGE 1/4] Generating telemetry...
%PY% generate_logs.py || goto :err

echo.
echo [STAGE 2/4] Running SIEM detection rules...
%PY% detect.py || goto :err

echo.
echo [STAGE 3/4] Correlating alerts into an incident...
%PY% correlate.py || goto :err

echo.
echo [STAGE 4/4] Rendering analyst dashboard...
%PY% build_dashboard.py || goto :err

echo.
echo [HARDENING] Writing SHA-256 integrity baseline...
certutil -hashfile logs\events.jsonl SHA256 | findstr /v ":" > integrity_win.txt
certutil -hashfile alerts\alerts.json SHA256 | findstr /v ":" >> integrity_win.txt
certutil -hashfile alerts\incident.json SHA256 | findstr /v ":" >> integrity_win.txt
certutil -hashfile dashboard\index.html SHA256 | findstr /v ":" >> integrity_win.txt
echo   -^> integrity_win.txt written.

echo.
echo [HARDENING] Setting evidence files read-only...
attrib +R logs\events.jsonl alerts\alerts.json alerts\incident.json
echo   -^> done.

echo.
echo ==============================================
echo   PIPELINE COMPLETE. Open dashboard\index.html
echo ==============================================
pause
exit /b 0

:err
echo.
echo ERROR: a stage failed. Is Python 3 installed and on PATH?
pause
exit /b 1
