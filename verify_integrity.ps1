# verify_integrity.ps1  -  Re-hash the evidence and compare to the baseline.
# Proves tamper-evidence: edit any evidence file and this reports FAILED.
Set-Location -Path $PSScriptRoot
if (-not (Test-Path integrity.sha256)) { Write-Error "No baseline. Run run_soc.ps1 first."; exit 1 }

$ok = $true
Get-Content integrity.sha256 | ForEach-Object {
    $parts = $_ -split "\s+", 2
    $expected = $parts[0]; $file = $parts[1].Trim()
    $actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    if ($actual -eq $expected) { Write-Host "$file : OK" }
    else { Write-Host "$file : FAILED (tampering detected)" -ForegroundColor Red; $ok = $false }
}
if ($ok) { Write-Host "`nAll evidence intact." -ForegroundColor Green }
else { Write-Host "`nINTEGRITY CHECK FAILED - evidence was modified." -ForegroundColor Red; exit 1 }
