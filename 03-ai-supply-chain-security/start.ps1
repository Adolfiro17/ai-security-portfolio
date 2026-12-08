# One command to run Project 3 on Windows. No API key, no cloud account.
#   .\start.ps1            tests, attack table, removal matrix
#   .\start.ps1 test       tests only
#   .\start.ps1 attack     every attack, insecure vs hardened
#   .\start.ps1 lab 3      one guided challenge (or: lab all)
#   .\start.ps1 matrix     remove one control at a time
#   .\start.ps1 report     export lab_assessment.md
#   .\start.ps1 site       serve the course site at http://localhost:8000
# The real-scanner step (./start.sh scan) is a bash script; run it from WSL or Git Bash.
param([string]$Command = "demo", [string]$Arg = "")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path .venv)) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create a virtual environment. Install Python 3.11+ from python.org." }
}
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $py -m pip install -q -r requirements.txt

switch ($Command) {
    "demo"   { & $py -m pytest -q; & $py -m attacks.run_all; & $py -m lab.mutations }
    "test"   { & $py -m pytest -q }
    "attack" { & $py -m attacks.run_all }
    "lab"    { if ($Arg) { & $py -m lab.challenges $Arg } else { & $py -m lab.challenges } }
    "matrix" { & $py -m lab.mutations }
    "report" { & $py -m lab.findings export }
    "site"   { Write-Host "Serving http://localhost:8000 (Ctrl+C to stop)"; & $py -m http.server 8000 --directory ..\docs }
    default  { throw "Unknown command: $Command" }
}
