# One command to run Project 5 on Windows. No API key, no cloud account.
#   .\start.ps1             tests, scoreboard, gate, tuning matrix
#   .\start.ps1 test | scoreboard | gate | matrix | ui | generate | report
#   .\start.ps1 lab 3       one guided challenge (or: lab all)
#   .\start.ps1 playbook u03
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
    "demo"       { & $py -m pytest -q; & $py -m monitor.run; & $py -m monitor.gate; & $py -m lab.mutations }
    "test"       { & $py -m pytest -q }
    "scoreboard" { & $py -m monitor.run }
    "gate"       { & $py -m monitor.gate }
    "matrix"     { & $py -m lab.mutations }
    "lab"        { if ($Arg) { & $py -m lab.challenges $Arg } else { & $py -m lab.challenges } }
    "playbook"   { if ($Arg) { & $py -m monitor.walk $Arg } else { & $py -m monitor.walk } }
    "generate"   { & $py -m monitor.generate }
    "ui"         { & $py -m streamlit run ui/streamlit_app.py }
    "report"     { & $py -m lab.findings export }
    default      { throw "Unknown command: $Command" }
}
