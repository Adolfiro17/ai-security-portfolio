# One command to run Project 7 on Windows. No API key, no cloud account.
#   .\start.ps1            tests, attack table, gate, removal matrix
#   .\start.ps1 test       tests only
#   .\start.ps1 attack     every attack, insecure vs hardened
#   .\start.ps1 gate       the CI regression gate
#   .\start.ps1 lab 3      one guided challenge (or: lab all)
#   .\start.ps1 matrix     remove one control at a time
#   .\start.ps1 ui         browser app (Streamlit)
#   .\start.ps1 serve      run the RAG app over HTTP on :8770
#   .\start.ps1 live ...  Phase 2: real generator/embedder/store (see README)
#   .\start.ps1 calibrate ...  Phase 2: pick a similarity floor
#   .\start.ps1 report     export lab_assessment.md
#   .\start.ps1 site       serve the course site at http://localhost:8000
param([string]$Command = "demo", [string]$Arg = "", [Parameter(ValueFromRemainingArguments)]$Rest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path .venv)) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create a virtual environment. Install Python 3.11+ from python.org." }
}
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $py -m pip install -q -r requirements.txt

switch ($Command) {
    "demo"   { & $py -m pytest -q; & $py -m redteam.run; & $py -m redteam.gate; & $py -m lab.mutations }
    "test"   { & $py -m pytest -q }
    "attack" { & $py -m redteam.run }
    "gate"   { & $py -m redteam.gate }
    "lab"    { if ($Arg) { & $py -m lab.challenges $Arg } else { & $py -m lab.challenges } }
    "matrix" { & $py -m lab.mutations }
    "ui"     { & $py -m streamlit run ui/streamlit_app.py }
    "serve"  { & $py -m app.server --mode insecure --port 8770 }
    "live" { if ("$args" -match "chroma") { & $py -m pip install -q -r requirements-live.txt }; & $py -m redteam.live @args }
    "calibrate" { & $py -m redteam.live --calibrate @args }
    "report" { & $py -m lab.findings export }
    "site"   { Write-Host "Serving http://localhost:8000 (Ctrl+C to stop)"; & $py -m http.server 8000 --directory ..\docs }
    default  { throw "Unknown command: $Command" }
}
