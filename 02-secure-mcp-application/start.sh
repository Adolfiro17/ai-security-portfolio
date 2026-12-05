#!/usr/bin/env bash
# One command to run Project 2. No API key, no network after install, no cloud account.
#
#   ./start.sh             tests, the attack table, the removal matrix
#   ./start.sh test        tests only
#   ./start.sh attack      every attack, insecure vs hardened (add --write to refresh results/)
#   ./start.sh lab [N]     guided challenges (list, one, or "all")
#   ./start.sh matrix      remove one control at a time
#   ./start.sh scan        offline scanner (and Semgrep, if installed)
#   ./start.sh serve       the INSECURE baseline over plaintext HTTP on 127.0.0.1:8765
#   ./start.sh report      export lab_assessment.md from findings you recorded
#   ./start.sh site        serve the course site at http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if [ ! -d .venv ]; then
  "$PY" -m venv .venv 2>/dev/null || {
    echo "Could not create a virtual environment."
    echo "On Debian/Ubuntu run: sudo apt update && sudo apt install -y python3-venv"
    exit 1
  }
fi
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q -r requirements.txt

cmd="${1:-demo}"
[ "$#" -gt 0 ] && shift
case "$cmd" in
  demo)   python -m pytest -q && python -m attacks.run_all && python -m lab.mutations ;;
  test)   python -m pytest -q ;;
  attack) python -m attacks.run_all "$@" ;;
  lab)    python -m lab.challenges "$@" ;;
  matrix) python -m lab.mutations ;;
  scan)   python -m scan.static_scan "$@"
          if command -v semgrep >/dev/null; then
            semgrep --config scan/semgrep/northwind-mcp.yml --metrics=off --disable-version-check server/insecure_server.py
          else echo "(semgrep not installed: pip install -r requirements-scan.txt to run the real tool)"; fi ;;
  serve)  python -m server.http_app "$@" ;;
  report) python -m lab.findings export ;;
  site)   echo "Serving http://localhost:8000 (Ctrl+C to stop)"; python -m http.server 8000 --directory ../docs ;;
  *)      echo "Unknown command: $cmd"; exit 1 ;;
esac
