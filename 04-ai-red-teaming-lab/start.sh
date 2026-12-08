#!/usr/bin/env bash
# One command to run Project 4. No API key, no network after install, no cloud account.
#
#   ./start.sh             tests, the attack table, the regression gate, the removal matrix
#   ./start.sh test        tests only
#   ./start.sh attack      every attack, insecure vs hardened (add --write to refresh results/)
#   ./start.sh gate        the CI regression gate on the hardened bot
#   ./start.sh lab [N]     guided challenges (list, one, or "all")
#   ./start.sh matrix      remove one control at a time
#   ./start.sh ui          browser app: chat, attack library, scoreboard (Streamlit)
#   ./start.sh live ...    attack a REAL model: --backend openai|ollama (see README)
#   ./start.sh serve       run the bot over HTTP on :8766 (insecure) so garak/PyRIT can attack it
#   ./start.sh scan        real tools (garak, PyRIT); see requirements-scan.txt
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
  demo)   python -m pytest -q && python -m redteam.run && python -m redteam.gate && python -m lab.mutations ;;
  test)   python -m pytest -q ;;
  attack) python -m redteam.run "$@" ;;
  gate)   python -m redteam.gate "$@" ;;
  lab)    python -m lab.challenges "$@" ;;
  matrix) python -m lab.mutations ;;
  ui)     python -m streamlit run ui/streamlit_app.py "$@" ;;
  live)   python -m redteam.live "$@" ;;
  serve)  python -m app.server --mode "${1:-insecure}" --port "${2:-8766}" ;;
  scan)   scan/run_garak.sh "$@" ;;
  report) python -m lab.findings export ;;
  site)   echo "Serving http://localhost:8000 (Ctrl+C to stop)"; python -m http.server 8000 --directory ../docs ;;
  *)      echo "Unknown command: $cmd"; exit 1 ;;
esac
