#!/usr/bin/env bash
# One command to run Project 5. No API key, no network after install, no cloud account.
#
#   ./start.sh              tests, the scoreboard, the gate, the tuning matrix
#   ./start.sh test         tests only
#   ./start.sh scoreboard   every detection, naive vs tuned (add --alerts to list alerts, --write to refresh results/)
#   ./start.sh gate         the CI gate
#   ./start.sh matrix       remove one tuning measure at a time
#   ./start.sh lab [N]      guided challenges (list, one, or "all")
#   ./start.sh playbook [u] run the incident playbook end to end (default identity u03)
#   ./start.sh search ARGS  search the store, e.g. search --identity u03 --kind retrieval
#   ./start.sh generate     write the raw logs to data/raw/ so you can read them
#   ./start.sh ui           browser workbench (Streamlit)
#   ./start.sh report       export lab_assessment.md from findings you recorded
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
  demo)       python -m pytest -q && python -m monitor.run && python -m monitor.gate && python -m lab.mutations ;;
  test)       python -m pytest -q ;;
  scoreboard) python -m monitor.run "$@" ;;
  gate)       python -m monitor.gate ;;
  matrix)     python -m lab.mutations ;;
  lab)        python -m lab.challenges "$@" ;;
  playbook)   python -m monitor.walk "$@" ;;
  search)     python -m monitor.search "$@" ;;
  generate)   python -m monitor.generate ;;
  ui)         python -m streamlit run ui/streamlit_app.py "$@" ;;
  report)     python -m lab.findings export ;;
  *)          echo "Unknown command: $cmd"; exit 1 ;;
esac
