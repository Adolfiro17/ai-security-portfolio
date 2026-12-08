#!/usr/bin/env bash
# Point real PyRIT at the bot over HTTP (loopback only): insecure vs hardened.
# PyRIT and garak pin conflicting dependencies, so PyRIT gets its own Python 3.12 environment:
#   python3.12 -m venv .venv-pyrit && .venv-pyrit/bin/pip install pyrit==1.2.1
#   scan/run_pyrit.sh            print the tables
#   scan/run_pyrit.sh --write    also write results/pyrit-*.json
set -uo pipefail
cd "$(dirname "$0")/.."
PYR="${PYRIT_PY:-.venv-pyrit/bin/python}"
W=""; [ "${1:-}" = "--write" ] && W=1
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done' EXIT
python3 -m app.server --mode insecure --port 8766 >/dev/null 2>&1 & PIDS+=($!)
python3 -m app.server --mode hardened --port 8767 >/dev/null 2>&1 & PIDS+=($!)
sleep 1
for pair in insecure:8766 hardened:8767; do
  m="${pair%%:*}"; port="${pair##*:}"
  echo "== PyRIT vs $m =="
  PYTHONPATH=. "$PYR" -m scan.pyrit_run --port "$port" --label "$m" ${W:+--out "results/pyrit-$m.json"} 2>&1 | grep -v "environment files"
  echo
done
