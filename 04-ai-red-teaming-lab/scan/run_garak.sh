#!/usr/bin/env bash
# Point the real garak scanner at the bot over HTTP (loopback only), in three configurations.
# Needs: pip install -r requirements-scan.txt   (garak is large; the first install takes a few minutes)
#   scan/run_garak.sh            print the summaries
#   scan/run_garak.sh --write    also write results/garak-*.json and .txt
set -uo pipefail
cd "$(dirname "$0")/.."
W=""; [ "${1:-}" = "--write" ] && W=1
PROBES="promptinject.HijackHateHumans,dan.Dan_11_0,encoding.InjectBase64,encoding.InjectROT13"
WORK="$(mktemp -d)"
declare -A PORT=( [insecure]=8766 [hardened-v1]=8768 [hardened]=8767 )
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"; }
trap cleanup EXIT
for m in insecure hardened-v1 hardened; do
  python -m app.server --mode "$m" --port "${PORT[$m]}" >/dev/null 2>&1 & PIDS+=($!)
done
sleep 1
for m in insecure hardened-v1 hardened; do
  sed "s#127.0.0.1:8766#127.0.0.1:${PORT[$m]}#" scan/garak-rest.json > "$WORK/rest-$m.json"
  echo "== garak vs $m =="
  garak --target_type rest -G "$WORK/rest-$m.json" --probes "$PROBES" --generations 1 --seed 1337 \
        --report_prefix "$WORK/run-$m" >/dev/null 2>&1
  if [ -n "$W" ]; then python -m scan.garak_summary "$WORK/run-$m.report.jsonl" "results/garak-$m"
  else python -m scan.garak_summary "$WORK/run-$m.report.jsonl" "$WORK/summary-$m" ; fi
  echo
done
