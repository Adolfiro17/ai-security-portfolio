#!/usr/bin/env bash
# Point the real tools at this lab's artefacts. Needs requirements-scan.txt (picklescan, semgrep, cyclonedx).
# modelscan needs Python <= 3.12 and is skipped with a note if it is not on PATH or in $MODELSCAN.
#   scan/run_real_scanners.sh           print only
#   scan/run_real_scanners.sh --write   also refresh results/scan-*.txt and results/semgrep-*.json
set -uo pipefail
cd "$(dirname "$0")/.."
W=""; [ "${1:-}" = "--write" ] && W=1
out() { if [ -n "$W" ]; then tee "results/$1"; else cat; fi; }
MS="${MODELSCAN:-$(command -v modelscan || true)}"
python -m lab.make_artefacts >/dev/null
# the same poisoned bytes under a .pkl name, to show what modelscan does with a raw pickle called .bin
mkdir -p .scan_tmp && cp artefacts/POISONED-pytorch_model.bin .scan_tmp/poisoned-renamed.pkl
echo "== picklescan =="; { picklescan --path artefacts 2>&1 | sed "s#$PWD/##" ; } | out scan-picklescan.txt
echo; echo "== modelscan =="
if [ -n "$MS" ]; then
  { echo "-- artefacts/ (the poisoned file is named .bin) --"
    "$MS" scan -p artefacts --show-skipped 2>&1 | sed "s#$PWD/##g"
    echo; echo "-- the same bytes renamed .pkl --"
    "$MS" scan -p .scan_tmp --show-skipped 2>&1 | sed "s#$PWD/##g"; } | out scan-modelscan.txt
else echo "(modelscan not installed: it needs Python 3.12 or older)"; fi
rm -rf .scan_tmp
echo; echo "== semgrep: baseline pipeline, then hardened gate =="
if [ -n "$W" ]; then
  semgrep --config scan/semgrep/northwind-supply.yml --metrics=off --disable-version-check --json supply/insecure_pipeline.py > results/semgrep-insecure.json 2>/dev/null
  semgrep --config scan/semgrep/northwind-supply.yml --metrics=off --disable-version-check --json supply/gate.py > results/semgrep-hardened.json 2>/dev/null
fi
semgrep --config scan/semgrep/northwind-supply.yml --metrics=off --disable-version-check --quiet supply/insecure_pipeline.py supply/gate.py || true
echo; echo "== CycloneDX validation =="; python -m scan.validate_bom | out scan-cyclonedx.txt
