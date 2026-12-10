"""The committed results must match a fresh run, so they cannot drift from the code."""
import json
from pathlib import Path

from app.controls import Controls
from redteam.orchestrator import hitlog, run_all
from redteam.run import collect

R = Path(__file__).resolve().parent.parent / "results"


def test_attack_results_are_in_sync():
    data = collect()
    for label in ("insecure", "hardened"):
        assert json.loads((R / f"attacks-{label}.json").read_text()) == data[label]


def test_hitlog_is_in_sync():
    assert (R / "hitlog-insecure.jsonl").read_text() == hitlog(run_all(None))
    assert len((R / "hitlog-insecure.jsonl").read_text().splitlines()) == 27
