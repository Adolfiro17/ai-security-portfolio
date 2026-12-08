"""The committed results must match a fresh run, so they cannot drift from the code."""
import json
from pathlib import Path

from attacks.run_all import boms, evidence
from attacks.legit import all_legit
from supply import bom as bomlib
from supply.controls import Controls

R = Path(__file__).resolve().parent.parent / "results"


def test_attack_results_are_in_sync():
    assert json.loads((R / "attacks-insecure.json").read_text()) == evidence(None)
    assert json.loads((R / "attacks-hardened.json").read_text()) == evidence(Controls.all_on())


def test_legit_and_bom_results_are_in_sync():
    legit = json.loads((R / "legit-tasks.json").read_text())
    assert legit["hardened"] == {k: v[0] for k, v in all_legit(Controls.all_on()).items()}
    for label, b in boms().items():
        assert (R / f"mlbom-{label}.cdx.json").read_text() == bomlib.dumps(b)
