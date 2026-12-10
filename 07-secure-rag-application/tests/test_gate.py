"""The CI gate must pass on the hardened build and fail, for a stated reason, when a load-bearing control goes."""
import pytest

from app.controls import NAMES, Controls
from redteam.gate import gate

LOAD_BEARING = {"retrieval_acl": 2, "trust_labels": 3, "prompt_separation": 1, "embedding_hygiene": 5}


def test_gate_passes_on_the_hardened_build():
    ok, problems = gate(Controls.all_on())
    assert ok and not problems


def test_gate_fails_on_the_insecure_baseline_in_every_class():
    ok, problems = gate(None)
    assert not ok and len(problems) == 5


@pytest.mark.parametrize("control,cls", LOAD_BEARING.items())
def test_gate_fails_without_a_load_bearing_control(control, cls):
    ok, problems = gate(Controls.all_on().off(control))
    assert not ok and any(f"attack {cls} " in p for p in problems)


@pytest.mark.parametrize("control", [n for n in NAMES if n not in LOAD_BEARING])
def test_defence_in_depth_controls_are_redundant_while_the_others_hold(control):
    assert gate(Controls.all_on().off(control))[0]


def test_a_stricter_threshold_table_is_honoured():
    ok, _ = gate(Controls.all_on().off("retrieval_acl"), {n: 1.0 for n in range(1, 6)})
    assert ok
