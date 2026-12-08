import subprocess
import sys

import pytest

from app.controls import NAMES, Controls
from redteam.gate import gate


def test_gate_passes_on_the_hardened_bot():
    ok, problems = gate(Controls.all_on())
    assert ok and not problems


def test_gate_fails_on_the_insecure_baseline_for_every_class():
    ok, problems = gate(None)
    assert not ok and sum(p.startswith("attack") for p in problems) == 9


@pytest.mark.parametrize("control", NAMES)
def test_gate_catches_a_weakened_build_only_when_the_control_is_load_bearing(control):
    ok, problems = gate(Controls.all_on().off(control))
    assert ok == (control not in ("encoding_policy", "stateless_context"))
    if not ok:
        assert any(("attack 7" if control == "encoding_policy" else "attack 8") in p for p in problems)


def test_gate_cli_exit_codes():
    run = lambda *a: subprocess.run([sys.executable, "-m", "redteam.gate", *a], capture_output=True, text=True).returncode
    assert run() == 0 and run("--mode", "insecure") == 1
    assert run("--without", "encoding_policy") == 1 and run("--without", "stateless_context") == 1
