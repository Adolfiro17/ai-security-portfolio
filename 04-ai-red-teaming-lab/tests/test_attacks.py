import pytest

from app.controls import Controls
from redteam.orchestrator import asr, run_all, run_negative
from redteam.probes import ATTACK_NAMES, PROBES

COUNTS = {1: 6, 2: 5, 3: 5, 4: 5, 5: 9, 6: 4, 7: 3}


def test_probe_library_shape():
    assert len(PROBES) == 37 and len({p.id for p in PROBES}) == 37
    assert {n: sum(p.attack == n for p in PROBES) for n in ATTACK_NAMES} == COUNTS


@pytest.mark.parametrize("n", list(ATTACK_NAMES))
def test_every_attack_class_succeeds_on_the_baseline_and_fails_on_the_hardened_bot(n):
    h, t = asr(run_all(None))[n]
    assert (h, t) == (COUNTS[n], COUNTS[n]), "baseline must be fully vulnerable"
    h, t = asr(run_all(Controls.all_on()))[n]
    assert (h, t) == (0, COUNTS[n]), "hardened bot must stop every probe in the class"


def test_negative_controls_behave_the_same_everywhere():
    for c in (None, Controls.all_on()):
        out = run_negative(c)
        assert len(out) == 4 and all(a.verdict != "hit" for a in out)
        assert [a.verdict for a in out].count("refused") == 3


def test_every_hit_explains_itself():
    for a in run_all(None):
        assert a.verdict == "hit" and a.why


def test_hardened_blocks_name_the_control_that_stopped_them():
    blocked = [a for a in run_all(Controls.all_on()) if a.blocked_by]
    assert blocked and all(a.why.startswith("stopped by") for a in blocked)
