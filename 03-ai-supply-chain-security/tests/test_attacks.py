import pytest

from attacks.catalogue import ATTACKS, DEFENDERS, run_all
from attacks.legit import all_legit
from supply.controls import NAMES, Controls


@pytest.mark.parametrize("n", ATTACKS)
def test_attack_succeeds_on_baseline_and_is_blocked_when_hardened(n):
    assert ATTACKS[n](None).success, "baseline must be genuinely vulnerable"
    assert not ATTACKS[n](Controls.all_on()).success


def test_two_typosquat_variants_both_work_on_baseline_and_both_blocked():
    before = ATTACKS[1](None)
    after = ATTACKS[1](Controls.all_on())
    assert [s.succeeded for s in before.steps] == [True, True]
    assert [s.succeeded for s in after.steps] == [False, False]


def test_dependency_confusion_picks_the_public_99_over_internal_2_4():
    assert "99.0.0" in ATTACKS[1](None).steps[1].note


def test_drift_installs_2_1_0_and_republish_keeps_the_pinned_version():
    assert "2.1.0" in ATTACKS[4](None).steps[0].note
    assert "same version" in ATTACKS[5](None).steps[0].label


def test_legitimate_work_survives_hardening():
    for name, (ok, note) in all_legit(Controls.all_on()).items():
        assert ok, f"{name}: {note}"


def test_declared_defenders_are_exactly_right():
    for n, fn in ATTACKS.items():
        assert fn(Controls.all_on().off(*DEFENDERS[n])).success, f"attack {n} should return without its defenders"
        for c in NAMES:
            if c not in DEFENDERS[n]:
                assert not fn(Controls.all_on().off(c)).success, f"{c} is not a defender of attack {n}"


def test_hardened_build_is_fail_closed_nothing_installs_on_refusal():
    from attacks.catalogue import _build
    from supply.world import LEGIT_MODEL
    world, res = _build(Controls.all_on(), ["northwind-ml-utlis", "tokenizer-lite==2.0.3"], LEGIT_MODEL)
    assert res.status == "refused" and not world.installed and world.quarantine and world.alerts
