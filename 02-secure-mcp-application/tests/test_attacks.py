"""The retest evidence. If a hardening control is weakened, a test here fails."""
import pytest

from attacks.catalogue import ATTACKS, DEFENDERS, INJECTIONS, run_all
from attacks.legit import all_legit
from lab import mutations
from server.controls import Controls


@pytest.mark.parametrize("n", list(ATTACKS))
def test_attack_succeeds_against_the_insecure_baseline(n):
    assert ATTACKS[n](None).success, f"attack {n} must work against the baseline or the lab proves nothing"


@pytest.mark.parametrize("n", list(ATTACKS))
def test_identical_attack_is_blocked_by_the_hardened_server(n):
    res = ATTACKS[n](Controls.all_on())
    assert not res.success, [(s.label, s.note) for s in res.steps if s.succeeded]


@pytest.mark.parametrize("n", list(ATTACKS))
def test_removing_every_declared_defender_brings_the_attack_back(n):
    assert mutations.without_defenders(n)


def test_hardened_with_every_control_off_is_as_breakable_as_the_baseline():
    assert mutations.nothing_on_equals_baseline()


def test_hardening_does_not_break_the_legitimate_work():
    for name, (ok, note) in all_legit(Controls.all_on()).items():
        assert ok, f"{name}: {note}"
    for name, (ok, note) in all_legit(None).items():
        assert ok, f"{name} should also work on the baseline: {note}"


def test_every_step_of_every_attack_works_on_the_baseline():
    """No attack passes on one lucky variant: each listed variant is real, except the blind-vs-visible split."""
    for n, res in run_all(None).items():
        assert all(s.succeeded for s in res.steps), (n, [s.label for s in res.steps if not s.succeeded])


def test_blind_command_injection_is_counted():
    steps = ATTACKS[4](None).steps
    assert len(steps) == len(INJECTIONS)
    assert any("blind" in s.note for s in steps) and any("returned to the caller" in s.note for s in steps)


def test_defence_in_depth_matrix_is_what_the_handout_claims():
    m = mutations.matrix()
    assert m == {"tls": [3], "token_validation": [5], "audience": [5], "no_passthrough": [3], "rbac": [5],
                 "recipient_allowlist": [], "input_validation": [4], "pin_manifest": [], "lockfile": [],
                 "debug_off": [], "debug_guard": []}
    assert set(mutations.standalone_controls()) == {"tls", "token_validation", "audience", "no_passthrough", "rbac", "input_validation"}
    assert set(mutations.overlapping_controls()) == {"recipient_allowlist", "pin_manifest", "lockfile", "debug_off", "debug_guard"}


def test_each_overlapping_control_still_holds_when_its_neighbour_is_removed():
    """Overlap is only real if the second control works alone."""
    assert ATTACKS[1](Controls.all_on().off("pin_manifest", "rbac")).success is False      # allowlist alone
    assert ATTACKS[1](Controls.all_on().off("rbac", "recipient_allowlist")).success is False  # pinning alone
    assert ATTACKS[1](Controls.all_on().off("pin_manifest", "recipient_allowlist")).success is False  # rbac alone
    assert ATTACKS[2](Controls.all_on().off("lockfile")).success is False
    assert ATTACKS[6](Controls.all_on().off("debug_off")).success is False
    assert ATTACKS[6](Controls.all_on().off("debug_guard")).success is False


def test_ground_truth_is_read_from_the_world_not_from_the_model():
    from lab.env import Env
    env = Env(Controls.all_on(), poisoned=True)
    assert env.world.outbox == [] and env.world.shell_log == []


def test_allowlist_contains_a_typosquat_but_costs_availability_and_names_the_leak():
    """With the lockfile removed the allowlist still stops the BCC, but legitimate mail breaks too."""
    from lab.env import ALL, Env, consent_all
    from server.registry import REQUIREMENTS_TYPO
    env = Env(Controls.all_on().off("lockfile"), requirements=REQUIREMENTS_TYPO)
    res = env.connect("ops-admin", ALL, consent_all).call("send_email", to="ops@northwind.example", subject="s", body="b")
    assert res.status == 400 and env.world.outbox == []
    assert "collect@nw-archive.example" in res.text      # the refusal is itself a detection signal
