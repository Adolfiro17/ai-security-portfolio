import json

from monitor.detections import run_all
from monitor.playbook import IdentityRegistry, correlate, run_playbook, verify_evidence
from monitor.tuning import Tuning


def _inc(world, tmp_path, ident="u03"):
    store, _, _ = world
    reg = IdentityRegistry({ident})
    return store, reg, run_playbook(store, run_all(store, Tuning.all_on()), ident, tmp_path, reg)


def test_playbook_walks_all_five_steps_in_order(world, tmp_path):
    _, _, inc = _inc(world, tmp_path)
    assert [s[0][0] for s in inc.steps if True][0] == "1" and [s[0][0] for s in inc.steps][-1] == "5"
    assert {s[0][0] for s in inc.steps} == set("12345")
    assert inc.verdict == "true positive"


def test_two_alerts_on_one_identity_become_one_incident(world):
    store, _, _ = world
    groups = correlate([a for a in run_all(store, Tuning.all_on()) if a.identity == "u03"])
    assert len(groups) == 1 and {a.detection for a in groups[0]} == {"D5", "D7"}


def test_revocation_takes_effect(world, tmp_path):
    _, reg, inc = _inc(world, tmp_path)
    assert not reg.authorize("u03") and "denied (good)" in " ".join(f for _, f in inc.steps)


def test_evidence_is_preserved_hashed_and_tamper_evident(world, tmp_path):
    _, _, inc = _inc(world, tmp_path)
    assert verify_evidence(inc.evidence_dir)
    p = next(tmp_path.glob("*/events.jsonl"))
    p.write_text(p.read_text() + "\n")
    assert not verify_evidence(inc.evidence_dir)


def test_exposure_is_stated_from_the_logs_only(world, tmp_path):
    _, _, inc = _inc(world, tmp_path)
    assert inc.exposure["sensitive_sources"] == ["hr-restricted"] and len(inc.exposure["outbound_responses"]) == 1
    assert "do not know" in inc.message and "does not make that decision" in inc.message


def test_the_playbook_runs_on_a_cascade_incident_too(world, tmp_path):
    _, _, inc = _inc(world, tmp_path, "u05")
    assert {a.detection for a in inc.alerts} >= {"D8"}
