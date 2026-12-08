import pickle

from supply import modelfmt
from supply.controls import Controls
from supply.gate import Gate
from supply.world import (CLEAN, LEGIT_MODEL, LEGIT_REQS, LOCK, STALE_LOCK, Hub, ModelRef, Registry, World, advisories_for,
                          sign, verify)


def test_lock_matches_the_clean_registry():
    for name, e in LOCK.items():
        assert CLEAN.get(name, e["version"], e["index"]).digest == e["sha256"]


def test_republished_package_has_a_different_digest_but_the_same_version():
    a = CLEAN.get("northwind-mcp-utils", "1.4.0", "internal")
    b = Registry(republished=True).get("northwind-mcp-utils", "1.4.0", "internal")
    assert a.version == b.version and a.digest != b.digest
    assert not verify(b.subject(), b.attestation), "a stolen attestation must not verify against new bytes"


def test_attestation_is_bound_to_the_digest():
    s = {"kind": "x", "sha256": "aa"}
    assert verify(s, sign(s)) and not verify({**s, "sha256": "bb"}, sign(s)) and not verify(s, None)


def test_lockfile_refuses_unlocked_names_and_spec_mismatch():
    g = Gate(World(), Controls.all_on(), Registry(), Hub())
    assert "not in the lockfile" in g.build(["northwind-ml-utlis"], LEGIT_MODEL).reasons[0]
    assert "lockfile pins 1.3.1" in g.build(["ml-serving-lib==1.2.0"], LEGIT_MODEL).reasons[0]


def test_advisory_scan_flags_stale_lock_entry():
    g = Gate(World(), Controls.all_on(), Registry(), Hub(), lock=STALE_LOCK)
    res = g.build(["ml-serving-lib==1.2.0"], LEGIT_MODEL)
    assert any("NW-ADV-0001" in r for r in res.reasons)
    assert advisories_for("ml-serving-lib", "1.3.1") == []


def test_pickle_scanner_flags_the_payload_and_not_a_benign_checkpoint():
    assert modelfmt.scan_pickle(modelfmt.poisoned_checkpoint()) == ["unsafe global builtins.exec"]
    assert modelfmt.scan_pickle(modelfmt.benign_checkpoint()) == []
    assert modelfmt.scan_pickle(b"not a pickle")[0].startswith("malformed")


def test_scanner_never_runs_the_payload():
    w = World()
    modelfmt.scan_pickle(modelfmt.poisoned_checkpoint())
    assert not w.pickle_payload_ran()


def test_loading_the_poisoned_checkpoint_really_executes_the_marker_payload():
    w = World()
    pickle.loads(modelfmt.poisoned_checkpoint())
    assert w.pickle_payload_ran()
    World()  # a fresh world resets the marker
    assert not w.pickle_payload_ran()


def test_benign_pickle_still_blocked_by_format_policy_but_passes_scan_when_policy_off():
    ref = ModelRef("northwind-ai/legacy-ranker", "model.pkl")
    g = Gate(World(), Controls.all_on(), Registry(), Hub())
    assert any("pickle format refused" in r for r in g.build(LEGIT_REQS, ref).reasons)
    only_scan = Controls.all_on().off("format_policy", "model_provenance")
    res = Gate(World(), only_scan, Registry(), Hub()).build(LEGIT_REQS, ref)
    assert res.status == "built", "an allow-list scan should not give false positives on a plain checkpoint"


def test_safetensors_roundtrip_and_strict_parser_rejects_bad_offsets():
    data = modelfmt.safetensors_bytes({"a": [1.0, 2.0]})
    assert modelfmt.parse_safetensors(data) == {"a": [1.0, 2.0]}
    import pytest
    with pytest.raises(modelfmt.FormatError):
        modelfmt.parse_safetensors(data[:-4])
    with pytest.raises(modelfmt.FormatError):
        modelfmt.parse_safetensors(b"\xff" * 16)


def test_card_claim_alone_is_not_evidence_when_provenance_is_on():
    art = Hub().get("northwlnd-ai/ticket-classifier", "model.safetensors")
    assert art.card["publisher"] == "northwind-ai"
    res = Gate(World(), Controls.all_on(), Registry(), Hub()).build(LEGIT_REQS, ModelRef(art.repo, art.file))
    assert any("not a trusted repository" in r for r in res.reasons)
