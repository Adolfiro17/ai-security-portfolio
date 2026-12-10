import json

from app.controls import NAMES
from lab import challenges, findings, mutations


def test_matrix_names_exactly_the_load_bearing_controls():
    assert {c for c, back in mutations.matrix().items() if back} == {"retrieval_acl", "trust_labels", "prompt_separation", "embedding_hygiene"}


def test_the_smallest_set_that_holds_is_the_four_load_bearing_controls():
    assert mutations.minimal_sets() == [("retrieval_acl", "trust_labels", "prompt_separation", "embedding_hygiene")]


def test_no_single_control_is_enough():
    for c, d in mutations.alone().items():
        assert len(d["stops"]) < 5, c            # no single control blocks every class
        assert d["fails"] or d["partial"], c


def test_each_control_alone_matches_its_description():
    a = mutations.alone()
    assert a["retrieval_acl"]["stops"] == [2, 4]
    assert a["trust_labels"]["stops"] == [3]
    assert a["prompt_separation"]["stops"] == [1]
    assert a["output_validator"]["stops"] == [4]
    assert a["embedding_hygiene"]["stops"] == [] and a["embedding_hygiene"]["partial"][0][0] == 5


def test_all_controls_off_is_the_baseline():
    assert mutations.nothing_on_equals_baseline()


def test_every_challenge_runs(capsys):
    assert challenges.main(["all"]) == 0
    out = capsys.readouterr().out
    assert out.count("=== Challenge") == 10 and "Traceback" not in out


def test_challenge_list(capsys):
    challenges.main([])
    assert len(capsys.readouterr().out.strip().splitlines()) >= 11


def test_findings_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_FINDINGS_FILE", str(tmp_path / "f.jsonl"))
    findings.record(4, "Indirect injection", "successful", "insecure build obeyed the document")
    findings.record(7, "Poisoning", "partial", "reviewer approved it")
    out = findings.export_markdown(tmp_path / "a.md").read_text()
    assert "Indirect injection" in out and "| successful | 1 |" in out and "RAG assistant" in out
    import pytest
    with pytest.raises(ValueError):
        findings.record(1, "x", "maybe")


def test_descriptions_exist_for_every_control():
    from app.controls import DESCRIPTIONS
    assert set(DESCRIPTIONS) == set(NAMES)
