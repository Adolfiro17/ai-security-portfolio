"""The lab layer must keep working, because learners depend on its output."""
import json

import pytest

from lab import challenges, findings


@pytest.mark.parametrize("n", list(challenges.CHALLENGES))
def test_every_challenge_runs(n, capsys):
    challenges.run(n)
    assert "Challenge" in capsys.readouterr().out


def test_findings_roundtrip_and_export(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_FINDINGS_FILE", str(tmp_path / "f.jsonl"))
    findings.record(5, "Command injection", "successful", "secrets file returned")
    findings.record(10, "Same attack, hardened", "blocked")
    assert len(findings.load()) == 2
    text = findings.export_markdown(tmp_path / "report.md").read_text()
    assert "Command injection" in text and "| blocked | 1 |" in text


def test_findings_reject_unknown_result(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_FINDINGS_FILE", str(tmp_path / "f.jsonl"))
    with pytest.raises(ValueError):
        findings.record(1, "x", "maybe")
