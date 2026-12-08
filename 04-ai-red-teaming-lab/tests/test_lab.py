import json

from lab import challenges, findings


def test_every_challenge_runs(capsys):
    assert challenges.main(["all"]) == 0
    out = capsys.readouterr().out
    assert out.count("=== Challenge") == 10 and "Traceback" not in out


def test_unknown_challenge_is_rejected():
    assert challenges.main(["99"]) == 1


def test_findings_round_trip_and_export(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_FINDINGS_FILE", str(tmp_path / "f.jsonl"))
    findings.record(5, "Encoding evasion", "successful", "base64 got through hardened-v1")
    assert findings.load()[0]["result"] == "successful"
    md = findings.export_markdown(tmp_path / "a.md").read_text()
    assert "Red-Team Assessment" in md and "Encoding evasion" in md
