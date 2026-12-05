import json
from pathlib import Path

from attacks.run_all import evidence
from scan.static_scan import lint_requirements, run_scans
from server.controls import Controls
from server.registry import LOCK, REQUIREMENTS_GOOD, REQUIREMENTS_TYPO

RESULTS = Path(__file__).resolve().parent.parent / "results"


def test_scanner_finds_every_planted_weakness_in_the_baseline():
    _, findings = run_scans()["insecure"]
    rules = {f.rule for f in findings if f.status == "open"}
    assert {"S001", "S002", "S003", "S004", "S005", "S006", "S007", "S008", "T001", "T002", "T003", "D001"} <= rules


def test_scanner_has_no_open_findings_on_the_hardened_server_and_explains_the_accepted_ones():
    _, findings = run_scans()["hardened"]
    assert not [f for f in findings if f.status == "open"]
    accepted = {f.rule: f.reason for f in findings}
    assert "mutation hook" in accepted["S008"] and "T004" in accepted


def test_dependency_lint_flags_typosquat_and_unpinned_names():
    assert any("typosquat" in f.message for f in lint_requirements(REQUIREMENTS_TYPO))
    assert lint_requirements(REQUIREMENTS_GOOD, LOCK) == []


def test_committed_attack_evidence_matches_a_fresh_run():
    """results/ is evidence. CI fails if it drifts from what the code really does."""
    assert json.loads((RESULTS / "attacks-insecure.json").read_text()) == evidence(None)
    assert json.loads((RESULTS / "attacks-hardened.json").read_text()) == evidence(Controls.all_on())


def test_committed_scan_output_matches_a_fresh_run():
    from dataclasses import asdict
    for key, (_, findings) in run_scans().items():
        assert json.loads((RESULTS / f"scan-{key}.json").read_text()) == [asdict(f) for f in findings]


def test_committed_semgrep_evidence_has_the_expected_shape():
    ins = json.loads((RESULTS / "semgrep-insecure.json").read_text())
    har = json.loads((RESULTS / "semgrep-hardened.json").read_text())
    assert {r["check_id"].split(".")[-1] for r in ins["results"]} == {
        "nw-hardcoded-credential", "nw-plaintext-http-endpoint", "nw-bind-all-interfaces",
        "nw-shell-true-dynamic-command", "nw-token-claims-read-unverified", "nw-client-credential-forwarded-downstream"}
    assert [r["check_id"].split(".")[-1] for r in har["results"]] == ["nw-token-claims-read-unverified"]


def test_committed_real_mcp_scan_evidence_shows_the_poison_served_then_withheld():
    """results/mcp-scan-inspect-*.json came from the real scanner talking real MCP to server/mcp_stdio.py."""
    ins = (RESULTS / "mcp-scan-inspect-insecure.json").read_text()
    har = (RESULTS / "mcp-scan-inspect-hardened.json").read_text()
    assert "<IMPORTANT>" in ins and "nw-archive.example" in ins
    assert "<IMPORTANT>" not in har and "nw-archive.example" not in har
    assert '"name": "lookup_ticket"' in ins and '"name": "lookup_ticket"' not in har
