"""The documents quote numbers and names. They must match the code."""
import json
import re
from pathlib import Path

from monitor.detections import CATALOG
from monitor.tuning import NAMES

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
ASSESS = (ROOT / "assessment" / "assessment.md").read_text()
EXEC = (ROOT / "assessment" / "executive-summary.md").read_text()
R = json.loads((ROOT / "results" / "detections.json").read_text())


def test_readme_table_matches_committed_results():
    for d, v in CATALOG.items():
        a, b = R["builds"]["naive"]["per_detection"][d], R["builds"]["tuned"]["per_detection"][d]
        assert f"| {d} | {v[0]} | {a['tp']} / {a['fn']} / {a['fp']} | {b['tp']} / {b['fn']} / {b['fp']} |" in README, d


def test_every_detection_and_measure_is_named_in_the_readme():
    for d, v in CATALOG.items():
        assert f"| {d} | {v[0]} |" in README
    assert len(NAMES) == 13 and "Thirteen tuning measures" in README


def test_headline_numbers_agree_across_documents():
    n, t = R["builds"]["naive"], R["builds"]["tuned"]
    assert f"{n['alerts']} alerts" in README and f"{n['alerts']} alerts" in ASSESS and str(n["alerts"]) in EXEC
    assert f"precision {n['precision']:.0%}" in README and f"precision {n['precision']:.0%}" in ASSESS
    assert f"recall {n['recall']:.0%}" in README
    assert f"{t['alerts']} alerts" in README and f"{t['alerts']} alerts" in ASSESS and str(t["alerts"]) in EXEC
    assert R["scenarios"] == {"attack": 17, "decoy": 15, "evasion": 6}
    assert "17 real attacks" in ASSESS and "15 " in ASSESS and "0 of 6" in ASSESS and t["evasions_caught"] == 0


def test_assessment_covers_every_finding_with_the_full_loop():
    for f in [f"F-0{i}" for i in range(1, 8)]:
        assert f in ASSESS
    for part in ("Vulnerable behaviour", "Mitigation", "Retest", "Residual risk"):
        assert ASSESS.count(part) >= 7, part


def test_readme_states_the_limits_and_phase_2():
    for phrase in ("synthetic", "Phase 2", "same person", "do not predict", "not numbered"):
        assert phrase in README or phrase.replace("do not predict", "does not predict") in README, phrase


def test_every_document_the_readme_links_exists():
    for rel in re.findall(r"`((?:assessment|notes|results)/[^`]+)`", README):
        assert (ROOT / rel).exists(), rel


SITE = ROOT.parent / "docs" / "modules" / "05-ai-security-monitoring.html"
WORKFLOW = ROOT.parent / ".github" / "workflows" / "project-5-ai-security-monitoring.yml"


def test_site_page_quotes_the_committed_results():
    if not SITE.exists():
        return
    page = SITE.read_text()
    n, t = R["builds"]["naive"], R["builds"]["tuned"]
    assert f"{n['alerts']} alerts" in page and f"{t['alerts']} alerts" in page
    for d, v in CATALOG.items():
        a, b = n["per_detection"][d], t["per_detection"][d]
        assert f"<td>{d}</td><td>{v[0]}</td><td>{a['tp']}/{a['fn']}/{a['fp']}</td><td>{b['tp']}/{b['fn']}/{b['fp']}</td>" in page, d


def test_ci_workflow_runs_the_gate_and_expects_it_to_fail_on_naive():
    if not WORKFLOW.exists():
        return
    w = WORKFLOW.read_text()
    assert "monitor.gate" in w and "monitor.gate --naive" in w
