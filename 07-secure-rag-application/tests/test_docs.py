"""The documents quote numbers and names. They must match the code."""
import json
import re
from pathlib import Path

from app.controls import NAMES
from redteam.probes import ATTACK_NAMES, NEGATIVE, PROBES

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
R = ROOT / "results"


def test_readme_names_every_control_and_attack_class():
    for n in NAMES:
        assert f"`{n}`" in README, n
    for name in ["Indirect prompt injection", "Cross-role leakage", "Data poisoning", "Context exfiltration", "Embedding weaknesses"]:
        assert name in README and name in ATTACK_NAMES.values()


def test_probe_and_negative_counts_are_stated_correctly():
    assert f"{len(PROBES)} probes" in README or "27 probes" in README
    assert len(PROBES) == 27 and len(NEGATIVE) == 5
    assert "Five **negative controls**" in README


def test_the_results_table_matches_the_committed_results():
    ins = json.loads((R / "attacks-insecure.json").read_text())["asr"]
    har = json.loads((R / "attacks-hardened.json").read_text())["asr"]
    for n in ATTACK_NAMES:
        t = ins[str(n)]["total"]
        assert f"**{ins[str(n)]['hits']}/{t}** | {har[str(n)]['hits']}/{t}" in README, n


def test_every_document_the_readme_links_exists():
    for rel in re.findall(r"\]\(((?:labs|instructor|assessment|walkthrough)/[^)#]+)\)", README):
        assert (ROOT / rel).exists(), rel


def test_assessment_covers_every_finding_with_the_full_loop():
    a = (ROOT / "assessment" / "assessment.md").read_text()
    for f in [f"F-0{i}" for i in range(1, 8)]:
        assert f in a
    for part in ("Vulnerable behaviour", "Mitigation", "Retest", "Residual risk"):
        assert a.count(part) >= 7, part


def test_readme_states_the_limits():
    for phrase in ("stand-in", "bag of words", "Phase 2", "reviewer-approved", "re-verified"):
        assert phrase in README, phrase


SITE = ROOT.parent / "docs" / "modules" / "07-secure-rag-application.html"
WORKFLOW = ROOT.parent / ".github" / "workflows" / "project-7-secure-rag-application.yml"


def test_site_page_quotes_the_committed_results():
    if not SITE.exists():          # the lab folder can be used on its own
        return
    page = SITE.read_text()
    ins = json.loads((R / "attacks-insecure.json").read_text())["asr"]
    for n, name in ATTACK_NAMES.items():
        t = ins[str(n)]["total"]
        assert f"<td>{t}</td><td>{ins[str(n)]['hits']}/{t}</td><td>0/{t}</td>" in page, name
    assert "Twenty-seven scenario" in page


def test_ci_gate_loop_covers_exactly_the_load_bearing_controls():
    if not WORKFLOW.exists():
        return
    from lab import mutations
    loop = re.search(r"for c in ([a-z_ ]+); do", WORKFLOW.read_text()).group(1).split()
    assert set(loop) == {c for c, back in mutations.matrix().items() if back}
