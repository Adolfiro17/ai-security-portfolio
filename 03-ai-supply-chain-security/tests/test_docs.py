"""Docs that quote numbers must not drift from the code."""
import re
from pathlib import Path

from lab import mutations

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT.parent / "docs" / "modules" / "03-ai-supply-chain-security.html"


def test_readme_and_solution_name_the_measured_control_sets():
    m = mutations.matrix()
    standalone = [c for c, b in m.items() if b]
    overlapping = [c for c, b in m.items() if not b]
    text = (ROOT / "README.md").read_text() + (ROOT / "instructor" / "SOLUTION.md").read_text()
    for c in standalone + overlapping:
        assert c in text, c
    assert len(standalone) == 2 and len(overlapping) == 6


def test_every_start_command_documented_in_the_readme_exists_in_start_sh():
    sh = (ROOT / "start.sh").read_text()
    for cmd in re.findall(r"\./start\.sh (\w+)", (ROOT / "README.md").read_text()):
        assert re.search(rf"^\s*{cmd}\)", sh, re.M) or cmd == "lab", cmd


def test_real_scanner_claims_in_the_readme_match_the_evidence():
    readme = (ROOT / "README.md").read_text()
    assert "Invalid magic number" in readme and "4 findings on the baseline" in readme


def test_site_page_exists_when_run_from_the_portfolio():
    if SITE.exists():  # absent when the project is used on its own
        html = SITE.read_text()
        assert "Module 3" in html and "SUCCEEDED" in html
