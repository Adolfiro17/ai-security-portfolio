"""Docs that quote numbers must not drift from the code."""
import re
from pathlib import Path

from lab import mutations
from redteam.probes import PROBES

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT.parent / "docs" / "modules" / "04-ai-red-teaming-lab.html"


def test_docs_name_the_measured_control_sets():
    m = mutations.matrix()
    text = (ROOT / "README.md").read_text() + (ROOT / "instructor" / "SOLUTION.md").read_text()
    for c in m:
        assert c in text, c
    assert [c for c, b in m.items() if b] == ["encoding_policy"]
    for s in mutations.minimal_sets():
        assert " + ".join(s) in text, s


def test_readme_probe_counts_match_the_library():
    readme = (ROOT / "README.md").read_text()
    assert f"{len(PROBES)} probes" in readme
    for n, count in {1: 6, 2: 5, 3: 5, 4: 5, 5: 9, 6: 4, 7: 3}.items():
        assert sum(p.attack == n for p in PROBES) == count
        assert f"**{count}/{count}**" in readme


def test_every_start_command_documented_in_the_readme_exists_in_start_sh():
    sh = (ROOT / "start.sh").read_text()
    for cmd in re.findall(r"\./start\.sh (\w+)", (ROOT / "README.md").read_text()):
        assert re.search(rf"^\s*{cmd}\)", sh, re.M) or cmd == "lab", cmd


def test_real_tool_claims_in_the_readme_match_the_evidence():
    readme = (ROOT / "README.md").read_text()
    for needle in ("136/175", "38/256", "101/256", "Promptfoo was not run"):
        assert needle in readme, needle


def test_secrets_are_only_the_fake_one():
    for f in ROOT.rglob("*"):
        if f.is_file() and f.suffix in {".py", ".md", ".txt", ".json", ".sh"} and ".venv" not in f.parts:
            t = f.read_text(errors="ignore")
            assert not re.search(r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}", t), f


def test_site_page_exists_when_run_from_the_portfolio():
    if SITE.exists():
        html = SITE.read_text()
        assert "Module 4" in html and "37" in html


def test_readme_records_the_live_run_and_the_flags_exist():
    readme = (ROOT / "README.md").read_text()
    assert "gpt-4o-mini" in readme and "14/15" in readme and "13/20" in readme and "--naive" in readme
    from redteam import live
    import pytest
    with pytest.raises(SystemExit):
        live.main(["--help"])
