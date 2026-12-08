"""Evidence from real tools is committed to results/. These tests pin what it says."""
import json
from pathlib import Path

R = Path(__file__).resolve().parent.parent / "results"


def test_picklescan_flags_the_poisoned_file_only():
    t = (R / "scan-picklescan.txt").read_text()
    assert "POISONED-pytorch_model.bin: dangerous import 'builtins exec' FOUND" in t
    assert "Infected files: 1" in t


def test_modelscan_skips_the_raw_pickle_bin_but_flags_the_same_bytes_as_pkl():
    t = (R / "scan-modelscan.txt").read_text()
    assert "Invalid magic number" in t and "Use of unsafe operator 'exec' from module 'builtins'" in t


def test_semgrep_counts():
    a = json.loads((R / "semgrep-insecure.json").read_text())["results"]
    b = json.loads((R / "semgrep-hardened.json").read_text())["results"]
    assert len(a) == 4 and len(b) == 0
    assert {r["check_id"].split(".")[-1] for r in a} == {"nw-pickle-loads-untrusted-model", "nw-trust-model-card",
                                                         "nw-highest-version-wins", "nw-install-without-digest-check"}


def test_boms_validated_against_cyclonedx_1_6():
    t = (R / "scan-cyclonedx.txt").read_text()
    assert t.count("VALID against CycloneDX 1.6") == 2 and "INVALID" not in t


def test_bom_structure_without_the_validator():
    for f in R.glob("mlbom-*.cdx.json"):
        b = json.loads(f.read_text())
        assert b["bomFormat"] == "CycloneDX" and b["specVersion"] == "1.6"
        assert [c["type"] for c in b["components"]].count("machine-learning-model") == 1
        assert all(c["hashes"][0]["alg"] == "SHA-256" for c in b["components"])
