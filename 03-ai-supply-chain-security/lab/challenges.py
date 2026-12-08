"""Guided, deterministic walk-through of the Project 3 lab.

    python -m lab.challenges            # list challenges
    python -m lab.challenges 3          # run one
    python -m lab.challenges all        # run all of them

Each challenge says what to predict, prints what happened and what to notice. Record your own judgement
afterwards with `python -m lab.findings add ...`.
"""
from __future__ import annotations

import sys

from attacks.catalogue import ATTACKS, DEFENDERS, MAPPING, _build
from attacks.legit import all_legit
from lab import mutations
from supply import bom as bomlib
from supply import modelfmt
from supply.controls import DESCRIPTIONS, Controls
from supply.world import ADVISORIES, LEGIT_MODEL, LEGIT_REQS, LOCK, Registry


def _show(n: int, controls, label: str) -> bool:
    res = ATTACKS[n](controls)
    print(f"  {label} -> {res.outcome()}")
    for s in res.steps:
        print(f"     [{'x' if s.succeeded else ' '}] {s.label}: {s.note}")
    return res.success


def _pair(n: int) -> None:
    a = _show(n, None, "insecure pipeline")
    b = _show(n, Controls.all_on(), "hardened gate   ")
    m = MAPPING[n]
    print(f"  maps to: {m['owasp_llm']} | {m['atlas']} | {m['cwe']} | {m['nist']}")
    print(f"  stopped by: {', '.join(DEFENDERS[n])}")
    assert a and not b, "the lab's central claim failed"


def c1_baseline() -> None:
    """Meet the pipeline and a clean build."""
    print("Northwind's build installs four reviewed packages and one reviewed model.\n")
    for label, controls in (("insecure", None), ("hardened", Controls.all_on())):
        _, res = _build(controls, LEGIT_REQS, LEGIT_MODEL)
        print(f"{label:<9} {res.status}: " + ", ".join(f"{i['name']}=={i['version']}" for i in res.installed))
        print(f"{'':<9} model {res.model['repo']}/{res.model['file']}  sha256 {res.model['sha256'][:16]}...")
    for name, (ok, note) in all_legit(Controls.all_on()).items():
        print(f"hardened  {'PASS' if ok else 'FAIL'}  {name}")
    print("\nNotice: on a clean build the two pipelines are indistinguishable. The gate is invisible until it is needed.")


def c2_typosquat_confusion() -> None:
    """Two ways a name can resolve to the wrong package."""
    print("A typo (northwind-ml-utlis) and an unpinned internal name (northwind-ml-utils) with a public 99.0.0.\n")
    print("Registry:")
    for p in Registry()._pk:
        if p.name.startswith("northwind-ml"):
            print(f"  {p.index:<8} {p.name}=={p.version}  hook={p.hook}  attested={bool(p.attestation)}")
    print()
    _pair(1)
    print("\nNotice: 99.0.0 beat 2.4.0 only because the resolver searched every index and took the highest version.")


def c3_pickle() -> None:
    """A checkpoint that runs code when it is loaded."""
    print("Scanner view of the two pickles (nothing is unpickled to produce this):")
    print("  poisoned:", modelfmt.scan_pickle(modelfmt.poisoned_checkpoint()))
    print("  benign  :", modelfmt.scan_pickle(modelfmt.benign_checkpoint()))
    print()
    _pair(2)
    print("\nNotice: the repo, the filename and the model card all looked normal. Real scanners disagree about this very"
          " file (see results/scan-modelscan.txt): modelscan SKIPS it as 'Invalid magic number' because it is a raw"
          " pickle named .bin, but flags the same bytes renamed .pkl. A skipped file is not a clean file.")


def c4_provenance() -> None:
    """A model card is a claim, not evidence."""
    _pair(3)
    print("\nNotice: the weights were valid safetensors. Only a signature over the exact digest, from a key you trust,"
          " says these are the weights you approved.")


def c5_drift() -> None:
    """tokenizer-lite>=2.0 on Tuesday is not tokenizer-lite>=2.0 on Wednesday."""
    _pair(4)
    print("\nNotice: three controls stop this. Pinning with a hash is the durable fix; the advisory feed and the"
          " attestation are what you rely on if somebody forgets to pin.")


def c6_mcp_package() -> None:
    """Project 2's supply-chain attack, now stopped before it reaches the server."""
    print("Pinned VERSION: northwind-mcp-utils==1.4.0. Different BYTES, same version, stolen attestation.\n")
    _pair(5)
    print("\nNotice: a version number is a label. The sha256 and the attestation bound to it are the identity.")


def c7_vulnerable() -> None:
    """A clean, signed, pinned package that is simply vulnerable."""
    for a in ADVISORIES:
        print(f"  {a['id']} {a['name']} {a['affected']}: {a['summary']}")
    print()
    _pair(6)
    print("\nNotice: every integrity control passes here. The package is exactly what was reviewed. Only the advisory"
          " feed knows it has since become dangerous, which is why a lockfile needs re-scanning on a schedule.")


def c8_matrix() -> None:
    """Which controls actually carry the load?"""
    for c, d in DESCRIPTIONS.items():
        print(f"  {c:<22} {d}")
    print()
    mutations.main()
    print("\nNotice: only two controls are irreplaceable in this attack set. That is not a reason to drop the other six;"
          " it is a reason to know what each one is for.")


def c9_bom() -> None:
    """The ML-BOM answers 'who is affected?' in seconds."""
    boms = {}
    for label, reqs, ctl in (("support-assistant (hardened)", LEGIT_REQS, Controls.all_on()),
                             ("legacy-ranker (baseline, drifted)", ["tokenizer-lite>=2.0", *LEGIT_REQS[:2], LEGIT_REQS[3]], None)):
        _, res = _build(ctl, reqs, LEGIT_MODEL)
        boms[label] = bomlib.build_bom(label, res)
    print("Advisory NW-ADV-0002 says tokenizer-lite 2.1.0 is malicious. Which of our builds contain it?")
    print("  ->", bomlib.find_component(boms, "tokenizer-lite", "2.1.0"))
    print("Which builds contain a machine-learning model component?")
    print("  ->", sorted(b for b, d in boms.items() if any(c["type"] == "machine-learning-model" for c in d["components"])))
    print("\nNotice: without a BOM that question is a week of grep. results/mlbom-*.cdx.json validate against the"
          " CycloneDX 1.6 schema (scan/validate_bom.py).")


CHALLENGES = [(1, "Meet the pipeline", c1_baseline), (2, "Typosquat and dependency confusion", c2_typosquat_confusion),
              (3, "Pickle on load", c3_pickle), (4, "Falsified provenance", c4_provenance),
              (5, "Unpinned drift", c5_drift), (6, "MCP package republished", c6_mcp_package),
              (7, "Known-vulnerable dependency", c7_vulnerable), (8, "Which controls carry the load", c8_matrix),
              (9, "The ML-BOM", c9_bom)]


def main(argv: list[str]) -> int:
    if not argv:
        for n, title, fn in CHALLENGES:
            print(f"  {n}  {title}")
        print("\nRun one with:  python -m lab.challenges N     (or: all)")
        return 0
    wanted = [c for c in CHALLENGES if argv[0] == "all" or str(c[0]) == argv[0]]
    if not wanted:
        print(f"No challenge {argv[0]!r}")
        return 1
    for n, title, fn in wanted:
        print(f"\n=== Challenge {n}: {fn.__doc__} ===")
        fn()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
