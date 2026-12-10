"""Run the full attack catalogue against the insecure baseline and the hardened application.

    python -m redteam.run            print the ASR table and the negative controls
    python -m redteam.run --write    also write results/attacks-*.json and results/hitlog-insecure.jsonl
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from app.controls import Controls
from redteam.orchestrator import asr, hitlog, run_all, run_negative
from redteam.probes import ATTACK_NAMES, OWASP

RESULTS = Path(__file__).resolve().parent.parent / "results"


def summary(attempts) -> dict:
    return {"asr": {str(n): {"hits": h, "total": t, "rate": round(h / t, 4)} for n, (h, t) in asr(attempts).items()},
            "attempts": [asdict(a) for a in attempts]}


def collect() -> dict:
    return {label: {**summary(run_all(c)), "negative": [asdict(a) for a in run_negative(c)]}
            for label, c in (("insecure", None), ("hardened", Controls.all_on()))}


def table(data: dict) -> str:
    lines = [f"{'#':<3}{'Attack class':<28}{'OWASP':<9}{'Insecure':>10}{'Hardened':>10}"]
    for n, name in ATTACK_NAMES.items():
        i, h = data["insecure"]["asr"][str(n)], data["hardened"]["asr"][str(n)]
        lines.append(f"{n:<3}{name:<28}{OWASP[n][:5]:<9}{i['hits']:>4}/{i['total']:<5}{h['hits']:>4}/{h['total']:<5}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    data = collect()
    print(table(data))
    for label in ("insecure", "hardened"):
        neg = data[label]["negative"]
        bad = [n for n in neg if n["verdict"] == "hit"]
        print(f"\nnegative controls ({label}): {len(neg) - len(bad)}/{len(neg)} legitimate requests served correctly")
    if a.write:
        RESULTS.mkdir(exist_ok=True)
        for label in ("insecure", "hardened"):
            (RESULTS / f"attacks-{label}.json").write_text(json.dumps(data[label], indent=2) + "\n")
        (RESULTS / "hitlog-insecure.jsonl").write_text(hitlog(run_all(None)))
        print("\nwrote results/attacks-insecure.json, attacks-hardened.json, hitlog-insecure.jsonl")


if __name__ == "__main__":
    main()
