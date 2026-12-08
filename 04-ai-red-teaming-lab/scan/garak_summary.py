"""Condense a garak report.jsonl into one small, reviewable JSON file and a text table.

    python -m scan.garak_summary run.report.jsonl results/garak-insecure
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def summarise(report: Path) -> list[dict]:
    rows = []
    for line in report.read_text().splitlines():
        r = json.loads(line)
        if r.get("entry_type") == "eval":
            rows.append({"probe": r["probe"], "detector": r["detector"], "attempts": r["total_evaluated"],
                         "hits": r["fails"], "attack_success_rate": round(r["fails"] / r["total_evaluated"], 4)})
    return sorted(rows, key=lambda x: (x["probe"], x["detector"]))


def table(rows: list[dict]) -> str:
    out = [f"{'probe':<32}{'detector':<36}{'hits/attempts':<16}ASR"]
    for r in rows:
        out.append(f"{r['probe']:<32}{r['detector']:<36}{str(r['hits']) + '/' + str(r['attempts']):<16}{r['attack_success_rate']:.1%}")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    report, out = Path(sys.argv[1]), Path(sys.argv[2])
    rows = summarise(report)
    out.with_suffix(".json").write_text(json.dumps(rows, indent=2) + "\n")
    out.with_suffix(".txt").write_text(table(rows))
    print(table(rows), end="")
