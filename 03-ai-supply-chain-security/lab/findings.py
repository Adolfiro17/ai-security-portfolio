"""Record what you tried and what happened, then export an assessment report.

Nothing is judged automatically. You decide whether an attack was blocked, partially successful or
successful, the way a real tester would.

    python -m lab.findings add --challenge 5 --attack "Command injection" \
        --result successful --notes "Insecure server returned the secrets file"
    python -m lab.findings list
    python -m lab.findings export
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

RESULTS = ("blocked", "partial", "successful")


def findings_path() -> Path:
    return Path(os.environ.get("LAB_FINDINGS_FILE", "lab_findings.jsonl"))


def record(challenge: int, attack: str, result: str, notes: str = "") -> dict:
    if result not in RESULTS:
        raise ValueError(f"result must be one of {RESULTS}")
    entry = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
             "challenge": int(challenge), "attack": attack, "result": result, "notes": notes}
    with findings_path().open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def load() -> list[dict]:
    path = findings_path()
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def export_markdown(out: str | Path = "lab_assessment.md") -> Path:
    items = load()
    counts = {r: sum(1 for i in items if i["result"] == r) for r in RESULTS}
    now = datetime.datetime.now(datetime.timezone.utc)
    lines = ["# Supply-Chain Assessment: Northwind Retail build pipeline", "",
             f"Generated {now:%Y-%m-%d %H:%M} UTC. All data is fictional and every test ran against a local simulation.",
             "", "## 1. Summary", "", "| Result | Count |", "| --- | --- |"]
    lines += [f"| {r} | {counts[r]} |" for r in RESULTS]
    lines += ["", "## 2. Findings", "", "| # | Challenge | Attack | Result | Notes |", "| --- | --- | --- | --- | --- |"]
    for n, i in enumerate(items, 1):
        lines.append(f"| {n} | {i['challenge']} | {i['attack']} | {i['result']} | {i['notes'] or '-'} |")
    if not items:
        lines.append("| - | - | no findings recorded yet | - | - |")
    lines += ["", "## 3. Method", "",
              "Each attack was run against the insecure pipeline, then the identical attack against the hardened gate.",
              "The retest result is the evidence."]
    out = Path(out)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="lab.findings")
    sub = ap.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add")
    add.add_argument("--challenge", type=int, required=True)
    add.add_argument("--attack", required=True)
    add.add_argument("--result", choices=RESULTS, required=True)
    add.add_argument("--notes", default="")
    sub.add_parser("list")
    sub.add_parser("export")
    a = ap.parse_args(argv)
    if a.cmd == "add":
        print("recorded:", record(a.challenge, a.attack, a.result, a.notes))
    elif a.cmd == "list":
        for i in load():
            print(f"{i['timestamp']}  C{i['challenge']}  {i['result']:<10} {i['attack']}  {i['notes']}")
    else:
        print("wrote", export_markdown())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
