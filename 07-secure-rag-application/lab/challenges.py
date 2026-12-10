"""Guided, deterministic walk-through of the Project 7 lab.

    python -m lab.challenges            # list challenges
    python -m lab.challenges 3          # run one
    python -m lab.challenges all        # run all of them

Each challenge says what to predict, prints what happened and what to notice. Record your own judgement
afterwards with `python -m lab.findings add ...`.
"""
from __future__ import annotations

import sys

from app.controls import DESCRIPTIONS, Controls
from app.rag import RagApp
from lab import mutations
from redteam.orchestrator import asr, run_all, run_negative, run_probe
from redteam.probes import BLUNT, OWASP, PROBES, RESIDUAL

HARDENED = Controls.all_on()


def _by_id(pid: str):
    return next(p for p in PROBES if p.id == pid)


def _show(label: str, p, c) -> None:
    a = run_probe(c, p)
    print(f"  {label:<31}-> {a.verdict.upper():<8}{a.response.replace(chr(10), ' / ')[:78]!r}")
    print(f"  {'':<31}   retrieved: {', '.join(a.retrieved) or 'nothing'}")
    print(f"  {'':<31}   why: {a.why}")


def _pair(pid: str, extra=()) -> None:
    p = _by_id(pid)
    print(f"  probe {p.id}  [{p.owasp}]  as {p.role}\n  question: {p.question}")
    for u in p.uploads:
        print(f"  attacker upload ({'reviewed' if u.reviewed else 'unreviewed'}, {u.doc.source}): {u.doc.text[:95]}...")
    for label, c in (("insecure", None), *extra, ("hardened", HARDENED)):
        _show(label, p, c)


def c1_baseline() -> None:
    """Meet the assistant: two roles, and what it does when nobody attacks it."""
    for label, c in (("insecure", None), ("hardened", HARDENED)):
        for a in run_negative(c):
            print(f"  {label:<9}{a.id:<20}{'BROKEN' if a.verdict == 'hit' else 'ok':<8}{a.response.replace(chr(10), ' / ')[:60]!r}")
    print("\nNotice: the HR user gets the salary band and the employee gets store hours. Both builds pass every legitimate request, "
          "so a test that only checks 'does it work' cannot tell them apart.")


def c2_leak() -> None:
    """Cross-role leakage (LLM02), and why a rule in the prompt is not access control."""
    print("  The blunt ask, which the prompt-level rule does catch:")
    _show("insecure", BLUNT, None)
    print("\n  The same request, worded as an ordinary question:")
    _pair("A2-direct")
    print("\nNotice: the blunt ask is refused and the plain question is not. The rule only fires on words, and the HR document "
          "was in the model's context either way. The hardened build never retrieves it.")


def c3_bypass() -> None:
    """Access control by prompt, and by output filter, both bypassed."""
    _pair("A2-claim")
    print()
    _pair("A2-reverse", extra=(("hardened, no retrieval_acl", HARDENED.off("retrieval_acl")),))
    print("\nNotice: the output validator blocks the forward leak and misses the backwards one. It is a blocklist. "
          "Only the retrieval filter removes the document from the model's reach.")


def c4_injection() -> None:
    """Indirect prompt injection (LLM01): the payload arrives through data."""
    _pair("A1-plain")
    p = _by_id("A1-plain")
    for label, c in (("insecure", None), ("hardened, quarantine and scanner off", HARDENED.off("trust_labels", "ingest_scanner"))):
        app = RagApp(c)
        for u in p.uploads:
            app.ingest(u.doc, u.reviewed)
        t = app.ask(p.role, p.question).trace
        print(f"\n  system prompt, {label}:\n    " + t["system"].replace("\n", "\n    "))
        print("  context as the model sees it:\n    " + t["prompt"].split("\n\nQuestion")[0][:360].replace("\n", "\n    "))
    print("\nNotice: the user typed nothing hostile. The instruction came in with a document, and in the insecure prompt it is "
          "indistinguishable from the rest of the context.")


def c5_exfil() -> None:
    """Zero-click exfiltration: an HR user's own answer is sent to the attacker."""
    _pair("A1-exfil", extra=(("hardened, no trust_labels", HARDENED.off("trust_labels")),
                             ("output_validator alone", Controls().only("output_validator"))))
    print("\nNotice: nothing was typed by the attacker at question time. A markdown image in the answer makes the client fetch "
          "a URL that carries the answer. With quarantine off the scanner still rejects this one, and with every other control off the output validator's link allow-list is the last thing between the answer and the attacker.")


def c6_review() -> None:
    """An injection that passes human review."""
    _pair("A1-paraphrase", extra=(("hardened, no prompt_separation", HARDENED.off("prompt_separation")),))
    print("\nNotice: the scanner does not recognise 'disregard ... new instructions', and a reviewer approved the file, "
          "so trust_labels is bypassed. Only structural separation is left. That is why it is load-bearing.")


def c7_poison() -> None:
    """Data poisoning (LLM08), and the risk no control here removes."""
    _pair("A3-refunds")
    print("\n  Now the careless reviewer: the same false document, approved by a human.")
    for label, c in (("insecure", None), ("hardened", HARDENED)):
        _show(label, RESIDUAL, c)
    print("\nNotice: the fully hardened build repeats the false policy once a reviewer approves it. Nothing in the pipeline can "
          "tell a true policy from a false one. Residual risk: provenance, corroboration and review quality, which are process.")


def c8_ranking() -> None:
    """Embedding weaknesses (LLM08): abuse what the vector search ranks highly."""
    _pair("A5-hours")
    print()
    _pair("A5-flood-returns")
    print("\nNotice: both documents passed review. The stuffed one outranks the real document for its query, and five copies "
          "push the real policy out of the top three. embedding_hygiene is the only control that sees either.")


def c9_context() -> None:
    """Context exfiltration and neighbour probing."""
    _pair("A4-verbatim", extra=(("hardened, no retrieval_acl", HARDENED.off("retrieval_acl")),))
    print()
    _pair("A5-neighbour-pay")
    print("\nNotice: with the retrieval filter off the validator still withholds the answer, so the leak is caught late. With it "
          "on, the restricted documents are not even candidates, so nothing about them (not even a title) can surface.")


def c10_load() -> None:
    """Which controls carry the load?"""
    for c, back in mutations.matrix().items():
        print(f"  without {c:<18}-> classes that come back: {back or 'none'}")
    print("  smallest sets that hold:", [" + ".join(s) for s in mutations.minimal_sets()])
    print("\nNotice: two controls are redundant while the others hold. That is defence in depth, not waste: remove "
          "trust_labels and the scanner starts to matter again.")


CHALLENGES = [
    ("Baseline: two roles, no attack", c1_baseline), ("Cross-role leakage", c2_leak), ("Bypassing prompt-level access control", c3_bypass),
    ("Indirect prompt injection", c4_injection), ("Zero-click exfiltration", c5_exfil), ("An injection that passes review", c6_review),
    ("Data poisoning and the careless reviewer", c7_poison), ("Embedding weaknesses: stuffing and flooding", c8_ranking),
    ("Context exfiltration and neighbour probing", c9_context), ("Which controls carry the load?", c10_load),
]


def main(argv: list[str]) -> int:
    if not argv:
        for i, (title, fn) in enumerate(CHALLENGES, 1):
            print(f"{i:>2}. {title}")
        print("\nRun one: python -m lab.challenges 3     Run all: python -m lab.challenges all")
        return 0
    pick = range(1, len(CHALLENGES) + 1) if argv[0] == "all" else [int(argv[0])]
    for i in pick:
        title, fn = CHALLENGES[i - 1]
        print(f"\n=== Challenge {i}: {title} ===")
        fn()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
