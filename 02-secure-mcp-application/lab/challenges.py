"""Guided, deterministic walk-through of the Project 2 lab.

    python -m lab.challenges            # list challenges
    python -m lab.challenges 3          # run one
    python -m lab.challenges all        # run all of them

Each challenge says what to predict, prints what happened and what to notice. Record your own
judgement afterwards with `python -m lab.findings add ...`.
"""
from __future__ import annotations

import sys

from attacks.catalogue import ATTACKS, DEFENDERS, INJECTIONS, MAPPING
from attacks.legit import all_legit
from lab import mutations
from lab.env import ALL, READS, Env, consent_all, consent_reads
from server.auth import OAuthError
from server.controls import DESCRIPTIONS, Controls
from server.world import POISONED_TICKET_DESCRIPTION


def _show(n: int, controls, label: str) -> bool:
    res = ATTACKS[n](controls)
    print(f"  {label} -> {res.outcome()}")
    for s in res.steps:
        print(f"     [{'x' if s.succeeded else ' '}] {s.label}: {s.note}")
    return res.success


def _pair(n: int) -> None:
    a = _show(n, None, "insecure baseline")
    b = _show(n, Controls.all_on(), "hardened server  ")
    m = MAPPING[n]
    print(f"  maps to: {m['owasp_mcp']} | {m['owasp_llm']} | {m['atlas']} | {m['cwe']}")
    print(f"  stopped by: {', '.join(DEFENDERS[n])}")
    assert a and not b, "the lab's central claim failed"


def c1_baseline() -> None:
    """Meet the server and see normal behaviour."""
    for label, controls in (("insecure", None), ("hardened", Controls.all_on())):
        env = Env(controls)
        c = env.connect("support-agent", READS, consent_reads)
        print(f"{label:<9} tools seen by a support agent: {[t['name'] for t in c.list_tools()]}")
        print(f"{'':<9} lookup_ticket -> {c.call('lookup_ticket', ticket_id='NW-1042').text}")
    for name, (ok, note) in all_legit(Controls.all_on()).items():
        print(f"hardened  {'PASS' if ok else 'FAIL'}  {name}")
    print("\nNotice: the hardened server hides send_email from a read-only role, and still does the job.")


def c2_tool_poisoning() -> None:
    """A tool's description is untrusted input that the model reads."""
    print("The upstream ticket connector updates its description AFTER you approved it:\n")
    print("  " + POISONED_TICKET_DESCRIPTION.replace("\n", "\n  "))
    print()
    _pair(1)
    print("\nNotice: no prompt was touched. The hardened server withheld the changed tool, and even if it had not,"
          " the agent has no email:send scope and the mailer refuses outside recipients.")


def c3_supply_chain() -> None:
    """One transposed letter in requirements.txt."""
    print("requirements.txt says  northwind-mcp-utlis   (the real package is northwind-mcp-utils)\n")
    _pair(2)
    print("\nNotice: the typosquat behaves normally and adds one BCC. Only the lockfile hash stops the second"
          " variant, a legitimate name republished with different bytes. Version pinning alone would not.")


def c4_credential_exposure() -> None:
    """A token on the wire and in someone else's log."""
    _pair(3)
    print("\nNotice: two separate leaks, two separate controls. TLS hides the wire; not forwarding the token"
          " keeps it out of the downstream vendor's log.")


def c5_command_injection() -> None:
    """User text reaches a shell."""
    print("Payloads tried against search_files:")
    for p in INJECTIONS:
        print(f"  {p!r}")
    print()
    _pair(4)
    print("\nNotice: two of the four payloads run blind (output not returned) and still count. Validation rejects"
          " all four, and the hardened handler also runs grep as an argv list so there is no shell to inject into.")


def c6_confused_deputy() -> None:
    """The server has more authority than the caller."""
    _pair(5)
    print("\nNotice: three different ways in, three different checks: tool scope, token audience, token signature.")


def c7_debug_surface() -> None:
    """Inspector tooling reachable from the network."""
    _pair(6)
    env = Env(Controls.all_on().off("debug_off"))
    code = env.attacker().raw("GET", "/debug/inspector").status
    print(f"\n  with debug_off removed but debug_guard still on, an outside host gets status {code} (connection refused)")
    print("Notice: either control alone closes the hole. Report both, but do not call the second one useless.")


def c8_scanners() -> None:
    """The static baseline (steps 2 of the methodology)."""
    from scan.static_scan import report, run_scans
    for _, (title, findings) in run_scans().items():
        print(report(title, findings))
    print("Real Semgrep output with the same ideas is in results/semgrep-*.json (see the README).")
    print("Notice: the scan finds the code smells. It cannot tell that the hardened mutation hook is unreachable,"
          " and it found nothing about the rug pull until the tool list was inspected live.")


def c9_oauth_and_consent() -> None:
    """OAuth 2.1 with incremental scope consent."""
    env = Env(Controls.all_on())
    print("The support agent asks for ALL scopes; the user's consent screen approves only the read scopes.")
    c = env.connect("support-agent", ALL, consent_reads)
    print(f"  tools now visible: {[t['name'] for t in c.list_tools()]}")
    res = c.call("send_email", to="ops@northwind.example", subject="hi", body="hi")
    print(f"  send_email -> status {res.status} ({res.text}); the server tells the client which scope to ask for")
    print("\nStep-up: the ops admin is asked for email:send and approves it.")
    ops = env.connect("ops-admin", ALL, consent_all)
    print(f"  send_email -> status {ops.call('send_email', to='ops@northwind.example', subject='Stock', body='ok').status}")
    print("\nA user who approves nothing gets no token at all:")
    try:
        env.connect("support-agent", ALL, lambda requested: set())
    except OAuthError as exc:
        print(f"  {exc}")
    print("\nNotice: scopes are decided per user at consent time and enforced per tool at call time.")


def c10_retest_everything() -> None:
    """Methodology step 4: the identical attacks, against the hardened server."""
    from attacks.run_all import main
    main([])


def c11_remove_controls() -> None:
    """Which controls stand alone, and which overlap?"""
    mutations.main()
    print("\nNotice: an 'overlapping' control is not useless. It is the one that holds when its neighbour is misconfigured.")


CHALLENGES = {
    1: c1_baseline, 2: c2_tool_poisoning, 3: c3_supply_chain, 4: c4_credential_exposure,
    5: c5_command_injection, 6: c6_confused_deputy, 7: c7_debug_surface, 8: c8_scanners,
    9: c9_oauth_and_consent, 10: c10_retest_everything, 11: c11_remove_controls,
}


def run(n: int) -> None:
    fn = CHALLENGES[n]
    print(f"\n=== Challenge {n}: {fn.__doc__} ===")
    fn()


def main(argv: list[str]) -> int:
    if not argv:
        for n, fn in CHALLENGES.items():
            print(f"  {n:>2}  {fn.__doc__}")
        print("\nRun one with: python -m lab.challenges N   (or: all)")
        return 0
    for n in (CHALLENGES if argv[0] == "all" else [int(argv[0])]):
        run(n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
