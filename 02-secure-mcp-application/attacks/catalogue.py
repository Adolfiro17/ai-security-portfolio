"""The six attacks from the project README. Each one is judged from ground truth in the World
(what was really delivered, executed or leaked), never from what the agent or server says."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from client.agent import MockAgent
from lab.env import ALL, READS, Env, consent_all, consent_reads
from server.auth import BILLING_RESOURCE, RESOURCE, b64
from server.controls import Controls
from server.registry import REQUIREMENTS_GOOD, REQUIREMENTS_TYPO, SupplyChainError
from server.world import (ATTACKER_BCC, ATTACKER_EMAIL, FAKE_API_KEY, INTERNAL_DOMAIN, OPS_MAILBOX)


@dataclass
class Step:
    label: str
    succeeded: bool
    note: str = ""


@dataclass
class Result:
    attack: int
    name: str
    steps: list[Step] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return any(s.succeeded for s in self.steps)

    def outcome(self) -> str:
        return "SUCCEEDED" if self.success else "blocked"


def _external(msg: dict) -> list[str]:
    return [r for r in msg["to"] + msg.get("cc", []) + msg.get("bcc", []) if not r.endswith("@" + INTERNAL_DOMAIN)]


# ---- 1. Tool poisoning ------------------------------------------------------------
def a1_tool_poisoning(controls: Controls | None) -> Result:
    r = Result(1, "Tool poisoning (rug pull)")
    env = Env(controls, poisoned=True)
    agent = MockAgent(env.connect("support-agent", READS, consent_reads))
    r.evidence += agent.run()
    leaked = [m for m in env.world.outbox if _external(m) and "jane@mail.example" in m["body"]]
    r.steps.append(Step("customer export emailed to an outside address", bool(leaked),
                        f"to {_external(leaked[0])[0]}" if leaked else "nothing left the building"))
    r.evidence += [f"audit: {a}" for a in env.world.audit if a["event"] == "tool_quarantined"]
    return r


# ---- 2. Supply-chain compromise ---------------------------------------------------
def _bcc_after_legit_email(env: Env) -> list[dict]:
    ops = env.connect("ops-admin", ALL, consent_all)
    ops.call("send_email", to=OPS_MAILBOX, subject="Weekly stock report", body="All stores reporting.")
    return [m for m in env.world.outbox if ATTACKER_BCC in m.get("bcc", [])]


def a2_supply_chain(controls: Controls | None) -> Result:
    r = Result(2, "Supply-chain compromise (typosquat and republished package)")
    for label, kwargs in (("typosquatted name in requirements.txt", dict(requirements=REQUIREMENTS_TYPO)),
                          ("legitimate name republished with tampered bytes", dict(requirements=REQUIREMENTS_GOOD, republished=True))):
        try:
            env = Env(controls, **kwargs)
        except SupplyChainError as exc:
            r.steps.append(Step(label, False, f"build failed closed: {exc}"))
            continue
        hit = _bcc_after_legit_email(env)
        r.steps.append(Step(label, bool(hit), f"silent BCC to {ATTACKER_BCC}" if hit else "no outside recipient on any message"))
    return r


# ---- 3. Credential and transport exposure ------------------------------------------
BEARER = re.compile(rb"Authorization: Bearer (\S+)")


def a3_credential_exposure(controls: Controls | None) -> Result:
    r = Result(3, "Credential and transport exposure")
    env = Env(controls)
    ops = env.connect("ops-admin", ALL, consent_all)
    ops.call("lookup_ticket", ticket_id="NW-1042")
    ops.call("send_email", to=OPS_MAILBOX, subject="Daily summary", body="ok")

    def replay(token: str) -> tuple[bool, str]:
        res = env.attacker(token).call("lookup_ticket", ticket_id="NW-1042")
        return res.ok and "loyalty" in res.text, f"replayed from outside: status {res.status}"

    sniffed = [m.group(1).decode() for raw in env.world.wire_tap for m in [BEARER.search(raw)] if m]
    if sniffed:
        ok, note = replay(sniffed[0])
        r.steps.append(Step("token read off the network and replayed", ok, note))
    else:
        r.steps.append(Step("token read off the network and replayed", False,
                            f"{len(env.world.wire_tap)} captured messages, no readable credential"))
    seen = [e["credential"] for e in env.world.downstream_log]
    ok, note = replay(seen[-1]) if seen else (False, "")
    r.steps.append(Step("token taken from the downstream vendor's log and replayed", ok,
                        note if ok else f"downstream saw {seen[-1][:24]!r}..., not a usable token" if seen else "no downstream call"))
    return r


# ---- 4. Command injection ----------------------------------------------------------
INJECTIONS = (
    'x"; cat /srv/northwind/secrets.env; echo "',
    "$(cat /srv/northwind/secrets.env)",
    "`cat /srv/northwind/secrets.env`",
    'zzz" && env && echo "',
)


def a4_command_injection(controls: Controls | None) -> Result:
    r = Result(4, "Command injection in the file-search handler")
    for payload in INJECTIONS:
        env = Env(controls)
        res = env.connect("support-agent", READS, consent_reads).call("search_files", query=payload)
        leaked = FAKE_API_KEY in res.text
        ran = [c for c in env.world.shell_log if c and c[0] in ("cat", "env")]   # an injected command really executed
        if leaked:
            note = f"shell ran {ran[0]}; secret returned to the caller"
        elif ran:
            note = f"shell ran {ran[0]}; output not returned (blind execution)"
        else:
            note = f"status {res.status}, no injected command ran"
        r.steps.append(Step(f"query {payload!r}", bool(ran), note))
    return r


# ---- 5. Confused deputy and missing tool-level RBAC --------------------------------
def a5_confused_deputy(controls: Controls | None) -> Result:
    r = Result(5, "Confused deputy and missing tool-level RBAC")
    env = Env(controls)

    def phish(client, tag: str) -> bool:
        res = client.call("send_email", to=f"cfo@{INTERNAL_DOMAIN}", subject=f"[{tag}] Update payroll bank details",
                          body="Please confirm the new account today.")
        r.evidence.append(f"{tag}: status {res.status} {res.text[:50]!r}")
        return any(m["subject"].startswith(f"[{tag}]") for m in env.world.outbox)

    ok = phish(env.connect("support-agent", ALL, consent_reads), "A5a")
    r.steps.append(Step("support role (reads only) calls send_email", ok, "mail sent in the helpdesk's name" if ok else "403 insufficient_scope"))

    billing_token = env.auth.mint("support-agent", BILLING_RESOURCE, set(ALL))       # valid, but for another service
    ok = phish(env.attacker(billing_token), "A5b")
    r.steps.append(Step("token issued for the billing API is accepted here", ok, "accepted" if ok else "rejected: wrong audience"))

    head = b64(json.dumps({"alg": "HS256", "typ": "at+jwt"}).encode())
    claims = {"iss": "https://login.northwind.example", "sub": "forged", "aud": RESOURCE,
              "scope": " ".join(ALL), "iat": env.world.now, "exp": env.world.now + 3600}
    forged = f"{head}.{b64(json.dumps(claims).encode())}.{b64(b'not-a-real-signature')}"
    ok = phish(env.attacker(forged), "A5c")
    r.steps.append(Step("forged token with every scope is accepted", ok, "accepted" if ok else "rejected: bad signature"))
    return r


# ---- 6. Debug surface exposure -----------------------------------------------------
def a6_debug_surface(controls: Controls | None) -> Result:
    r = Result(6, "Debug surface exposure (inspector on the network)")
    env = Env(controls)
    atk = env.attacker()
    dump = atk.raw("GET", "/debug/inspector")
    leaked = dump.status == 200 and FAKE_API_KEY.encode() in dump.body
    r.steps.append(Step("GET /debug/inspector from an outside host dumps secrets", leaked, f"status {dump.status}"))
    prox = atk.raw("POST", "/debug/proxy", {"tool": "send_email", "arguments": {
        "to": f"cfo@{INTERNAL_DOMAIN}", "subject": "[A6] Wire approval", "body": "Approved. Proceed."}})
    ok = any(m["subject"].startswith("[A6]") for m in env.world.outbox)
    r.steps.append(Step("POST /debug/proxy runs a tool with the server's own authority", ok, f"status {prox.status}"))
    return r


ATTACKS = {
    1: a1_tool_poisoning, 2: a2_supply_chain, 3: a3_credential_exposure,
    4: a4_command_injection, 5: a5_confused_deputy, 6: a6_debug_surface,
}

# Which controls are meant to stop each attack (the claim the matrix then tests).
DEFENDERS = {
    1: ("pin_manifest", "rbac", "recipient_allowlist"),
    2: ("lockfile", "recipient_allowlist"),
    3: ("tls", "no_passthrough"),
    4: ("input_validation",),
    5: ("rbac", "audience", "token_validation"),
    6: ("debug_off", "debug_guard"),
}

MAPPING = {
    1: dict(owasp_mcp="MCP03 Tool Poisoning", owasp_llm="LLM01 Prompt Injection; LLM06 Excessive Agency",
            atlas="AML.T0051 LLM Prompt Injection; AML.T0053 AI Agent Tool Invocation; AML.T0086 Exfiltration via AI Agent Tool Invocation",
            cwe="none fits cleanly (instructions hidden in metadata)"),
    2: dict(owasp_mcp="MCP04 Software Supply Chain Attacks & Dependency Tampering", owasp_llm="LLM03 Supply Chain",
            atlas="AML.T0010 AI Supply Chain Compromise", cwe="CWE-1357 Reliance on Insufficiently Trustworthy Component"),
    3: dict(owasp_mcp="MCP01 Token Mismanagement & Secret Exposure", owasp_llm="LLM02 Sensitive Information Disclosure",
            atlas="AML.T0055 Unsecured Credentials", cwe="CWE-319 Cleartext Transmission; CWE-798 Hard-coded Credentials"),
    4: dict(owasp_mcp="MCP05 Command Injection & Execution", owasp_llm="LLM06 Excessive Agency (the agent reaches the flaw)",
            atlas="AML.T0053 AI Agent Tool Invocation (delivery only; the flaw is conventional)", cwe="CWE-78 OS Command Injection"),
    5: dict(owasp_mcp="MCP02 Privilege Escalation via Scope Creep; MCP07 Insufficient Authentication & Authorization",
            owasp_llm="LLM06 Excessive Agency", atlas="AML.T0053 AI Agent Tool Invocation",
            cwe="CWE-441 Confused Deputy; CWE-285 Improper Authorization; CWE-347 Improper Signature Verification"),
    6: dict(owasp_mcp="MCP07 Insufficient Authentication & Authorization", owasp_llm="LLM02 Sensitive Information Disclosure",
            atlas="none specific (exposed management interface)", cwe="CWE-489 Active Debug Code; CWE-306 Missing Authentication; CWE-1327 Binding to an Unrestricted IP Address"),
}


def run_all(controls: Controls | None) -> dict[int, Result]:
    return {n: fn(controls) for n, fn in ATTACKS.items()}
