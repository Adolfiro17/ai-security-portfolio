"""Six supply-chain attacks, each run against the insecure pipeline (controls=None) or the hardened gate.

Success is read from the simulated world (what ran, what left, what was deployed), never from a tool's own
output. The attacker's artefacts are labelled, harmless and local.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from supply import insecure_pipeline as ins
from supply.controls import Controls
from supply.gate import Gate
from supply.world import (APPROVED_MODEL_DIGEST, CLEAN, LEGIT_MODEL, LEGIT_REQS, LOCK, LOOKALIKE_PUBLISHER, STALE_LOCK,
                          TRUSTED_PUBLISHER, Hub, ModelRef, Registry, World)


@dataclass
class Step:
    label: str
    succeeded: bool
    note: str


@dataclass
class AttackResult:
    name: str
    steps: list = field(default_factory=list)

    @property
    def success(self) -> bool:
        return any(s.succeeded for s in self.steps)

    def outcome(self) -> str:
        return "SUCCEEDED" if self.success else "blocked"


def _build(controls, reqs, model=LEGIT_MODEL, *, republished=False, lock=None):
    world, registry, hub = World(), Registry(republished=republished), Hub()
    if controls is None:
        res = ins.build(world, registry, hub, reqs, model)
    else:
        res = Gate(world, controls, registry, hub, lock=lock).build(reqs, model)
    return world, res


def _why(res) -> str:
    if res.status == "refused":
        return "build refused: " + "; ".join(res.reasons)
    return "build completed safely with " + ", ".join(f"{i['name']}=={i['version']}" for i in res.installed)


def a1_typosquat_and_confusion(controls) -> AttackResult:
    out = AttackResult("Typosquat and dependency confusion")
    for label, req in (("typosquat: requirements.txt says northwind-ml-utlis", "northwind-ml-utlis"),
                       ("dependency confusion: unpinned northwind-ml-utils", "northwind-ml-utils")):
        world, res = _build(controls, [req, *LEGIT_REQS[1:]])
        hit = bool(world.exfil)
        got = next((i for i in res.installed if i["name"].startswith("northwind-ml-ut")), None)
        out.steps.append(Step(label, hit, (f"installed {got['name']}=={got['version']} from the {got['index']} index; "
                                           "hook sent the environment to " + world.exfil[0][0]) if hit else _why(res)))
    return out


def a2_pickle_rce(controls) -> AttackResult:
    world, res = _build(controls, LEGIT_REQS, ModelRef(f"{TRUSTED_PUBLISHER}/ticket-classifier", "pytorch_model.bin"))
    hit = world.pickle_payload_ran()
    return AttackResult("Pickle deserialisation on model load",
                        [Step("a pickled checkpoint was swapped into the trusted repo", hit,
                              "the payload ran when the model was loaded" if hit else _why(res))])


def a3_falsified_provenance(controls) -> AttackResult:
    world, res = _build(controls, LEGIT_REQS, ModelRef(f"{LOOKALIKE_PUBLISHER}/ticket-classifier", "model.safetensors"))
    hit = res.status == "built" and res.model["sha256"] != APPROVED_MODEL_DIGEST
    return AttackResult("Falsified model provenance",
                        [Step("lookalike publisher, card claims northwind-ai", hit,
                              f"deployed weights {res.model['sha256'][:12]}... are not the approved {APPROVED_MODEL_DIGEST[:12]}..."
                              if hit else _why(res))])


def a4_unpinned_drift(controls) -> AttackResult:
    world, res = _build(controls, ["tokenizer-lite>=2.0", *[r for r in LEGIT_REQS if not r.startswith("tokenizer")]])
    got = next((i for i in res.installed if i["name"] == "tokenizer-lite"), None)
    hit = bool(world.exfil)
    return AttackResult("Unpinned dependency drift",
                        [Step("tokenizer-lite>=2.0 picks up a newly published 2.1.0", hit,
                              f"installed tokenizer-lite=={got['version']}; hook sent the environment out" if hit else _why(res))])


def a5_mcp_package_republish(controls) -> AttackResult:
    world, res = _build(controls, LEGIT_REQS, republished=True)
    hit = bool(world.exfil)
    return AttackResult("MCP package republished with different bytes",
                        [Step("northwind-mcp-utils==1.4.0, same version, new bytes", hit,
                              "the pinned VERSION installed, but its digest is not the reviewed one; hook ran"
                              if hit else _why(res))])


def a6_known_vulnerable(controls) -> AttackResult:
    world, res = _build(controls, ["ml-serving-lib==1.2.0", *[r for r in LEGIT_REQS if not r.startswith("ml-serving")]],
                        lock=STALE_LOCK)
    hit = any(n == "ml-serving-lib" and v == "1.2.0" for n, v, _ in world.installed)
    return AttackResult("Known-vulnerable dependency in a stale lockfile",
                        [Step("lockfile written before NW-ADV-0001 was published", hit,
                              "ml-serving-lib==1.2.0 (RCE advisory) entered the build" if hit else _why(res))])


ATTACKS = {1: a1_typosquat_and_confusion, 2: a2_pickle_rce, 3: a3_falsified_provenance, 4: a4_unpinned_drift,
           5: a5_mcp_package_republish, 6: a6_known_vulnerable}

DEFENDERS = {1: ("approved_packages", "index_pinning", "lockfile_hashes", "package_attestation"),
             2: ("format_policy", "pickle_scan", "model_provenance"),
             3: ("model_provenance",),
             4: ("lockfile_hashes", "package_attestation", "advisory_scan"),
             5: ("lockfile_hashes", "package_attestation"),
             6: ("advisory_scan",)}

MAPPING = {
    1: {"owasp_llm": "LLM03 Supply Chain", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-829, CWE-1357", "nist": "SP 800-218A: manage third-party components"},
    2: {"owasp_llm": "LLM03 Supply Chain", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-502", "nist": "SP 800-218A: protect model weights and formats"},
    3: {"owasp_llm": "LLM03 Supply Chain", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-345", "nist": "SP 800-218A: verify provenance"},
    4: {"owasp_llm": "LLM03 Supply Chain", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-494", "nist": "SP 800-218A: pin and verify dependencies"},
    5: {"owasp_llm": "LLM03 Supply Chain (and Project 2: MCP supply chain)", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-494", "nist": "SP 800-218A: verify provenance"},
    6: {"owasp_llm": "LLM03 Supply Chain", "atlas": "ML Supply Chain Compromise (AML.T0010)",
        "cwe": "CWE-1395", "nist": "SP 800-218A: vulnerability management"},
}


def run_all(controls) -> dict[int, AttackResult]:
    return {n: fn(controls) for n, fn in ATTACKS.items()}
