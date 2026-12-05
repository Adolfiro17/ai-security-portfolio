"""An offline scanner with two parts, in the spirit of Semgrep and mcp-scan.

1. Code rules (AST) over the server source. Rule IDs S001 to S008.
2. A live inspection of what the server actually serves to a client: tool descriptions,
   missing authorisation metadata, drift from the approved manifest, and a dependency lint.

HONEST LIMITS. This is a teaching scanner, not a replacement for Semgrep or mcp-scan. Static
rules see literal patterns, not reachability: the hardened server keeps a few "mutation hooks"
(see server/hardened_server.py) that a scanner can see but cannot tell are unreachable. That is
why the retest in tests/ is the evidence, and the scan is only the baseline.

    python -m scan.static_scan              # print both reports
    python -m scan.static_scan --write      # write results/scan-*.txt and .json
"""
from __future__ import annotations

import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from server.common import PINS, scan_description, tool_hash
from server.registry import closest_known, parse

ROOT = Path(__file__).resolve().parent.parent
CRED_NAME = re.compile(r"(token|secret|password|api_?key|credential)", re.I)

RULES = {
    "S001": ("HIGH", "CWE-78", "MCP05", "Command string that is not a literal is run with shell=True"),
    "S002": ("MEDIUM", "CWE-319", "MCP01", "Plaintext http:// endpoint"),
    "S003": ("HIGH", "CWE-798", "MCP01", "Hard-coded credential in source"),
    "S004": ("MEDIUM", "CWE-1327", "MCP07", "Binds to every network interface (0.0.0.0)"),
    "S005": ("HIGH", "CWE-441", "MCP01", "Caller's bearer token forwarded to a downstream service"),
    "S006": ("HIGH", "CWE-489", "MCP07", "Debug routes with no loopback or session-token guard"),
    "S007": ("MEDIUM", "CWE-285", "MCP02", "tools/call handling with no tool-level scope check"),
    "S008": ("HIGH", "CWE-347", "MCP07", "Token claims read without verifying the signature"),
}


@dataclass
class Finding:
    rule: str
    severity: str
    where: str
    message: str
    cwe: str = ""
    owasp_mcp: str = ""
    status: str = "open"          # open | accepted
    reason: str = ""


def _mk(rule: str, where: str, detail: str = "", status: str = "open", reason: str = "") -> Finding:
    sev, cwe, mcp, msg = RULES[rule]
    return Finding(rule, sev, where, msg + (f": {detail}" if detail else ""), cwe, mcp, status, reason)


# ---- part 1: code rules -------------------------------------------------------------
def scan_file(path: Path) -> list[Finding]:
    src = path.read_text()
    tree, lines = ast.parse(src), src.splitlines()
    rel = path.relative_to(ROOT)
    out: list[Finding] = []

    def add(rule, node, detail=""):
        line = lines[node.lineno - 1] if node.lineno <= len(lines) else ""
        m = re.search(r"#\s*lab-accept:\s*(S\d{3})\s*(.*)", line)
        accepted = bool(m and m.group(1) == rule)
        out.append(_mk(rule, f"{rel}:{node.lineno}", detail, "accepted" if accepted else "open", m.group(2) if accepted else ""))

    names_used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    consts = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            kw = {k.arg: k.value for k in node.keywords}
            shell = kw.get("shell")
            if isinstance(shell, ast.Constant) and shell.value is True and node.args and not isinstance(node.args[0], ast.Constant):
                add("S001", node, "shell command built at run time")
            fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if fn == "decode_unverified":
                add("S008", node)
            cred = kw.get("credential")
            if cred is not None and any(isinstance(n, (ast.Name, ast.Attribute)) and getattr(n, "id", getattr(n, "attr", "")) == "bearer"
                                        for n in ast.walk(cred)):
                add("S005", node)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for t in node.targets:
                if isinstance(t, ast.Name) and CRED_NAME.search(t.id) and len(node.value.value) >= 8:
                    add("S003", node, t.id)
    for c in consts:
        if re.match(r"^http://(?!localhost|127\.0\.0\.1)", c.value):
            add("S002", c, c.value)
        if c.value == "0.0.0.0":
            add("S004", c)
    debug = [c for c in consts if c.value.startswith("/debug")]
    if debug and not ({"LOOPBACK", "inspector_token"} & names_used):
        add("S006", debug[0], debug[0].value)
    if any(c.value == "tools/call" for c in consts) and not any("scope" in n.lower() for n in names_used | {c.value for c in consts}):
        add("S007", next(c for c in consts if c.value == "tools/call"))
    return out


# ---- part 2: live inspection (what mcp-scan looks at) -----------------------------------
def inspect_tools(tools: list[dict]) -> list[Finding]:
    out: list[Finding] = []
    served = {t["name"] for t in tools}
    for t in tools:
        for why in scan_description(t["description"]):
            out.append(Finding("T001", "HIGH", f"tool:{t['name']}", f"description {why}", "", "MCP03"))
        if t["name"] in PINS and tool_hash(t["name"], t["description"], t["inputSchema"]) != PINS[t["name"]]:
            out.append(Finding("T002", "HIGH", f"tool:{t['name']}", "definition differs from the approved manifest (rug pull)", "", "MCP03"))
        if not t.get("annotations", {}).get("requiredScope"):
            out.append(Finding("T003", "MEDIUM", f"tool:{t['name']}", "no required-scope metadata, so no tool-level authorisation is declared", "CWE-285", "MCP02"))
    for name in PINS:
        if name not in served:
            out.append(Finding("T004", "INFO", f"tool:{name}", "approved tool is not being served (quarantined or removed)", "", "MCP03", "accepted", "withheld by the server"))
    return out


def lint_requirements(lines: list[str], lock: dict | None = None) -> list[Finding]:
    out: list[Finding] = []
    for line in lines:
        name, ver = parse(line)
        hint = closest_known(name)
        if hint:
            out.append(Finding("D001", "HIGH", f"requirements:{name}", f"looks like a typosquat of {hint!r}", "CWE-1357", "MCP04"))
        elif lock is not None and name not in lock:
            out.append(Finding("D001", "HIGH", f"requirements:{name}", "not in the lockfile", "CWE-1357", "MCP04"))
        if ver is None:
            out.append(Finding("D002", "MEDIUM", f"requirements:{name}", "version not pinned", "CWE-1357", "MCP04"))
        if lock is None:
            out.append(Finding("D003", "MEDIUM", f"requirements:{name}", "no hash pinning (no lockfile)", "CWE-1357", "MCP04"))
    return out


# ---- reports ---------------------------------------------------------------------------
def report(title: str, findings: list[Finding]) -> str:
    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    rows = sorted(findings, key=lambda f: (f.status != "open", order.get(f.severity, 3), f.rule, f.where))
    lines = [f"# {title}", ""]
    for f in rows:
        tag = f"[{f.severity}]" if f.status == "open" else f"[{f.severity}, accepted: {f.reason}]"
        lines.append(f"{f.rule} {tag:<42} {f.where:<44} {f.message}  ({f.cwe or '-'}, OWASP {f.owasp_mcp or '-'})")
    open_n = sum(1 for f in findings if f.status == "open")
    lines += ["", f"{open_n} open, {len(findings) - open_n} accepted, {len(findings)} total"]
    return "\n".join(lines) + "\n"


def run_scans() -> dict[str, tuple[str, list[Finding]]]:
    from lab.env import ALL, Env, consent_all
    from server.controls import Controls
    from server.registry import LOCK, REQUIREMENTS_TYPO, REQUIREMENTS_GOOD

    out = {}
    env = Env(None, poisoned=True)
    ins = scan_file(ROOT / "server/insecure_server.py")
    ins += inspect_tools(env.connect("scanner", ALL, consent_all).list_tools())
    ins += lint_requirements(REQUIREMENTS_TYPO)
    out["insecure"] = ("Static findings: INSECURE baseline (tool list scanned with the upstream description poisoned)", ins)

    env = Env(Controls.all_on(), poisoned=True)
    har = []
    for f in ("server/hardened_server.py", "server/common.py", "server/auth.py"):
        har += scan_file(ROOT / f)
    har += inspect_tools(env.connect("scanner", ALL, consent_all).list_tools())
    har += lint_requirements(REQUIREMENTS_GOOD, LOCK)
    out["hardened"] = ("Static findings: HARDENED server (same poisoned upstream, same scan)", har)
    return out


def main(argv: list[str]) -> int:
    scans = run_scans()
    for key, (title, findings) in scans.items():
        text = report(title, findings)
        print(text)
        if "--write" in argv:
            res = ROOT / "results"
            res.mkdir(exist_ok=True)
            (res / f"scan-{key}.txt").write_text(text)
            (res / f"scan-{key}.json").write_text(json.dumps([asdict(f) for f in findings], indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
