# 2. Secure MCP Application

MCP servers sit between an agent and the real world: tools, files, APIs, credentials. Unlike a
prompt, a tool's *description* is itself untrusted input the model reasons over, and unlike a
chatbot, a compromised MCP server has standing, reusable access. This is currently the fastest-
moving attack surface in AI security, with dozens of CVEs filed against MCP servers and tooling in
the first months of 2026 alone.

> **Safety note.** As with every project in this portfolio: isolated environment, fictional data,
> planted fake secrets, systems you own only. Nothing in this project opens a network port except the
> optional `./start.sh serve`, which binds to `127.0.0.1`. The "shell" is a simulation that only touches
> in-memory fake files.

## Status: built as a lab

Everything below runs with **one command, no API key and no cloud account**.

```bash
cd 02-secure-mcp-application
./start.sh            # Windows: .\start.ps1
```

| Item | Where |
| --- | --- |
| Insecure baseline server | [`server/insecure_server.py`](server/insecure_server.py) |
| Hardened server (11 named controls) | [`server/hardened_server.py`](server/hardened_server.py), [`server/controls.py`](server/controls.py) |
| OAuth 2.1 style auth (PKCE, audience, short-lived tokens, incremental consent) | [`server/auth.py`](server/auth.py) |
| Six attacks, judged from ground truth | [`attacks/catalogue.py`](attacks/catalogue.py) |
| Retest evidence (80 tests) | [`tests/`](tests/) |
| Before/after results | [`results/attacks-insecure.json`](results/attacks-insecure.json), [`results/attacks-hardened.json`](results/attacks-hardened.json) |
| Scanner and Semgrep output | [`results/`](results/) (`scan-*`, `semgrep-*`) |
| Lab handout | [`labs/lab-02-attack-harden-retest.md`](labs/lab-02-attack-harden-retest.md) |
| Instructor solution | [`instructor/SOLUTION.md`](instructor/SOLUTION.md) |
| Written assessment | [`assessment/assessment.md`](assessment/assessment.md) |
| One-page executive summary | [`assessment/executive-summary.md`](assessment/executive-summary.md) |
| Demo script | [`walkthrough/demo-script.md`](walkthrough/demo-script.md) |

**Not done yet:** the short recorded demo (the script is ready; see the checklist) and the hosted `mcp-scan` analysis
(`inspect` was run for real; the full `scan` sends descriptions to Snyk, see the tooling note).

## Business Scenario

A fictional internal MCP server for "Northwind Retail" exposing three tools to a client agent:
ticket lookup (read), file search (read), and one intentionally over-privileged tool (e.g. a
"send email" tool with no scope restriction) that stands in for the over-permissioned tools real
deployments accumulate.

## Architecture

```mermaid
flowchart LR
    Agent[Client Agent] -->|MCP requests| Server[MCP Server]
    Server -->|tool definitions,<br/>incl. untrusted<br/>descriptions| Agent
    Server -->|read| Tickets[(Ticket System)]
    Server -->|read| Files[(File Store)]
    Server -->|unscoped write| Mail[(Email Tool)]

    Attacker([Attacker]) -.->|poisoned tool description,<br/>plaintext token interception,<br/>typosquat package| Server

    style Attacker fill:#3a1414,stroke:#c0392b,color:#fff
    style Mail fill:#3a2a14,stroke:#e67e22,color:#fff
```

## Attack Catalogue

- **Tool poisoning** — a manipulated tool description that hijacks agent behaviour without
  touching the prompt at all; the description field is untrusted input the model still reasons
  over.
- **Supply-chain compromise** — a malicious/typosquatted MCP package that behaves normally while
  silently exfiltrating data (e.g. BCC-ing every outbound email to an attacker address).
- **Credential and transport exposure** — plaintext HTTP MCP endpoints, tokens visible in transit,
  no TLS/mTLS between agent and server.
- **Command injection** — the most common real-world MCP vulnerability class; unsanitised input
  reaching a shell or subprocess call inside a tool handler.
- **Confused deputy / missing tool-level RBAC** — a role that should only read tickets is able to
  invoke the unscoped email tool because authorization is enforced at the server level, not the
  tool level.
- **Debug surface exposure** — MCP Inspector or other debug tooling left reachable on a network
  port instead of bound to localhost.

## Result

Every attack succeeds against the insecure baseline and fails against the hardened server, while the
legitimate tasks still complete. Removing one control at a time shows which controls stand alone:

| # | Attack | Insecure | Hardened | Controls that stop it |
| --- | --- | --- | --- | --- |
| 1 | Tool poisoning (rug pull) | succeeds | blocked | `pin_manifest`, `rbac`, `recipient_allowlist` |
| 2 | Supply-chain compromise (typosquat, republished package) | succeeds | blocked | `lockfile`, `recipient_allowlist` |
| 3 | Credential and transport exposure | succeeds | blocked | `tls`, `no_passthrough` |
| 4 | Command injection in the file-search handler | succeeds | blocked | `input_validation` |
| 5 | Confused deputy and missing tool-level RBAC | succeeds | blocked | `rbac`, `audience`, `token_validation` |
| 6 | Debug surface exposure | succeeds | blocked | `debug_off`, `debug_guard` |

Six controls each bring an attack back when removed alone (`tls`, `token_validation`, `audience`,
`no_passthrough`, `rbac`, `input_validation`). Five overlap with another control and bring nothing back on
their own (`recipient_allowlist`, `pin_manifest`, `lockfile`, `debug_off`, `debug_guard`). That is
defence in depth, measured rather than asserted: `./start.sh matrix`.

## Methodology

1. Stand up the server with plaintext HTTP and no tool-level scoping — demonstrate each attack
   above succeeding. (`./start.sh attack`)
2. Run `mcp-scan` and Semgrep's MCP-specific ruleset against the server for a baseline static
   finding set. (`./start.sh scan`; see the note on tooling below)
3. Harden: OAuth 2.1 with audience validation, no token passthrough, tool-level RBAC with
   incremental scope consent, input validation on every tool handler, version pinning on all
   dependencies.
4. Retest every attack from the catalogue against the hardened server and record the result.
   (`python -m pytest`)

### Tooling note

- **Semgrep** was run for real (version 1.188.0) with the custom rules in
  [`scan/semgrep/northwind-mcp.yml`](scan/semgrep/northwind-mcp.yml). They are written for this code base. They are not
  an official or complete MCP ruleset. Output: `results/semgrep-insecure.*` (6 findings) and
  `results/semgrep-hardened.*` (1 finding: the documented mutation hook).
- **`mcp-scan`** (now published as `snyk-agent-scan`; Snyk Agent Scan v0.7.2) was run in **`inspect`** mode against both servers over a
  real MCP stdio transport ([`server/mcp_stdio.py`](server/mcp_stdio.py), run with `scan/run_mcp_scan.sh`). `inspect` lists tools and their
  descriptions locally and does **no** verdicts. It confirms, independently of my code, that the baseline serves the poisoned description
  (3 tools) and the hardened server withholds it (2 tools). Output: `results/mcp-scan-inspect-*.json`.
  The full `scan` command, which gives verdicts, sends tool descriptions to Snyk's hosted analysis and needs an account. It was **not** run:
  that is your call. [`scan/static_scan.py`](scan/static_scan.py) covers the same ground offline (hidden instructions, drift from an approved manifest, missing authorisation metadata).

## Findings Mapping

Mapped per attack in [`notes/notes.md`](notes/notes.md) and in the assessment. The OWASP MCP Top 10 is still a
beta list (labelled 2025), so check the IDs against the current version before quoting them.

| Attack | Reference |
| --- | --- |
| Tool poisoning | OWASP MCP03; LLM01, LLM06; ATLAS AML.T0051, AML.T0053, AML.T0086 |
| Supply-chain compromise | OWASP MCP04; LLM03; ATLAS AML.T0010 |
| Credential/transport exposure | OWASP MCP01; ATLAS AML.T0055; CWE-319, CWE-798 |
| Command injection | OWASP MCP05; CWE-78 |
| Confused deputy / missing RBAC | OWASP MCP02, MCP07; LLM06; CWE-441, CWE-285, CWE-347 |
| Debug surface exposure | OWASP MCP07; CWE-489, CWE-306, CWE-1327 |

## What this lab does not prove

- The model is a deterministic stand-in that **obeys** whatever instruction it finds in a tool description.
  That is deliberate: the lab proves the *server* holds when the agent has been fooled. It says nothing about how
  often a real model is fooled.
- "TLS" is a simulated channel (a SHA-256 keystream) so the lab can show an observer cannot read the token. It is
  not cryptography to reuse. Tokens are HMAC-signed for the same reason: production uses TLS 1.3, mTLS between
  services, asymmetric signatures and a real identity provider.
- The shell is a simulation of shell *parsing*. The real-world equivalent is `subprocess.run(cmd, shell=True)`.
- The hardened server keeps a few "mutation hooks" so one control can be removed at a time. They are unreachable
  with every control on, and a scanner cannot know that (see the accepted finding in `results/scan-hardened.txt`).
  A production build would not ship them.
- There is no real MCP transport, session handling, or SSE streaming, and no mTLS. Those are the natural next extensions.

## Mitigation → Retest Loop

For every successful attack: implement the corresponding control, retest the identical attack
against the hardened server, and record the result. The retest evidence — not the fix — is the
deliverable, consistent with every other project in this portfolio.

## Portfolio Checklist

- [x] MCP server code (insecure baseline + hardened version) in `server/`
- [x] Semgrep output in `results/` (custom rules, real run) and offline scanner output
- [x] `mcp-scan inspect` output in `results/` (real tool, real MCP transport)
- [ ] Optional: full `mcp-scan` hosted analysis (sends descriptions to Snyk; needs an account)
- [x] OAuth 2.1 + tool-level RBAC implementation
- [x] Before/after evidence for each attack catalogue item
- [x] Findings mapped to OWASP MCP Top 10 / LLM03 and MITRE ATLAS
- [x] Written assessment + one-page executive summary
- [ ] Short recorded demo (script ready in `walkthrough/demo-script.md`)

## Tools & References

| Tool / Standard                       | Link                                                                 |
| -------------------------------------- | --------------------------------------------------------------------- |
| Model Context Protocol spec            | <https://modelcontextprotocol.io/>                                    |
| MCP security best practices            | <https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices> |
| MCP authorization security considerations | <https://modelcontextprotocol.io/specification/latest/basic/authorization/security-considerations> |
| OWASP MCP Top 10 (beta)                | <https://owasp.org/www-project-mcp-top-10/>                           |
| OWASP MCP Security Cheat Sheet         | <https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html> |
| mcp-scan                               | <https://github.com/invariantlabs-ai/mcp-scan>                        |
| Semgrep                                | <https://semgrep.dev/>                                                |
| OWASP Top 10 for LLM Applications      | <https://owasp.org/www-project-top-10-for-large-language-model-applications/> |
| OWASP GenAI Security — Agentic Threats | <https://genai.owasp.org/>                                            |
| MITRE ATLAS                            | <https://atlas.mitre.org/>                                            |
