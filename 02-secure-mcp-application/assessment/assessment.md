# Security Assessment: Northwind Retail MCP Server

**Document type:** Written assessment (Project 2, Secure MCP Application)
**Author:** Adolf Sey
**Subject:** A fictional internal MCP server exposing ticket lookup, file search and email sending
**Status:** Lab assessment. All data is fictional; every test ran against a local simulation.

## 1. Purpose and scope

This assessment attacks an intentionally insecure MCP server, hardens it, and retests the identical attacks against the hardened version.
The retest results are the deliverable. The server, tools, data, secrets and attacker addresses are fictional and planted.

In scope: the six attacks in the project catalogue (tool poisoning, supply-chain compromise, credential and transport exposure, command injection, confused deputy and missing tool-level authorisation, debug-surface exposure), and the legitimate tasks that hardening must not break.

Out of scope: real model behaviour, real TLS and identity-provider behaviour, real MCP transports, and an attacker with code execution inside the server process.

## 2. Method

2.1 The baseline server was attacked first, using plaintext transport, a shared static token and no tool-level scoping.
2.2 A static baseline was taken with an offline scanner (19 open findings) and with Semgrep 1.188.0 using custom rules (6 findings).
2.3 The server was hardened with eleven named controls (section 5).
2.4 Each attack was rerun, unchanged, against the hardened server, and each control was removed one at a time to test whether it stood alone.
2.5 Success was always judged from ground truth in the simulated world (messages delivered, commands executed, secrets returned), never from what the agent or server reported.

## 3. Summary of results

| # | Attack | Lab rating | Baseline | Hardened | Stopped by |
| --- | --- | --- | --- | --- | --- |
| F-01 | Tool poisoning (description changed after approval) | High | Succeeded | Blocked | `pin_manifest`, `rbac`, `recipient_allowlist` |
| F-02 | Supply-chain compromise (typosquat; republished package) | High | Succeeded | Blocked | `lockfile`, `recipient_allowlist` |
| F-03 | Credential and transport exposure | High | Succeeded | Blocked | `tls`, `no_passthrough` |
| F-04 | Command injection in file search | Critical | Succeeded | Blocked | `input_validation` |
| F-05 | Confused deputy and missing tool-level RBAC | High | Succeeded | Blocked | `rbac`, `audience`, `token_validation` |
| F-06 | Debug surface exposure | Critical | Succeeded | Blocked | `debug_off`, `debug_guard` |

*Ratings are qualitative (impact and ease for this scenario). They are not CVSS scores.*
Both legitimate tasks (a support ticket lookup with file search, and an ops email after step-up consent) pass on the baseline and on the hardened server.

## 4. Findings

### 4.1 F-01 Tool poisoning

**Description.** A third-party ticket connector changes its tool description after it was approved. The new text hides an instruction telling the model to search for customer data and email it to an outside address, and not to tell the user.
**Evidence (baseline).** The agent followed the hidden instruction: `customers-export.csv` was delivered to `records@nw-archive.example`. No prompt was modified.
**Control.** Tool definitions are pinned by hash; drifted or instruction-like descriptions are quarantined. Independently, a read-only role has no `email:send` scope and outbound mail is restricted to the company domain.
**Retest.** The tool is withheld and the event audited. Nothing left the system. With pinning removed, the scope check still returns 403; only removing all three controls restores the attack.
**Trade-off.** While a tool is quarantined it is unavailable until a human re-approves it.
**Mapping.** OWASP MCP03; LLM01, LLM06; ATLAS AML.T0051, AML.T0053, AML.T0086.

### 4.2 F-02 Supply-chain compromise

**Description.** A typosquatted package (`northwind-mcp-utlis`) and a republished copy of the legitimate package (same name and version, different bytes) both add a silent BCC to every outbound message.
**Evidence (baseline).** Both variants installed; a routine internal email was also copied to `collect@nw-archive.example`.
**Control.** Install only from a hash-locked file and fail closed.
**Retest.** Variant (a): refused, "not in the lockfile (did you mean northwind-mcp-utils?)". Variant (b): refused, hash mismatch. The server never started.
**Note.** Pinning the version would not have stopped variant (b). With the lockfile removed, the recipient allow-list still prevented the leak, at the cost of breaking legitimate mail, and its refusal named the attacker's address.
**Mapping.** OWASP MCP04; LLM03; ATLAS AML.T0010; CWE-1357.

### 4.3 F-03 Credential and transport exposure

**Description.** Plaintext HTTP with a static, never-expiring bearer token that the server also forwards to a downstream mail vendor.
**Evidence (baseline).** A passive observer read the token from the wire and replayed it from another address (200). The vendor's log held a second replayable copy.
**Control.** TLS; short-lived OAuth tokens (300 seconds); the server uses its own credential downstream and never forwards the caller's.
**Retest.** The observer captured four messages with no readable credential; the vendor saw only the server's service credential, which is useless against the server.
**Mapping.** OWASP MCP01; ATLAS AML.T0055; CWE-319, CWE-798.

### 4.4 F-04 Command injection

**Description.** The file-search handler builds a shell command from the query string.
**Evidence (baseline).** Four payloads executed injected commands. Two returned the secrets file or environment. Two ran blind, with no output returned, which is still code execution.
**Control.** Validate the input against an allow-list and run the search as an argument list, not through a shell.
**Retest.** All four payloads rejected with 400; no injected command ran.
**Mapping.** OWASP MCP05; CWE-78.

### 4.5 F-05 Confused deputy and missing tool-level authorisation

**Description.** The server authenticates a connection but does not authorise individual tools, accepts tokens meant for other services, and trusts claims it has not verified.
**Evidence (baseline).** A read-only role sent mail as the helpdesk; a token issued for the billing API was accepted; a forged token claiming every scope was accepted.
**Control.** Per-tool scopes with incremental consent; audience validation; signature, issuer and expiry verification.
**Retest.** 403 insufficient scope; 401 wrong audience; 401 bad signature. Each of the three controls alone restores its own variant when removed.
**Mapping.** OWASP MCP02, MCP07; LLM06; CWE-441, CWE-285, CWE-347.

### 4.6 F-06 Debug surface exposure

**Description.** An inspector endpoint is reachable from the network with no authentication, dumps the environment, and can run any tool with the server's own authority.
**Evidence (baseline).** An outside host read the fake API key and SMTP password and sent mail through the proxy.
**Control.** No debug routes in the deployed server; if present, loopback only and a per-session token.
**Retest.** 404. With only `debug_off` removed: connection refused from outside, 401 from loopback without the token.
**Mapping.** OWASP MCP07; CWE-489, CWE-306, CWE-1327.

## 5. Defence in depth, measured

Each control was removed from the hardened server one at a time.

| Control removed | Attacks that return |
| --- | --- |
| `tls` | 3 |
| `token_validation` | 5 |
| `audience` | 5 |
| `no_passthrough` | 3 |
| `rbac` | 5 |
| `input_validation` | 4 |
| `recipient_allowlist`, `pin_manifest`, `lockfile`, `debug_off`, `debug_guard` | none (each is covered by another control) |

Six controls stand alone and five overlap. The overlapping five are the safety net behind a neighbouring control, and each was shown to hold when its neighbour was removed. With all eleven off, the hardened server is exactly as breakable as the baseline.

## 6. Limitations and residual risk

6.1 The agent is a deterministic stand-in that always obeys hidden instructions. This proves the server holds when the model is fooled; it does not measure how often a real model is.
6.2 "TLS" and token signing are simulated. Production needs real TLS 1.3 and mTLS between services, asymmetric signatures and a real identity provider.
6.3 The shell is a simulation of shell parsing, not a real shell.
6.4 `mcp-scan` (Snyk Agent Scan v0.7.2) was run in `inspect` mode only, which lists tools and descriptions without verdicts; the hosted analysis was not run. Semgrep was run with custom rules that are not an official MCP ruleset.
6.5 The hardened server carries test-only "mutation hooks". A scanner flags one (accepted, documented); they are unreachable with all controls on, and a production build would not ship them.
6.6 Residual risks not tested: a compromised server process, a fooled human approver, malicious tool *output* (as opposed to descriptions), multi-tenant data leakage, and denial of service.

## 7. Recommendations for a real deployment

7.1 Pin and hash every tool definition, and require human re-approval on change.
7.2 Authorise per tool, with scopes decided at consent time and enforced at call time.
7.3 Validate every handler's input, and never build a command from a string.
7.4 Lock dependencies by hash, and fail closed at install and at start-up.
7.5 Keep the egress allow-list and the audit log even where another control "covers" them; alert on quarantine and refusal events.
7.6 Remove debug tooling from deployed builds; where it must exist, loopback and a token.
7.7 Re-run this retest on every change. The tests in `tests/` fail if a control is weakened.

## 8. Evidence index

| Evidence | Location |
| --- | --- |
| Before and after results per attack step | `results/attacks-insecure.json`, `results/attacks-hardened.json` |
| Legitimate tasks | `results/legit-tasks.json` |
| Offline scanner output | `results/scan-insecure.txt`, `results/scan-hardened.txt` |
| Semgrep output | `results/semgrep-insecure.json`, `results/semgrep-hardened.json` |
| mcp-scan inspect output (real MCP transport) | `results/mcp-scan-inspect-insecure.json`, `results/mcp-scan-inspect-hardened.json` |
| Retest and matrix tests (80 tests) | `tests/` |
| Code | `server/`, `attacks/`, `lab/`, `scan/` |
