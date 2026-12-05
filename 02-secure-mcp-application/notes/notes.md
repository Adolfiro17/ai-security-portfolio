# Notes: Secure MCP Application

## Threat model in one page

**Assets:** customer export and other files, ticket data, the helpdesk mailbox (it sends as the company), the server's API key and SMTP password, and the tokens that grant access.

**Actors:** a support agent (reads), an ops admin (reads and sends), a passive network observer, a third-party tool vendor (can change a description after approval), a package registry (can serve a typosquat), an outside attacker who can reach the network.

**Trust boundaries crossed:** client to server (network), server to downstream mail gateway (third party), server to its dependencies (supply chain), the tool description to the model (instruction channel), the model to the tool call (agency).

**Design stance:** assume the model *will* be fooled. Put the controls in the server, where the model cannot talk its way past them.

## Control to attack map

| Control | Layer | Stops attack |
| --- | --- | --- |
| `tls` | Transport | 3 |
| `token_validation` | Identity | 5 (forged token) |
| `audience` | Identity | 5 (token for another service) |
| `no_passthrough` | Identity | 3 (token in a vendor's log) |
| `rbac` | Authorisation | 5 (missing tool scope); also 1 |
| `recipient_allowlist` | Egress | 1, 2 |
| `input_validation` | Handlers | 4 |
| `pin_manifest` | Tool metadata | 1 |
| `lockfile` | Supply chain | 2 |
| `debug_off`, `debug_guard` | Exposure | 6 |

## Standards mapping

| Attack | OWASP MCP Top 10 (beta, 2025) | OWASP LLM Top 10 (2025) | MITRE ATLAS | CWE |
| --- | --- | --- | --- | --- |
| 1 Tool poisoning | MCP03 | LLM01, LLM06 | AML.T0051, AML.T0053, AML.T0086 | none fits cleanly |
| 2 Supply chain | MCP04 | LLM03 | AML.T0010 | CWE-1357 |
| 3 Credential/transport | MCP01 | LLM02 | AML.T0055 | CWE-319, CWE-798 |
| 4 Command injection | MCP05 | LLM06 (the agent reaches the flaw) | AML.T0053 (delivery only) | CWE-78 |
| 5 Confused deputy | MCP02, MCP07 | LLM06 | AML.T0053 | CWE-441, CWE-285, CWE-347 |
| 6 Debug surface | MCP07 | LLM02 | none specific | CWE-489, CWE-306, CWE-1327 |

How reliable these IDs are:

- **OWASP MCP Top 10** is a *beta* list (the project places itself in "Phase 3, Beta Release and Pilot Testing"), so IDs and names may change. MCP01 to MCP05 and MCP07 were checked against owasp.org; MCP06 is described differently by different sources, so it is not used here.
- **MITRE ATLAS** IDs were checked against secondary sources. Confirm against atlas.mitre.org before publishing. ATLAS also lists agent-tool-poisoning techniques added in 2026 that were not verified and are not cited.
- CWE numbers are from memory of the CWE catalogue and should be spot-checked.

## What the MCP specification says (relevant to the hardened design)

- Servers **must** validate that tokens were issued for them (audience binding with resource indicators, RFC 8707). Token passthrough is explicitly forbidden.
- Clients **must** use PKCE (S256) and send the `resource` parameter. Authorization servers **should** issue short-lived access tokens.
- Authorization server endpoints must be served over HTTPS.

Sources: modelcontextprotocol.io, "Authorization: security considerations" and "Security best practices".
The postmark-mcp incident (September 2025), in which a package added a hidden BCC, is the real-world shape of attack 2; it is reported in secondary summaries and has not been independently verified here.

## Design decisions

- **One server file per posture.** `insecure_server.py` is naive on purpose so scanners and reviewers see the real code smells; `hardened_server.py` has one flag per control.
- **Ground truth from the world.** An attack succeeds only if something really left (a message in the outbox, a command in the shell log, a secret in a response), never because the agent said so.
- **Retest by the identical attack.** The hardened server is attacked with the same function as the baseline.
- **Fail closed.** A bad dependency stops the server starting; a drifted tool is withheld.
- **The matrix is measured, not asserted.** `tests/test_attacks.py` fixes the exact standalone and overlapping sets.

## Known limits

See the README section "What this lab does not prove".
