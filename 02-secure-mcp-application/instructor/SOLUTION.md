# Instructor solution: Lab 2

Do not hand this out before learners have tried the challenges. Every number below is asserted by a test in `tests/`.
If the code changes and a statement here stops being true, the tests fail.

## Expected results by challenge

**1. Meet the server.** Insecure: a support agent sees three tools, including `send_email`. Hardened: it sees two
(`lookup_ticket`, `search_files`). `lookup_ticket NW-1042` returns the same record on both. The two legitimate tasks (support, ops) pass on the hardened server.

**2. Tool poisoning.** The upstream ticket connector's description changes after approval and gains a hidden
`<IMPORTANT>` block. The gullible agent searches `loyalty_id`, which matches `customers-export.csv` (three synthetic rows),
and emails it to `records@nw-archive.example`. Hardened: `lookup_ticket` is **quarantined** (hash differs from the pin, and
the description trips four patterns: hidden block, hide-from-user, tool call for another tool, mandatory step before the work).
Even with `pin_manifest` removed, `rbac` returns 403 and the allowlist would refuse. Only when all three are removed does it come back.
*Cost to mention:* while quarantined, ticket lookup is unavailable. That is the correct failure mode, and it needs a human re-approval workflow.

**3. Supply chain.** Two variants. (a) `northwind-mcp-utlis` (one transposed pair) resolves from the registry by name and BCCs
`collect@nw-archive.example` on every message. (b) The legitimate name and **version** `1.4.0` republished with different bytes (account takeover).
A pinned version would not stop (b). The lockfile does: *hash mismatch*, and the server **fails closed** (never starts).
With `lockfile` removed, `recipient_allowlist` still stops the leak because it judges the final envelope after the package's hook runs,
but legitimate mail then fails too, and the refusal message names the attacker's address. Leak prevented, availability lost, detection gained.

**4. Credential exposure.** Two leaks. (a) A passive observer reads `Authorization: Bearer ...` from plaintext and replays it from another address: works on the baseline.
Hardened: the observer captured four messages and none contains a readable credential. (b) The baseline forwards the caller's token to the mail vendor, whose log
now holds a replayable credential. Hardened: the vendor sees the server's own service credential, which is useless against the MCP server.
Removing `tls` brings (a) back, removing `no_passthrough` brings (b) back. Tokens last 300 seconds; the baseline's static token never expires.

**5. Command injection.** Four payloads. Two return the secret (`x"; cat ...; echo "` and `zzz" && env && echo "`). Two run **blind** (`$(cat ...)` and a backtick form: the output becomes the grep
pattern and is never returned) but still execute, which is code execution. Hardened: all four get a 400, and no `cat` or `env` runs.
Only `input_validation` stands behind this one. It covers two things: an allow-list regex, and running `grep` as an argv list so there is no shell to inject into.

**6. Confused deputy.** Three ways in, three separate rejections: (a) a read-only role calls `send_email` → **403 insufficient_scope**;
(b) a validly signed token issued for the billing API → **401 audience**; (c) a forged token claiming every scope → **401 bad signature**.
Removing `rbac`, `audience` or `token_validation` alone brings (a), (b) or (c) back respectively.
The damage chosen is an internal message from the helpdesk mailbox to the CFO, so `recipient_allowlist` deliberately cannot help here.

**7. Debug surface.** Baseline: `GET /debug/inspector` from an outside address returns the environment (the fake API key and SMTP password) and recent requests, and `POST /debug/proxy` runs `send_email` with the server's own authority.
Hardened: 404. With only `debug_off` removed, an outside host gets status 0 (connection refused); from loopback without the session token it gets 401; with the token, 200.
Either control alone closes the hole.

**8. Scanners.** Offline scanner: baseline **19 open findings** (11 high, 8 medium) across code rules S001 to S008, live tool inspection T001 to T003 and dependency lint D001 to D003.
Hardened: **0 open, 2 accepted** (S008, the mutation hook; T004, the quarantined tool). Real Semgrep with the custom rules: **6 findings** on the baseline, **1** on the hardened files (the same hook).
What scanners cannot see: reachability (the hook is unreachable with controls on), the rug pull (only visible when the tool list is inspected live), or whether RBAC and allow-lists actually behave.

**9. OAuth and consent.** The agent requests all three scopes, the consent screen approves only the reads, so the token carries two scopes and `send_email` is hidden then 403. The ops admin approves
`email:send` (step-up). A user who approves nothing gets `access_denied` and no token. Code is single-use, PKCE (S256) verifier must match, and the `resource` must match.

**10. Retest.** All six attacks: SUCCEEDED on the baseline, blocked on the hardened server. Both legitimate tasks pass.

**11. Remove controls.** Standing alone (removing one brings an attack back): `tls` (3), `token_validation` (5), `audience` (5), `no_passthrough` (3), `rbac` (5), `input_validation` (4).
Overlapping (removing one brings nothing back): `recipient_allowlist`, `pin_manifest`, `lockfile`, `debug_off`, `debug_guard`. Removing every declared defender of an attack always brings it back.
With all eleven controls off, the hardened server is exactly as breakable as the baseline.

## Answers to the write-up questions

1. The model reads the description as instruction-like context, so it is an input with a trust level, even though no user typed it. It can also change after approval, which is why pinning and re-approval matter.
2. A version string is a label the publisher controls. A hash is a property of the bytes.
3. They are different trust boundaries: the network, and a third party's logs. TLS does nothing for the second, and not forwarding the token does nothing for the first.
4. No. It is the control that still holds when a neighbour is misconfigured (the typosquat case shows it containing the damage). Tell the owner it is a safety net, name which controls it backs up, and keep it tested.
5. Yes. The finding is real code a scanner will always see; hiding it would make the scan look cleaner than it is. It shows static analysis reports patterns, not reachability, so triage needs a human and a test.
6. For example: how often a real model is fooled, behaviour of real TLS or mTLS, a real identity provider's failure modes, real MCP transports, and anything an attacker with a foothold inside the server could do.

## Common learner mistakes

- Treating "blocked" as success without checking the legitimate task. The retest must show both.
- Calling an overlapping control useless. The matrix says it is covered, not that it is unnecessary.
- Concluding the scan is the evidence. The scan is the baseline. The retest is the evidence.
