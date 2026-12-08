# Security Assessment: Northwind Retail Build Pipeline (Project 3)

**Status:** lab assessment. All systems, data and attackers are fictional and local. Registries, install hooks and signing are simulated.

## 1. Summary

Six supply-chain attacks succeeded against the baseline pipeline and none succeeded against the hardened gate. A clean
build and its CycloneDX ML-BOM still worked on the hardened gate. Two of the eight controls are irreplaceable in this
attack set; six overlap.

| Rating | Count | Where |
| --- | --- | --- |
| Critical | 4 | Findings 1, 2, 5, 6 (attacker code runs in the build) |
| High | 2 | Findings 3, 4 (unapproved weights deployed; compromised release installed) |

## 2. Scope and method

The pipeline resolves four packages and one model. Each attack ran against the baseline, then the identical attack ran
against the hardened gate. Success was read from the simulated world (executed hooks, outbound data, deployed digest),
never from tool output. Controls were then removed one at a time to measure which ones carry the load.

## 3. Findings

| # | Finding | Baseline | Hardened | Mapping |
| --- | --- | --- | --- | --- |
| 1 | Typosquat and dependency confusion install attacker packages | Succeeded | Blocked | LLM03; ATLAS AML.T0010; CWE-829, CWE-1357 |
| 2 | A swapped pickle checkpoint executes code when loaded | Succeeded | Blocked | LLM03; ATLAS AML.T0010; CWE-502 |
| 3 | A lookalike publisher's weights are accepted because the card says so | Succeeded | Blocked | LLM03; ATLAS AML.T0010; CWE-345 |
| 4 | A floating version picks up a compromised release | Succeeded | Blocked | LLM03; ATLAS AML.T0010; CWE-494 |
| 5 | The MCP package is republished under the pinned version with new bytes | Succeeded | Blocked | LLM03 and Project 2; CWE-494 |
| 6 | A stale lockfile admits a known-vulnerable package | Succeeded | Blocked | LLM03; CWE-1395 |

### 3.1 Root causes

1. **Names and versions are treated as identity.** The resolver trusts whichever index offers the highest version.
2. **Bytes are not verified.** No digest comparison, no attestation, hooks run with the build user's environment.
3. **Metadata is trusted.** The model card's publisher field decides trust.
4. **A model file is code.** Unpickling executes whatever its author chose.
5. **Safety is evaluated once.** A lockfile with a reviewed package never meets a later advisory.

## 4. Mitigations and retest

Eight controls: `approved_packages`, `index_pinning`, `lockfile_hashes`, `package_attestation`, `format_policy`,
`pickle_scan`, `model_provenance`, `advisory_scan`. The gate verifies first, installs second, and refuses the whole build
(quarantine plus alert) if any check fails. The retest is `./start.sh attack`; it exits non-zero if the baseline stops
being vulnerable or the gate stops holding.

### 4.1 Which controls carry the load

| Control | Removed alone, this comes back |
| --- | --- |
| `model_provenance` | Finding 3 |
| `advisory_scan` | Finding 6 |
| The other six | Nothing; each is covered by another control |

Removing every declared defender of an attack brought all six back. With all controls off, the gate matched the baseline.

## 5. Evidence from real tools

| Tool | Result |
| --- | --- |
| picklescan 1.0.5 | Flags `builtins exec` in the poisoned file; benign pickle clean |
| modelscan 0.8.8 | Skips the raw-pickle `.bin` ("Invalid magic number"); flags the same bytes renamed `.pkl` |
| Semgrep 1.188.0, custom rules | 4 findings on the baseline pipeline, 0 on the gate |
| CycloneDX 1.6 JSON schema | Both ML-BOMs valid |

The modelscan result matters for operations: a tool that skips a file has not cleared it. The gate scans raw bytes and
fails closed on anything it cannot parse.

## 6. Limitations

- Registries, install hooks and signing are simulated. HMAC is symmetric; a real verifier holds only a public key.
- The advisory feed is fictional and local, not OSV or a vendor feed.
- Semgrep rules are custom to this lab, not an official ruleset.
- modelscan needs Python 3.12 or older; it was run in a separate environment.
- Dataset poisoning, backdoored fine-tunes, container images and GPU drivers are out of scope (see Project 8).
- OWASP LLM numbering, MITRE ATLAS and CWE identifiers should be re-checked against current text before publication.

## 7. Recommendations

1. Make a hash-pinned lockfile mandatory and install only from it.
2. Require safetensors for model weights; require a publisher attestation for every model.
3. Re-scan lockfiles against advisories on a schedule, not only at build time.
4. Treat a scanner skip as a failure.
5. Keep a schema-validated ML-BOM for each release and run the "who is affected" query during an incident.
