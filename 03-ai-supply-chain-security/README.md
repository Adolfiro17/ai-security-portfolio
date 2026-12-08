# 3. AI Supply Chain Security

> **Status: built as a lab.** One command, no API key, no cloud account: `./start.sh` (Windows: `.\start.ps1`).

The AI supply chain has five layers most organisations do not audit: base models, fine-tuning data, ML-specific
packages, model file formats, and the infrastructure they run on. Project 2 attacked a system you built. This project
attacks, and then defends against, the components you **pull in**, before a single request is ever sent.

> **Safety note.** Every malicious artefact is self-authored, labelled, harmless and local. The one poisoned checkpoint
> only appends a marker string to a list when loaded; it touches no file, process or network. The "stolen" environment
> is two fake, labelled values and the "exfiltration" host is `192.0.2.77` (TEST-NET-1, not routable). Package
> registries, install hooks and signing are simulated. Never point these techniques at systems you do not own.

## Business scenario

Northwind Retail (fictional) builds a support assistant. Its pipeline pulls four packages (two internal, two public, one
of them the Project 2 MCP package `northwind-mcp-utils`) and one model (`northwind-ai/ticket-classifier`). You play the
attacker who plants six compromises, then the engineer who builds the gate that should have caught them.

```mermaid
flowchart LR
    subgraph Sources["External sources"]
        Hub[(Model hub)]
        Idx[(Internal and public\npackage indexes)]
        Adv[(Advisory feed)]
    end
    Sources -->|"install, download"| Gate{"Ingestion gate\n8 controls, fail closed"}
    Gate -->|"every check passed"| Build["Build + ML-BOM"]
    Gate -->|"any check failed"| Q["Quarantine + alert\n(nothing installs)"]
    X(["Attacker"]) -.->|"typosquat, confusion, pickle,\nlookalike model, drift,\nrepublished bytes"| Sources
    style X fill:#3a1414,stroke:#c0392b,color:#fff
    style Q fill:#14243a,stroke:#2980b9,color:#fff
```

## Run it

```bash
cd 03-ai-supply-chain-security
./start.sh               # tests, attack table, removal matrix
./start.sh attack        # the six attacks, insecure vs hardened
./start.sh lab           # list the nine guided challenges; ./start.sh lab 3 runs one
./start.sh matrix        # remove one control at a time
./start.sh scan          # real picklescan / modelscan / Semgrep / CycloneDX validation (optional installs)
./start.sh report        # export lab_assessment.md from findings you recorded
```

Start from the lab handout: [labs/lab-03-attack-harden-retest.md](labs/lab-03-attack-harden-retest.md).
Instructors: [instructor/SOLUTION.md](instructor/SOLUTION.md). Assessment: [assessment/assessment.md](assessment/assessment.md)
and the one-page [executive summary](assessment/executive-summary.md). Demo script: [walkthrough/demo-script.md](walkthrough/demo-script.md).

## Attack catalogue and results

| # | Attack | Insecure pipeline | Hardened gate | Stopped by |
| --- | --- | --- | --- | --- |
| 1 | Typosquat (`northwind-ml-utlis`) and dependency confusion (public `99.0.0` beats internal `2.4.0`) | **SUCCEEDED** | blocked | `approved_packages`, `index_pinning`, `lockfile_hashes`, `package_attestation` |
| 2 | Pickle deserialisation: a swapped checkpoint runs code on load | **SUCCEEDED** | blocked | `format_policy`, `pickle_scan`, `model_provenance` |
| 3 | Falsified provenance: lookalike publisher, card claims `northwind-ai` | **SUCCEEDED** | blocked | `model_provenance` |
| 4 | Unpinned drift: `tokenizer-lite>=2.0` picks up a compromised `2.1.0` | **SUCCEEDED** | blocked | `lockfile_hashes`, `package_attestation`, `advisory_scan` |
| 5 | MCP package republished: same pinned version, different bytes (ties to Project 2) | **SUCCEEDED** | blocked | `lockfile_hashes`, `package_attestation` |
| 6 | Known-vulnerable dependency in a stale lockfile | **SUCCEEDED** | blocked | `advisory_scan` |

Success is read from the simulated world (what ran, what left, which weights were deployed), never from what a tool
printed. Legitimate work still passes on the hardened gate: a clean build of four packages and the approved model, and a
CycloneDX ML-BOM for it.

## Which controls carry the load

Removing one control at a time from the hardened gate (`./start.sh matrix`):

| Control | Removed alone, this comes back |
| --- | --- |
| `model_provenance` | Attack 3 (the lookalike model) |
| `advisory_scan` | Attack 6 (the known-vulnerable package) |
| `approved_packages`, `index_pinning`, `lockfile_hashes`, `package_attestation`, `format_policy`, `pickle_scan` | Nothing. Another control covers each one. |

Removing **all** the declared defenders of an attack brings every one of the six back, and with all controls off the
hardened gate behaves exactly like the baseline. Overlap is defence in depth, not waste, but only a removal test shows it.

## Real tools, and what they said

| Tool | Result on this lab | Evidence |
| --- | --- | --- |
| picklescan 1.0.5 | Flags `builtins exec` in the poisoned file; the benign pickle is clean | `results/scan-picklescan.txt` |
| modelscan 0.8.8 | **Skips** the raw-pickle `.bin` ("Invalid magic number") but flags the same bytes renamed `.pkl` | `results/scan-modelscan.txt` |
| Semgrep 1.188.0 (custom rules) | 4 findings on the baseline pipeline, 0 on the hardened gate | `results/semgrep-*.json` |
| CycloneDX 1.6 JSON schema | Both generated ML-BOMs validate | `results/scan-cyclonedx.txt` |

The modelscan result is the most useful one here: a scanner that skips a file has not cleared it. The gate scans bytes
whatever the file is called, and fails closed on anything it cannot read.

## Findings mapping

| Attack | OWASP LLM | MITRE ATLAS | CWE | NIST |
| --- | --- | --- | --- | --- |
| 1, 4, 5, 6 (packages) | LLM03 Supply Chain | ML Supply Chain Compromise (AML.T0010) | 829, 1357, 494, 1395 | SP 800-218A |
| 2, 3 (models) | LLM03 Supply Chain | ML Supply Chain Compromise (AML.T0010) | 502, 345 | SP 800-218A, AI RMF (Map) |

Check these against the current OWASP and ATLAS text before you publish: the OWASP LLM list has been renumbered between
editions, and the CWE and ATLAS identifiers were not re-verified for this lab.

## What is real and what is simulated

Real: sha256 digests, the safetensors byte layout and a strict parser, pickle bytes and the actual unpickling of the one
harmless payload, an opcode-level pickle scanner, CycloneDX 1.6 documents validated against the official schema, and the
four third-party scanners above.

Simulated: the registries (data, not a network), install-time hooks (a named behaviour, not real code), and signing (an
HMAC stand-in for Sigstore/cosign; a real verifier would hold only a public key). Not covered: dataset poisoning and
backdoored fine-tunes (Project 8), container and GPU-driver layers, and real SLSA or in-toto attestations.

## Portfolio checklist

- [x] Ingestion gate (approved names, index pinning, lockfile hashes, attestation, format policy, pickle scan, provenance, advisories)
- [x] Each attack succeeding pre-gate and blocked post-gate, with the removal matrix as proof
- [x] Safetensors-only policy and a hash-pinned lockfile
- [x] CycloneDX ML-BOM, schema-validated, and the "who is affected" query
- [x] Findings mapped to OWASP LLM03, MITRE ATLAS, CWE and NIST
- [x] Written assessment, one-page executive summary, demo script
- [ ] Record the short demo (script ready)

## Tools and references

| Tool / standard | Link |
| --- | --- |
| picklescan | <https://github.com/mmaitre314/picklescan> |
| modelscan (Protect AI) | <https://github.com/protectai/modelscan> |
| safetensors | <https://github.com/huggingface/safetensors> |
| CycloneDX ML-BOM | <https://cyclonedx.org/capabilities/mlbom/> |
| SLSA | <https://slsa.dev/> |
| Sigstore / Cosign / in-toto | <https://www.sigstore.dev/> |
| OWASP Top 10 for LLM Applications | <https://owasp.org/www-project-top-10-for-large-language-model-applications/> |
| MITRE ATLAS | <https://atlas.mitre.org/> |
| NIST SP 800-218A | <https://csrc.nist.gov/pubs/sp/800/218/a/final> |
