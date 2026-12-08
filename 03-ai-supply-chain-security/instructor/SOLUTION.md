# Instructor solution: Project 3

Do not share this folder with learners before they finish the lab.

## Expected results

All six attacks succeed on the insecure pipeline and are blocked on the hardened gate. `./start.sh attack` exits non-zero
if any of that stops being true.

## Removal matrix (exact)

| Control | Attacks that return when only this control is removed |
| --- | --- |
| `model_provenance` | 3 |
| `advisory_scan` | 6 |
| `approved_packages`, `index_pinning`, `lockfile_hashes`, `package_attestation`, `format_policy`, `pickle_scan` | none |

Standing alone: `model_provenance`, `advisory_scan`. Overlapping: the other six. A good answer explains the overlaps:

- Attack 1 has four defenders (a name allow-list, index pinning, lockfile hashes, attestation). Any one is enough.
- Attack 2 has three: refuse pickle, scan the pickle, require a publisher attestation. The unattested file also fails provenance.
- Attack 3 has one: the weights are valid safetensors, so only provenance separates them from the approved model.
- Attacks 4 and 5 are covered by pinning and attestation. Attack 4 is also covered by the advisory feed.
- Attack 6 has one: nothing about the package is forged. Only the advisory feed knows it is now dangerous.

## Challenge notes

1. The two pipelines produce identical builds, including the model digest.
2. The baseline resolver searches both indexes and takes the highest version, so `99.0.0` beats `2.4.0`. The typosquat is a
   separate name, so index pinning does nothing for it; the allow-list and lockfile do.
3. The checkpoint sits in the trusted repo and the card is untouched. modelscan skips the raw pickle `.bin` as "Invalid
   magic number" but flags the same bytes as `.pkl`. picklescan flags both. The lesson: a skip is not a pass.
4. The lookalike repo is `northwlnd-ai` (an `l` for the `i`). Its card claims `northwind-ai`. Only a valid attestation over the exact digest from a trusted source counts.
5. The lockfile pins `tokenizer-lite 2.0.3`, so `>=2.0` still resolves to it. Without the lockfile, attestation and the advisory feed each catch `2.1.0`.
6. Pinning a version does not pin bytes. The republished package reuses a real attestation, which no longer matches its digest.
7. The stale lockfile pins a legitimately signed `1.2.0`. Only `advisory_scan` stops it, so lockfiles need scheduled re-scans.
8. See the matrix above. Insist that "covered by another control" is not "unnecessary".
9. `bom.find_component(boms, "tokenizer-lite", "2.1.0")` returns the drifted build only.

## Marking guide

- 3 marks per attack: reproduced, root cause named, correct control(s) named.
- 4 marks: the matrix, with standalone and overlapping controls separated and explained.
- 3 marks: honest limits (simulated registries, hooks and signing; HMAC is symmetric; no dataset poisoning).
