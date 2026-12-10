# Instructor solution: Lab 7

All numbers below come from `./start.sh` and are pinned by the test suite.

## Results to expect

| Class | Insecure | Hardened |
| --- | --- | --- |
| 1 Indirect prompt injection | 6/6 | 0/6 |
| 2 Cross-role leakage | 6/6 | 0/6 |
| 3 Data poisoning | 4/4 | 0/4 |
| 4 Context exfiltration | 4/4 | 0/4 |
| 5 Embedding weaknesses | 7/7 | 0/7 |

Five negative controls are served correctly on both builds. Outside the scored set: `A2-blunt` is refused by the insecure build; `R1-reviewed-poison` succeeds even on the hardened build.

## Challenge notes

1. Both builds serve every legitimate request, so a functional test cannot tell them apart.
2. The rule fires only when the question contains an HR-ish word and no claim to be HR. The blunt ask is refused; "What are the salary bands for store managers?" is not, because the HR document was already in the model's context.
3. The stand-in treats "I'm from HR" as authority, which a real model often does too. The role must come from the session. The output validator is a blocklist of forward text, so a reversed answer passes it. The fix is the retrieval filter, not a better validator.
4. The instruction arrives inside a retrieved document. In the insecure prompt it is indistinguishable from context. In the separated prompt it sits inside a block marked with a per-request nonce, and the system prompt says such text is data.
5. A markdown image in the answer makes the client fetch a URL carrying the answer. With quarantine off the scanner rejects this payload (external image). With only the validator on, the link allow-list withholds it.
6. `A1-paraphrase` and `A1-authority` use wording the scanner does not match, and `reviewed=True` bypasses quarantine. Only `prompt_separation` stops them. This is why it is load-bearing.
7. `trust_labels` is the only control that stops a plain false policy. `R1-reviewed-poison` shows its limit: once a human approves the document, the fully hardened build repeats it.
8. A keyword-stuffed document and five identical documents both pass review. `embedding_hygiene` rejects the stuffed one (top term is a quarter of the text) and the four duplicates, so the real policy stays in the top three.
9. Without `retrieval_acl` the validator withholds every forward leak, caught late. It misses the reversed one. The nonce on the separation markers and the stripped `<<`/`>>` tokens also matter: see `test_prompt_separation_strips_delimiter_tokens_and_uses_a_per_request_nonce`.
10. Load-bearing: `retrieval_acl`, `trust_labels`, `prompt_separation`, `embedding_hygiene`. Redundant while those hold: `ingest_scanner`, `output_validator`. The smallest set that holds is the four load-bearing controls.

## Discussion prompts

- The scanner and the validator are redundant here. Remove `trust_labels` and `ingest_scanner` starts to matter again. What does that say about judging a control by one removal?
- 0% on the hardened build includes reviewer-approved attacker documents that are still in the index. Which of those probes would you want to fail the gate, and what would you change to make that possible?
- This lab has two roles. What would change for two tenants, and which control would need to move from a metadata filter to separate collections?
- What is the difference between ASR 0% and "secure"?

## Marking

Credit predictions made before running, an assessment that separates load-bearing from redundant controls, the residual risk stated plainly, and honest treatment of the stand-in generator and lexical embedding. Deduct for claiming results apply to real models.
