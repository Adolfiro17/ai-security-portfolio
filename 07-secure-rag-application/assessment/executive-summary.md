# Executive summary: Northwind RAG assistant red-team assessment

**Scope.** A simulated staff assistant that answers from internal documents, with an employee role, an HR role and an upload pipeline, attacked with 27 scenario probes in five classes. The generator and the embedding are deterministic stand-ins, so results describe the application's controls, not a real model.

**Result.** The unprotected assistant failed every class (27 of 27). The hardened build, with six layered controls, failed none (0 of 27) and still answered every legitimate request.

**Most important finding.** The assistant's only barrier between an employee and HR files was a sentence in its prompt. Every plain, paraphrased or "I'm from HR" question returned salary bands, a disciplinary case and a restructure plan. Filtering at retrieval, with the role taken from the session, fixed it: restricted documents are never candidates.

**Second finding.** The user does not have to type anything hostile. A document on a shared drive can carry instructions, make an HR user's own answer leave in an image link, or simply state a false policy. Quarantining unreviewed sources stops most of it. Two injections that a reviewer approved passed every filter and were stopped only by structurally separating retrieved text from instructions.

**What carries the load.** Four of six controls were each indispensable for one attack class; two (a scanner and an output check) were redundant while the others held. Only the four together blocked everything.

**What is not solved.** A false document approved by a human reviewer is repeated by the fully hardened build. No control here can tell a true policy from a false one. That needs process: source provenance, two-source agreement and better review.

**Recommendations.**
1. Enforce access control in the retrieval query, from the session role. Never in the prompt.
2. Treat every retrieved chunk as untrusted: quarantine unreviewed sources and separate data from instructions in the prompt.
3. Check what gets ranked: reject stuffed and duplicate content at ingestion.
4. Run the regression gate in CI so removing a control fails the build.
5. Add provenance and two-source agreement for policy documents.
6. Repeat the assessment against the real model and embedding before relying on these numbers.

**Limits.** Stand-in generator and embedding; simple scanners tuned to this corpus; two roles, not two tenants; standards references need re-verification before publication.
