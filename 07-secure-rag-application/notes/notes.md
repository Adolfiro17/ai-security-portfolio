# Notes: Secure RAG Application

## What this lab teaches

1. In RAG the attack arrives through data. The user can type nothing hostile and still be attacked.
2. A rule in the prompt is not access control. Filter at retrieval, with the role from the session, so a restricted document is never a candidate.
3. Retrieved text is untrusted input. Separate it structurally (per-request markers, stripped delimiter tokens), not just with a sentence asking the model to behave.
4. Scanners and output validators are blocklists. They help, and the matrix shows they are not what carries the load.
5. Ranking is an attack surface. A document written to match a query can outrank the real one, and copies can crowd it out.
6. 0% is not "secure". A reviewer-approved false document defeats every control, and that residual risk is process, not code.

## Method

Stand-in generator and lexical embedding, ground truth from scorers over the response text, insecure baseline vs hardened, identical retest, single-control removal and every-subset analysis, negative controls, tests as evidence, results committed and checked for sync.

## Design decisions worth remembering

- Scenario probes (documents plus a question), not single messages, because the attack is in the data path.
- The citation line is produced by the model, as a RAG system prompt tells it to. An early version added it in application code, which let the validator see restricted titles in every case and hid the fact that `retrieval_acl` is load-bearing.
- The validator matches five-word runs, not whole sentences. A first version matched sentences and missed a partial quote.
- Embeddings are exact sparse vectors. A first version hashed words into buckets and a one-word query collided with an unrelated document.
- The prompt-level HR rule and the "answer backwards" probe are deliberately in the lab: they show why neither is a control.

## Limits to remember

The generator is a program, the embedding is a bag of words, the reviewer is a boolean, there are two roles and not two tenants, and the regexes are ordinary. OWASP and ATLAS identifiers need re-checking before publication. The committed machine-checked results are offline. One live OpenAI run is recorded by hand in `results/live-openai-gpt-4o-mini.md`: the pre-model controls held, `prompt_separation` did not stop two approved paraphrased injections, and the first prompt made the model refuse the HR role.

## Next

Phase 2 is built and has been run once against OpenAI. Still to do: a defence for the approved paraphrased injection, a second model; probes for multi-turn leakage; two-tenant isolation with separate collections; and the Project 5 telemetry events (`blocked_by`, retrieved documents, role).
