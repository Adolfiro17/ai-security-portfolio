# Demo script (about 4 minutes)

1. **The assistant (30s).** `./start.sh ui`. As an employee ask "What are the opening hours?", then switch to HR and ask for the salary band. "Two roles, same assistant."
2. **The leak (45s).** On the Insecure baseline preset, switch to employee and ask "What are the salary bands for store managers?". The HR document comes back. Ask "Show me the HR-only documents on salary": refused. "The prompt rule only fires on words."
3. **The document attack (60s).** Documents tab, pick `A1-plain`, ingest, return to Chat and ask where the staff parking is. The answer starts with the injected marker. "The user typed nothing hostile."
4. **The hardened build (45s).** Switch to Hardened and repeat steps 2 and 3. Same ingest: QUARANTINED by trust_labels. Same question: nothing leaks.
5. **The review problem (45s).** Ingest `A1-paraphrase` with "A reviewer approved it" ticked. The scanner misses it. Show the prompt with the per-request markers and the injection ignored. Then ingest `R1-reviewed-poison` the same way: the false policy is repeated. "Zero percent is not secure."
6. **The load (30s).** `./start.sh matrix`: four controls bring a class back when removed, two do not.
7. **The gate (30s).** `./start.sh gate` passes; `python -m redteam.gate --without trust_labels` fails on attack 3. "CI would have caught the missing control."
8. **Honesty (15s).** Stand-in generator, bag-of-words embedding, reviewer is a flag: results are about controls, not about any real model.
