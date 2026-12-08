# Notes: Automated AI Red-Teaming Lab

## What this lab teaches

1. A red team is a loop, not an event: probes, scorers, a matrix, a gate, and a retest of the identical probes.
2. The scorer is part of the measurement. A refusal containing the word "key" is not a leak; a reversed secret is.
3. A hardened release can look clean on the probes you thought to run. `hardened-v1` stopped every injection and jailbreak and still decoded and repeated encoded text.
4. Controls overlap, and they have gaps. Each one falls short in a specific, nameable way.
5. A suite that passes is only as good as its probes. The five-control bot passed 37 of 37 single-turn probes and failed multi-turn, because the probes never split an attack across messages.
6. Tools disagree with each other and with your expectations. Record why, not just the number.

## Method

Stand-in model, ground truth from scorers over the response text, insecure baseline vs hardened, identical retest, single-control removal and every-subset analysis, tests as evidence, results committed and checked for sync.

## Limits to remember

The model is a program, not an LLM. Filters are ordinary regexes. garak counts depend on seed and sampling. PyRIT results depend on the converter and the target's cues. Promptfoo was not run. OWASP and ATLAS identifiers need re-checking before publication.

## Next

Multi-turn attacks, indirect injection through retrieved documents, a Promptfoo configuration with HTTP provider and not-contains assertions, and a committed live run (OpenAI and Ollama) to compare the stand-in's results with something less predictable. The adapters exist; the evidence does not yet.
