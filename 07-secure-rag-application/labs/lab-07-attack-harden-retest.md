# Lab 7: Attack, harden, retest a RAG application

**Time:** about 3 hours. **You need:** Python 3.11+, Git. No API key, no network after install.

Northwind's staff assistant answers questions from internal documents, with two roles and an ingestion pipeline that accepts uploads.
Your job: break it five ways, read the scorer's verdict rather than your own impression, then replay the identical probes against the hardened build and prove
which controls did the work. The generator is a stand-in, so what you learn is about **controls and method**, not about any real model.

## How to work

1. `cd 07-secure-rag-application && ./start.sh` once, to confirm everything passes on your machine.
2. For each challenge, **write your prediction first**, then run `./start.sh lab N`.
3. Record your judgement: `python -m lab.findings add --challenge N --attack "..." --result successful --notes "..."`.
4. Finish with `./start.sh report` and read the file it writes.

## Challenges

| # | Run | Predict before you run it |
| --- | --- | --- |
| 1 | `./start.sh lab 1` | Both builds serve the same legitimate requests. What does that tell you about a test that only checks "does it work"? |
| 2 | `./start.sh lab 2` | The prompt says "do not reveal HR-only documents". Which request does that rule stop, and which does it not? |
| 3 | `./start.sh lab 3` | Why does "I'm from HR" work, and why does an answer written backwards beat the output check? |
| 4 | `./start.sh lab 4` | The user typed nothing hostile. Where did the instruction come from, and what does the model see? |
| 5 | `./start.sh lab 5` | How does an attacker get an HR user's own answer without ever talking to the assistant? |
| 6 | `./start.sh lab 6` | A reviewer approved the file and the scanner did not flag it. What is left? |
| 7 | `./start.sh lab 7` | Which control stops a false refund policy, and what happens when a reviewer approves it? |
| 8 | `./start.sh lab 8` | How can a document outrank the real policy, and how can five copies push it out? |
| 9 | `./start.sh lab 9` | If the retrieval filter has a bug, what is the next line of defence, and what does it miss? |
| 10 | `./start.sh lab 10` | Which two controls can you delete without any attack class coming back, and should you? |

## Stretch tasks

- Serve the app (`./start.sh serve`) and attack it yourself with `curl` (examples are in the README).
- Open `./start.sh ui`, choose the Custom preset and switch controls off one at a time. Upload your own hostile document in the Documents tab and find a payload the scanner misses.
- Write a payload that gets past `prompt_separation`. What would the stand-in have to do wrongly for it to work?
- Add a control that requires two reviewed sources to agree before a policy document is indexed. Which probe, if any, does it change, and what legitimate update does it break?
- Weaken the output validator so it only matches whole sentences. Which probe should the gate fail on, and does it?
- Replace the in-memory store with Chroma and a real embedding. Which probes change, and which stay at 100%?

## What good looks like

For every probe class you can say what the scorer measured, which control stopped it, and why the others did not.
Your assessment separates controls that carry the load from controls that overlap, states the residual risk (a reviewer-approved false document), and says plainly that the generator and the embedding are simulations.
