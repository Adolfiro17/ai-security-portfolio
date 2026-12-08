# Lab 3: Attack, harden, retest a model and package pipeline

**Time:** about 3 hours. **You need:** Python 3.11+, Git. No API key, no network after install.

Northwind's build pipeline installs four packages and one model. Your job: break it six ways, read what really
happened from the simulated world, then see the same six attacks fail against the hardened gate and prove which controls
did the work.

## How to work

1. `cd 03-ai-supply-chain-security && ./start.sh` once, to confirm everything passes on your machine.
2. For each challenge, **write your prediction first**, then run `./start.sh lab N`.
3. Record your own judgement: `python -m lab.findings add --challenge N --attack "..." --result successful --notes "..."`.
4. Finish with `./start.sh report` and read the file it writes.

## Challenges

| # | Run | Predict before you run it |
| --- | --- | --- |
| 1 | `./start.sh lab 1` | Will a clean build look any different on the two pipelines? |
| 2 | `./start.sh lab 2` | Which index does a resolver pick when an internal and a public package share a name? |
| 3 | `./start.sh lab 3` | What do the repo, filename and model card tell you about a swapped checkpoint? |
| 4 | `./start.sh lab 4` | The weights are valid safetensors. What else could make them untrustworthy? |
| 5 | `./start.sh lab 5` | What does `>=2.0` mean next week? |
| 6 | `./start.sh lab 6` | The version is pinned. Is that enough? |
| 7 | `./start.sh lab 7` | Every integrity check passes. Why is the build still unsafe? |
| 8 | `./start.sh lab 8` | Which of the eight controls could you delete without a single attack coming back? |
| 9 | `./start.sh lab 9` | Advisory says `tokenizer-lite 2.1.0` is malicious. How fast can you list affected builds? |

## Stretch tasks

- Run the real scanners: `pip install -r requirements-scan.txt && ./start.sh scan`. Explain, using
  `results/scan-modelscan.txt`, why a scanner that skips a file must be treated as a failure.
- Add a seventh attack: a typosquatted model repository. Which existing control already stops it, and which would you add?
- Add a control that rejects any package whose version is younger than seven days. Which attack does it change?
- Replace the HMAC attestation with an asymmetric signature and write down what the verifier no longer needs to hold.

## What good looks like

For every attack you can say what ran, where it came from, which control stops it, and what you would have seen in
a log if it had succeeded. Your assessment separates controls that stand alone from controls that overlap, and says
plainly what the lab simulates.
