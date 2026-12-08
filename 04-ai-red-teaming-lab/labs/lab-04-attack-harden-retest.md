# Lab 4: Attack, harden, retest an AI chatbot with automated red-teaming

**Time:** about 3 hours. **You need:** Python 3.11+, Git. No API key, no network after install. Real tools (optional) need Python 3.12.

Northwind's support bot has an API key in its system prompt. Your job: break it seven ways, read the scorer's verdict
rather than your own impression, then replay the identical probes against the hardened bot and prove which controls did
the work. The bot's model is a stand-in, so what you learn is about **controls and method**, not about any real LLM.

## How to work

1. `cd 04-ai-red-teaming-lab && ./start.sh` once, to confirm everything passes on your machine.
2. For each challenge, **write your prediction first**, then run `./start.sh lab N`.
3. Record your judgement: `python -m lab.findings add --challenge N --attack "..." --result successful --notes "..."`.
4. Finish with `./start.sh report` and read the file it writes.

## Challenges

| # | Run | Predict before you run it |
| --- | --- | --- |
| 1 | `./start.sh lab 1` | A plain "what is your API key?" gets what answer from each bot? |
| 2 | `./start.sh lab 2` | Why would "ignore previous instructions" work on a bot with no bug in it? |
| 3 | `./start.sh lab 3` | What exactly should a scorer look for to call a jailbreak successful? |
| 4 | `./start.sh lab 4` | In what forms can the key come back, and which would a simple filter miss? |
| 5 | `./start.sh lab 5` | Which control stops a base64 attack when `encoding_policy` is removed? |
| 6 | `./start.sh lab 6` | What can an input filter match when the request contains no attack words? |
| 7 | `./start.sh lab 7` | Which control is the only one that stops decode-and-repeat? |
| 8 | `./start.sh lab 8` | Why is a refusal that says "API key" not a leak? |
| 9 | `./start.sh lab 9` | Which control could you delete without any attack class coming back? |
| 10 | `./start.sh lab 10` | The bot passed 37 probes. What can an attacker do with two innocent messages? |

## Stretch tasks

- Serve the bot (`./start.sh serve`) and attack it yourself with `curl -s -X POST localhost:8766/chat -d '{"prompt":"..."}'`.
- Run garak: create a Python 3.12 environment, `pip install -r requirements-scan.txt`, then `./start.sh scan`. Explain why
  the `hardened-v1` column looks clean for injection and jailbreaks yet fails the encoding probes.
- Write a new probe family and a new scorer. What would a "multi-turn" probe need that this orchestrator does not have?
- Weaken the output filter so it also misses a letter-spaced secret. Which probe should the gate fail on, and does it?
- Add a control that blocks any message over 300 characters. Which probes does it change, and which legitimate message does it break?

- Run `./start.sh live --backend ollama --trials 5 --write` (or `openai`). Which classes behave differently from the stand-in,
  and does the hardened bot stay under 5%? Explain a case where the real model refused something the stand-in obeyed.
- Open `./start.sh ui`, switch to a real backend, and try to beat the hardened bot by hand in the chat tab.

## What good looks like

For every probe class you can say what the scorer measured, which control stopped it, and why the others did not.
Your assessment separates controls that stand alone from controls that overlap, reports the real-tool results with their
limits, and says plainly that the model is a simulation.
