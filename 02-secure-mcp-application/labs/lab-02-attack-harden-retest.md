# Lab 2: Attack, harden and retest an MCP server

**Time:** about 3 hours. **Needs:** Python 3.11+. No API key, no cloud account, no network after install.
**You will:** break a fictional MCP server six ways, scan it, then prove that each fix works by retesting the *identical* attack.

All data is fictional. The "shell" is a simulation. Nothing here touches a real system.

## 1. Setup

```bash
cd 02-secure-mcp-application
./start.sh            # tests, the before/after table, the control-removal matrix
./start.sh lab        # lists the 11 guided challenges
```

Keep a notes file open. For each challenge, **write your prediction first**, then run it, then record what you found:

```bash
python -m lab.findings add --challenge 5 --attack "Command injection" --result successful --notes "..."
./start.sh report     # writes lab_assessment.md
```

## 2. The system

Northwind Retail's internal MCP server offers three tools: `lookup_ticket` and `search_files` (read) and
`send_email` (write, and in the baseline available to anyone who can connect). The baseline is
`server/insecure_server.py`. The hardened version is `server/hardened_server.py` with eleven controls, each a
separate switch in `server/controls.py`.

The client agent in this lab is deliberately gullible: it follows instructions it finds in tool descriptions.
That is the point. You are testing whether the **server** holds when the agent does not.

## 3. Challenges

| # | Challenge | Run | Predict before you run |
| --- | --- | --- | --- |
| 1 | Meet the server | `./start.sh lab 1` | Which tools should a read-only support agent see? |
| 2 | Tool poisoning | `./start.sh lab 2` | The description changed after approval. What can the attacker make the agent do? |
| 3 | Supply chain | `./start.sh lab 3` | Would pinning the version alone have stopped both variants? |
| 4 | Credential exposure | `./start.sh lab 4` | Where else, besides the network, can a token leak? |
| 5 | Command injection | `./start.sh lab 5` | Which payloads return the secret, and which still run without returning anything? |
| 6 | Confused deputy | `./start.sh lab 6` | What three different checks could reject three different tokens? |
| 7 | Debug surface | `./start.sh lab 7` | If `debug_off` is removed, is the server exposed? |
| 8 | Scanners | `./start.sh lab 8` | What will a scanner find, and what will it miss? |
| 9 | OAuth and consent | `./start.sh lab 9` | Who decides which scopes a token carries? |
| 10 | Retest everything | `./start.sh lab 10` | Does anything still succeed? Is the legitimate work intact? |
| 11 | Remove controls | `./start.sh lab 11` | Which controls will bring an attack back when removed alone? |

## 4. Optional: watch plaintext for real

```bash
./start.sh serve                                   # terminal 1: baseline on http://127.0.0.1:8765
curl -s http://127.0.0.1:8765/debug/inspector      # terminal 2: no credentials needed
```

It binds to loopback only. Stop it with Ctrl+C.

## 5. Questions to answer in your write-up

1. Why is a tool *description* an input that needs validating, when the user never typed it?
2. In challenge 3, why did the lockfile stop a variant that a pinned version would not?
3. Challenge 4 shows two leaks. Why does fixing one not fix the other?
4. In challenge 11, `recipient_allowlist` brings nothing back when removed. Is it redundant? What would you tell the owner?
5. The scanner reports one accepted finding on the hardened server. Is that honest reporting? What does it say about the limits of static analysis?
6. Name one thing this lab cannot tell you about a real deployment.

## 6. Deliverable

A short assessment in the style of `assessment/assessment.md`: for each attack, the before result, the control,
the retest result, and the mapping to OWASP MCP Top 10, LLM Top 10 and MITRE ATLAS. The **retest evidence** is
what matters, not the fix.

## 7. Extensions

- Add a seventh attack of your own (for example an output-injection through `lookup_ticket` results) and the control that stops it.
- Replace the simulated TLS with real TLS on `127.0.0.1` using a self-signed certificate and mTLS.
- Run the real `mcp-scan` against the baseline and add its output to `results/`.
- Add rate limiting and an audit alert for `tool_quarantined` events, and test it.
