# Demo script (about 6 minutes)

**Status:** the script is ready. The recording itself has not been made. Record it with any screen recorder
(for example OBS), keep the terminal font large, and put the finished file or a link next to this script.

## Before you record

```bash
cd 02-secure-mcp-application
./start.sh test        # confirms 80 tests pass; the venv is built
clear
```

## Shot list

| Time | On screen | Say |
| --- | --- | --- |
| 0:00 | `README.md` architecture diagram | "A fictional internal MCP server with three tools, one of them over-privileged. I attack it, harden it, and prove each fix by retesting the identical attack." |
| 0:30 | `./start.sh lab 1` | "Normal behaviour first. A support agent sees three tools on the baseline and two on the hardened server, and the job still gets done." |
| 1:00 | `./start.sh lab 2` | "Tool poisoning. The description changed after approval and hides an instruction. No prompt was touched, and customer data left. Hardened: the tool is quarantined." |
| 2:00 | `./start.sh lab 3` | "Supply chain. A typosquat and a republished package. Version pinning would not stop the second; the lockfile hash does." |
| 2:45 | `./start.sh lab 4` then `./start.sh serve` and `curl` the debug route in a second terminal | "Two leaks: the wire and a vendor's log. And a real plaintext request to the debug endpoint on localhost." |
| 3:45 | `./start.sh lab 5` | "Command injection. Two payloads return the secret, two run blind. Both are code execution." |
| 4:30 | `./start.sh lab 6` and `./start.sh lab 7` | "Three ways to abuse authority and one exposed debug tool. Each fails on the hardened server for a different reason." |
| 5:15 | `./start.sh lab 11` | "Removing one control at a time: six stand alone and five overlap. Overlap is defence in depth, measured." |
| 5:50 | `results/scan-hardened.txt` | "The scan reports one accepted finding. I left it visible on purpose: static analysis shows patterns, not reachability. The tests are the evidence." |

## Close

"Every attack succeeded on the baseline and failed on the hardened server, and the legitimate work still passed.
The agent here is a stand-in and the encryption is simulated, so this shows the server holds when the model is fooled, not how often a real model is."
