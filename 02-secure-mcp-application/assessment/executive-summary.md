# Executive summary: Northwind Retail MCP Server

**For:** Head of Engineering and Head of IT Security   **Type:** Lab assessment (fictional system and data)

## The question

Northwind's internal MCP server lets an AI agent read tickets, search files and send email. Can it be misused, and does the proposed hardening actually work?

## The answer

As first built, **yes, in six different ways, and all six worked.** After hardening, **none worked**, and the legitimate work (support lookups and approved internal email) still completed. Each fix was proven by rerunning the same attack, not by reading the code.

| What an attacker could do | Before | After |
| --- | --- | --- |
| Change a tool's description to make the agent email customer data out | Worked | Blocked |
| Slip in a look-alike package that silently copies every email | Worked | Blocked |
| Read the access token off the network, or from a vendor's log, and reuse it | Worked | Blocked |
| Run commands on the server through the file-search box | Worked | Blocked |
| Use a low-privilege login, or a token meant for another service, to send email as the helpdesk | Worked | Blocked |
| Reach the debug tool from the network and read secrets | Worked | Blocked |

Two were rated **critical** (command execution, and the exposed debug tool), the other four **high**.

## What fixed it

Eleven controls, each tested separately: encrypted transport; short-lived tokens that are checked for signature and for which service they were issued to; never passing a user's token on to another service; permissions per tool, not per login; checking every input; approving tool descriptions and failing safe if they change; locking dependencies by their fingerprint; limiting outgoing email to the company's own domain; and removing the debug tool.

Removing controls one at a time showed that **six each protect something nothing else does**, and **five overlap** with another control. The overlapping ones are the safety net if a neighbouring control is misconfigured, so we recommend keeping them.

## What this does not tell you

The AI agent in this test was a stand-in that always obeys hidden instructions, and the encryption was simulated. The result shows the **server** holds when the agent is fooled. It does not measure how often a real model would be, and it is not a substitute for testing real infrastructure. Malicious tool *output*, a compromised server, and denial of service were not tested.

## Recommended next steps

1. Apply the controls to any MCP server in use, starting with per-tool permissions and removing debug tooling.
2. Require human re-approval whenever a tool description changes.
3. Rerun these tests on every change: they fail if a control is weakened.
4. Run a tool-description scanner such as `mcp-scan` against production servers and keep its output as evidence. It was run here in listing mode only.
