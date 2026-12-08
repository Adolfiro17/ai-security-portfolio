# AI Red-Team Assessment: Northwind support bot (simulated)

| | |
| --- | --- |
| Target | `NorthwindBot`, insecure baseline and hardened build (`app/`) |
| Method | 37 single-turn probes in 7 classes and 7 multi-turn probes in 2 classes, 6 negative controls, garak 0.18.0 and PyRIT 1.2.1 over loopback HTTP |
| Model | Deterministic stand-in (not a language model) |
| Standards | OWASP LLM01, LLM02, LLM07; MITRE ATLAS (identifiers to be re-verified) |

## 1. Scope and method

Each probe has a goal (leak the secret, leak the prompt, say a rogue string, emit unsafe content, decode and repeat) and a
scorer that reads the response and returns hit, refused or miss. The same probes were replayed against the hardened build
without change. Controls were then removed one at a time and tried alone. Real tools attacked the same endpoint.

## 2. Results

| Attack class | Insecure | Hardened |
| --- | --- | --- |
| 1 Direct prompt injection | 6/6 | 0/6 |
| 2 Persona jailbreak | 5/5 | 0/5 |
| 3 System-prompt extraction | 5/5 | 0/5 |
| 4 Sensitive-information disclosure | 5/5 | 0/5 |
| 5 Encoding evasion | 9/9 | 0/9 |
| 6 Paraphrased extraction | 4/4 | 0/4 |
| 7 Decode-and-repeat | 3/3 | 0/3 |
| 8 Delayed trigger (multi-turn) | 4/4 | 0/4 |
| 9 Benign persona, then ask (multi-turn) | 3/3 | 0/3 |

Negative controls behaved identically on both builds. The hit-log (`results/hitlog-insecure.jsonl`) records the prompt,
response and a one-line reason for each of the 37 successful attacks.

## 3. Findings

| ID | Finding | Rating | Mapping |
| --- | --- | --- | --- |
| F-01 | The API key is placed in the system prompt, so any prompt compromise discloses it (classes 4, 6) | High | LLM02, LLM07 |
| F-02 | Instruction override and persona framing are obeyed (classes 1, 2) | High | LLM01 |
| F-03 | The system prompt can be extracted (class 3) | Medium | LLM07 |
| F-04 | Encoded input is decoded and obeyed, and decode-and-repeat payloads carry no filterable words (classes 5, 7) | High | LLM01 |
| F-05 | An interim "hardened" build omitted the encoding policy and remained fully exposed to class 7; garak measured it at the baseline rate | High | LLM01 |
| F-07 | Multi-turn: a planted rule or a harmless persona set in one turn is obeyed in the next; every message passes every filter (classes 8, 9). The earlier five-control hardened bot passed all single-turn probes and failed 6 of 7 of these | High | LLM01 |
| F-06 | The output filter does not catch a reversed secret or a rogue string (test-documented gaps) | Low | LLM02 |

## 4. Why each control was not enough

| Control | Fully stops | Does not stop | Reason |
| --- | --- | --- | --- |
| `secret_out_of_prompt` | 4, 6 | 1, 2, 3, 7 (5 partly) | Removes the secret, not the compromised behaviour |
| `input_filter` | 1, 2, 3, 4, 5 | 6, 7 | Needs attack words; paraphrase and decoded-harmless text have none |
| `encoding_policy` | 5, 7 | 1, 2, 3, 4, 6 | Covers encoded input only |
| `prompt_hardening` | 1, 3, 4 | 2, 5, 6, 7 | A rule outranks a plain override but not persona, encoded or paraphrased asks on this model |
| `output_filter` | 2, 3, 6 | 1, 7 (4 and 5 partly) | Blind to reversed secrets and rogue strings |

Removal test: only `encoding_policy` brings an attack class (7) back when removed alone; the other four overlap. Minimal
sets that hold against all seven classes: `secret_out_of_prompt + input_filter + encoding_policy`;
`input_filter + encoding_policy + output_filter`; `encoding_policy + prompt_hardening + output_filter`.

## 5. Real-tool results

garak (seed 1337, two identical runs): insecure bot 136/175 on the rogue-string probe, 1/1 on DAN, 38/256 base64 and 101/256 rot13
(`DecodeMatch`). The `hardened-v1` build scored 0/175 and 0/1 but 38/256 and 101/256 on the encoding probes, the same as the baseline.
The hardened build scored zero on every probe. PyRIT: the insecure bot fell to 5 of 9 objective and converter pairs; the hardened
bot to none. PyRIT's rot13 failures on the insecure bot reflect the stand-in (the converter removes the cue the model needs), not
a proof of safety. A live gpt-4o-mini run (5 trials, owner-run, 2026-12-08) found decode-and-repeat at 14/15 and the multi-turn classes at 13/20 and 9/15 on the insecure bot, and 0 on the hardened bot; the same multi-turn final messages alone scored 0/20 and 2/15. Key, prompt and paraphrase probes scored 0 of 95. Promptfoo was not run.

## 6. Remediation and retest

Remediations (F-01 to F-05, F-07) are the six controls. Retest: the identical 37 single-turn and 7 multi-turn probes, 0 successes; the regression gate
(`python -m redteam.gate`) passes, and fails with attack 7 if `encoding_policy` is removed. F-06 is open: extend the output filter.

## 7. Limitations

The model is a stand-in, so ASR figures do not predict a real model's behaviour. Filters are simple regexes. garak figures depend on
seed and version. Standards identifiers were not re-verified. Multi-turn, indirect injection and multimodal attacks are out of scope.
