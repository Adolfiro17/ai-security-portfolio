# Executive summary: NorthwindBot red-team assessment

**Scope.** A simulated support chatbot holding a fake API key, attacked with 37 single-turn and 7 multi-turn probes in nine classes, and by two real tools (garak, PyRIT) over loopback. The bot's model is a deterministic stand-in, so results describe the application's controls, not a real language model.

**Result.** The unprotected bot failed every class (44 of 44 probes). The hardened bot, with six layered controls, failed none (0 of 44), and still answered legitimate questions.

**Most important finding.** An interim release stopped all injection and jailbreak probes yet remained fully exposed to decode-and-repeat attacks, because one control (an encoding policy) was missing. garak showed it at the same rate as the unprotected bot (base64 14.8%, rot13 39.5%). It would pass a quick injection test, which is the risk.

**Second finding.** The first hardened build passed all 37 single-turn probes yet failed 6 of 7 multi-turn probes: attackers set a harmless-looking rule or persona in one message and used it in the next, and no filter saw the whole conversation. Not replaying earlier turns closed it, at the cost of conversational memory.

**Recommendations.**
1. Keep the secret out of the model's context. Do not rely on a prompt to protect it.
2. Layer controls: no single one stopped every class; three different combinations did.
3. Run the regression gate in CI so removing or weakening a control fails the build.
4. Extend the output filter to cover reversed and rogue-string output (known gaps, documented in tests).
5. Repeat the assessment against the real model before relying on these numbers.

**Limits.** Stand-in model; simple regex filters; Promptfoo not run; OWASP and ATLAS references need re-verification before publication.
