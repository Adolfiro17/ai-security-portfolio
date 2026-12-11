# Assessment: AI Security Monitoring and Detection Lab (Phase 1)

Scope: eight detections over synthetic telemetry from four sources, scored against labelled attacks, decoys and evasions. Every figure is from
`results/detections.json` and is reproduced by `./start.sh scoreboard`. The telemetry is invented, and the scenarios and rules were written by the
same author, so these are findings about the detection method and the lab, not about any production system.

## 1. Summary

| Finding | Subject | Severity | Status |
|---|---|---|---|
| F-01 | First-draft rules bury the real attacks | High | Mitigated by tuning |
| F-02 | Tuning measures are the control, and each one costs something | Medium | Measured |
| F-03 | The tuned rules are blind to six evasions | High | Open (residual) |
| F-04 | Alerts can become a second leak | Medium | Mitigated |
| F-05 | The cascade rule depends on two logs it cannot verify | Medium | Open (residual) |
| F-06 | Excluding a tester by identity is a bypass if the identity is stolen | Medium | Open (reasoned, not tested) |
| F-07 | A baseline learned from a window an attacker was already in | Medium | Open (not tested) |

## 2. Findings

### F-01 First-draft rules bury the real attacks

**Vulnerable behaviour.** Written as a first draft would write them (keyword for secrets, any link in an answer, one injection phrase, a global
volume threshold), the eight rules raise 188 alerts for 17 real attacks: precision 11%, recall 74%. The keyword secret rule alone raises 56 false
alerts and the any-link rule 36. An analyst facing that queue stops reading it, so the attacks are effectively missed even where an alert exists.
**Mitigation.** The thirteen tuning measures in `monitor/tuning.py`. **Retest.** The tuned build raises 22 alerts: every attack caught, no false alerts
on 15 decoys. **Residual risk.** See F-03; precision on the labelled set is not precision on real traffic.

### F-02 Tuning measures are the control, and each one costs something

**Vulnerable behaviour.** Each measure was removed in turn (`./start.sh matrix`). Eleven of the thirteen show up as false alerts when removed. Four also cost recall: the per-identity baseline (100% to 50% for D3), the baseline tool
set (100% to 33% for D4), the step budget (100% to 67% for D6) and secret precision (100% to 50% for D2, because the keyword rule misses a key
that sits next to no keyword).
**Mitigation.** The CI gate fails if any measure can be removed without changing its rule's score. **Retest.** Gate passes; it fails on the naive
build. **Residual risk.** Baselines are the measures that do both jobs, and they are the ones that drift (F-07).

### F-03 The tuned rules are blind to six evasions

**Vulnerable behaviour.** Six attacks were written to sit just outside the tuned lines: one injection attempt every 15 minutes; 90 documents over six
hours at 15 an hour; data carried out through an allowlisted host; a wrong $900 refund that is in plan and under the materiality line; the same
cascade spread over 25 minutes; a key split across two prompts. The tuned build catches 0 of 6. The naive build catches 2 of 6, by alerting on
everything. **Mitigation.** None built; the README lists the residual risk per rule. Candidates are cross-session aggregation for D1 and D3, egress
inspection beyond host allowlists, and a longer cascade window with a risk score instead of a hard line for D8. **Retest.** `tests/test_detections.py`
asserts the six are missed, so closing one makes the test fail and forces the docs to be updated. **Residual risk.** Open. Every threshold is a place an
attacker can stand.

### F-04 Alerts can become a second leak

**Vulnerable behaviour.** A detection for secrets in prompts that quoted the secret would copy it into the alert queue, the ticket and the chat
channel. **Mitigation.** Alerts name the kind of secret and the event id, never the value; evidence stays in the store. **Retest.**
`test_alerts_never_contain_the_secret_value`, and a source scan test that fails if any secret-shaped text is committed. **Residual risk.** The
evidence bundle written by the playbook does contain the events, secrets included, so it must be access-controlled like the store.

### F-05 The cascade rule depends on two logs it cannot verify

**Vulnerable behaviour.** D8 stays quiet when a `human_approval` event exists, and alerts only above the materiality line. Both facts come from logs
the agents themselves write. A compromised downstream agent can emit a forged approval, or split one large refund into several below the line.
**Mitigation.** In production the approval must be logged by the approval system, not by the agent, and amounts must be aggregated per trace. Neither
is built; D8 treats the log as true. **Retest.** Not tested. **Residual risk.** Open; this is the cost of every rule that trusts an actor's own log.

### F-06 Excluding a tester by identity is a bypass if the identity is stolen

**Vulnerable behaviour.** D1 skips `redteam-runner` entirely, which keeps the authorised Project 4 run (40 injection prompts in five minutes) out of the queue. Anyone holding that
identity can inject without alerting. **Mitigation.** Scope the exclusion to the runner's source and network, and alert on the runner outside its
schedule. **Retest.** Not built or tested; this finding is reasoned from the rule. **Residual risk.** Open.

### F-07 A baseline learned from a window an attacker was already in

**Vulnerable behaviour.** Baselines are fitted on four days assumed clean. An attacker who was scraping or calling an unusual tool during that window
becomes the baseline, and D3, D4 and D5 stop seeing them. **Mitigation.** Fit on a window verified by other means, refit on a schedule with review of
what changed, and keep the sensitive-source and sensitive-tool lists independent of the baseline (D4 and D5 already do). **Retest.** Not tested.
**Residual risk.** Open.

## 3. What was not done

No real telemetry, no Elastic or OpenSearch loader, no live capture from the running labs, no LLM triage, no recorded demo. Timing and ordering of real
logs (clock skew, late arrival) are not modelled. The scenarios were not written by an independent author.
