# Notes: Project 5 Phase 1

- Built in this order: schema, generator with labels, shipper, store, detections, scorer, tuning matrix, playbook, gate, UI. The labels came before the rules, so the rules could be wrong in a measurable way.
- Decoys are what make tuning measurable. Without them every rule scores 100% precision.
- The scenario set has three kinds: attacks (17), decoys (15), evasions (6). The evasions were written after the tuned rules and say what they miss.
- D8 decoys deliberately contain an upstream anomaly, so D6 and D4 firing on them is expected corroboration (the `tolerate` field), not noise. If that were counted, D6 would look worse than it is.
- Secret-shaped strings are built at run time. `data/` is gitignored. A test scans the repository for secret-shaped text, because GitHub push protection would otherwise block the push.
- Phase 2 ideas, in order: live capture from Projects 7 and 4, OpenSearch loader, triage assistant tested as an injection target (log text is attacker-controlled), demo recording.
