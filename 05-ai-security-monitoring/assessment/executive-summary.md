# Executive summary: AI security monitoring (one page)

**What was built.** A detection pipeline for AI systems: logs from an AI agent, an MCP server, a retrieval assistant and a red-team lab are shipped into
one searchable store; eight detections run over it; one incident is walked from alert to communication. It runs offline on synthetic data.

**The result that matters.** Rules written as a first draft raised 188 alerts to catch 17 real attacks (11% of alerts were real) and still missed a
quarter of them. After tuning, the same rules raised 22 alerts, caught every attack and raised none on 15 look-alike decoys. The work was thirteen
specific tuning measures, and the lab proves each one matters by removing it and showing the score drop.

**What the tuning cannot do.** Six attacks written to slip under the tuned lines were not caught: slow injection attempts, slow scraping, data
leaving through an approved website, a wrong refund that is in plan and under the threshold, a slow cascade, and a secret split across messages. Each
rule has a documented blind spot. The perfect score is on scenarios the author wrote; it shows the machinery works, not that it will on real traffic.

**The incident.** A user read a restricted HR source for the first time and ten minutes later received an answer carrying data to an outside host. Two
rules fired on one identity. The playbook confirmed the alert, preserved tamper-evident evidence, revoked the identity and proved the revocation,
listed what was read and what left, and drafted a communication that says what is known, what is not and that privacy and legal decide notifiability.

**Decisions for a real deployment.** (1) Log approvals from the approval system, not from the agent. (2) Scope the red-team exclusion by network, not
identity. (3) Fit baselines on a reviewed window and refit on a schedule. (4) Treat the evidence bundle as sensitive as the logs.

**Next.** Capture from the live labs, an alert-triage assistant tested as an injection target, and a recorded demo.
