# Executive summary: Northwind Retail build pipeline

**Scope.** The pipeline that assembles the support assistant: four packages (two internal, two public) and one model. All systems, data and attackers are fictional and local.

**Finding.** Six supply-chain attacks succeeded against the current pipeline. Each ran attacker-chosen code or deployed unapproved model weights without any alert: a mistyped package name, a public package outranking an internal one, a code-carrying model checkpoint, a lookalike model publisher, a floating version that picked up a compromised release, and a package republished under the same version with different content. A seventh risk, a signed but vulnerable package, passed every integrity check.

**Fix.** An ingestion gate verifies every package and model before anything installs, and refuses the whole build if any check fails. The same six attacks were rerun and all were blocked, while a clean build and its software bill of materials still worked.

**What to rely on.** Two controls were irreplaceable in testing: a signed-provenance check on models and a scheduled advisory scan on packages. The other six overlap, which gives depth but would not have been visible without removing them one at a time.

**Decisions needed.**
1. Adopt the gate in the real build and make a hash-pinned lockfile mandatory.
2. Set a policy: model weights must be safetensors; exceptions need sign-off.
3. Schedule advisory re-scans of every lockfile and keep a validated ML-BOM per release.

**Limits.** This is a simulation. Registries, install hooks and signatures are modelled, not real; dataset poisoning and container layers are out of scope. Findings should be re-validated on the real pipeline.
