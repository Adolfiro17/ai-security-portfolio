"""The hardened ingestion gate: verify everything first, then install, then load. Fail closed.

When a control is off the gate hands that decision back to supply.insecure_pipeline, which is what makes the
single-control removal matrix possible. With every control on those hand-backs are unreachable.
"""
from __future__ import annotations

from supply import insecure_pipeline as ins
from supply import modelfmt
from supply.controls import Controls
from supply.world import (ADVISORIES, APPROVED, LOCK, TRUSTED_REPOS, Hub, ModelRef, Registry, World,
                          advisories_for, verify)
from supply.insecure_pipeline import BuildResult


class Gate:
    def __init__(self, world: World, controls: Controls, registry: Registry, hub: Hub,
                 lock: dict | None = None, feed: list | None = None):
        self.w, self.c, self.registry, self.hub = world, controls, registry, hub
        self.lock = LOCK if lock is None else lock
        self.feed = ADVISORIES if feed is None else feed

    # -- packages -------------------------------------------------------------------------------------------
    def _select(self, spec: str):
        name, op, want = ins.parse_spec(spec)
        if self.c.lockfile_hashes:
            entry = self.lock.get(name)
            if entry is None:
                return None, f"{spec}: not in the lockfile"
            if not ins.satisfies(entry["version"], op, want):
                return None, f"{spec}: lockfile pins {entry['version']}"
            pkg = self.registry.get(name, entry["version"], entry["index"])
            if pkg is None:
                return None, f"{spec}: locked artefact missing"
            if pkg.digest != entry["sha256"]:
                return None, f"{spec}: sha256 {pkg.digest[:12]}... does not match the lockfile {entry['sha256'][:12]}..."
            return pkg, None
        indexes = ("internal",) if self.c.index_pinning and name.startswith("northwind-") else None
        pkg = ins.resolve(self.registry, spec, indexes)  # hand-back when lockfile_hashes is off
        return (pkg, None) if pkg else (None, f"{spec}: not found")

    def _check_package(self, pkg, reasons: list) -> None:
        if self.c.approved_packages and pkg.name not in APPROVED:
            reasons.append(f"{pkg.name}: not an approved package name")
        if self.c.package_attestation and not verify(pkg.subject(), pkg.attestation):
            reasons.append(f"{pkg.name}=={pkg.version}: no valid release attestation for this digest")
        if self.c.advisory_scan:
            for a in advisories_for(pkg.name, pkg.version, self.feed):
                reasons.append(f"{pkg.name}=={pkg.version}: {a['id']} ({a['severity']}) {a['summary']}")

    # -- models ---------------------------------------------------------------------------------------------
    def _check_model(self, art, reasons: list) -> None:
        if self.c.format_policy and art.format != "safetensors":
            reasons.append(f"{art.file}: {art.format} format refused (safetensors only)")
        if self.c.pickle_scan and art.format == "pickle":
            for f in modelfmt.scan_pickle(art.data):
                reasons.append(f"{art.file}: {f}")
        if self.c.model_provenance:
            if art.repo not in TRUSTED_REPOS:
                reasons.append(f"{art.repo}: not a trusted repository (the card's claim is not evidence)")
            if not verify(art.subject(), art.attestation):
                reasons.append(f"{art.repo}/{art.file}: no valid publisher attestation for this digest")
        elif not ins.card_is_trusted(art.card):  # hand-back
            reasons.append(f"{art.repo}: card not trusted")

    def build(self, requirements: list[str], model: ModelRef) -> BuildResult:
        reasons: list[str] = []
        chosen = []
        for spec in requirements:
            pkg, why = self._select(spec)
            if why:
                reasons.append(why)
                continue
            chosen.append(pkg)
            self._check_package(pkg, reasons)
        art = self.hub.get(model.repo, model.file)
        if art is None:
            reasons.append(f"{model.repo}/{model.file}: not found")
        else:
            self._check_model(art, reasons)
        if reasons:
            for r in reasons:
                self.w.quarantine.append(r)
            self.w.alerts.append(f"build refused: {len(reasons)} finding(s)")
            return BuildResult("refused", reasons=reasons)
        res = BuildResult("built")
        for pkg in chosen:
            res.installed.append(ins.install(self.w, pkg))  # only reached after every check passed
        info = ins.load_model(self.w, art)
        res.model = {"repo": art.repo, "file": art.file, "sha256": art.digest, "format": art.format, **info,
                     "license": art.card.get("license"), "publisher": art.card.get("publisher")}
        return res
