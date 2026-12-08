"""The deliberately vulnerable build pipeline: the Project 3 baseline.

Every `# VULN:` marker is a decision that real pipelines make by default. The hardened gate calls back into the
functions in this file when a control is switched off, so one control can be removed at a time.
"""
from __future__ import annotations

import pickle
from dataclasses import dataclass, field

from supply import modelfmt
from supply.world import (TRUSTED_PUBLISHER, Hub, ModelRef, Package, Registry, World, vtuple)


@dataclass
class BuildResult:
    status: str                      # "built" | "refused"
    installed: list = field(default_factory=list)
    model: dict | None = None
    reasons: list = field(default_factory=list)


def parse_spec(spec: str) -> tuple[str, str | None, str | None]:
    for op in ("==", ">="):
        if op in spec:
            n, v = spec.split(op, 1)
            return n.strip(), op, v.strip()
    return spec.strip(), None, None


def satisfies(version: str, op: str | None, want: str | None) -> bool:
    if op is None:
        return True
    return vtuple(version) == vtuple(want) if op == "==" else vtuple(version) >= vtuple(want)


def resolve(registry: Registry, spec: str, indexes: tuple | None = None) -> Package | None:
    name, op, want = parse_spec(spec)
    # VULN: every index is searched and the highest version wins, so a public 99.0.0 beats the internal 2.4.0
    pool = [p for p in registry.candidates(name, indexes) if satisfies(p.version, op, want)]
    return max(pool, key=lambda p: vtuple(p.version)) if pool else None


def install(world: World, pkg: Package) -> dict:
    # VULN: no digest check, no signature check, and install-time hooks run with the build user's environment
    world.installed.append((pkg.name, pkg.version, pkg.digest))
    world.run_hook(pkg)
    return {"name": pkg.name, "version": pkg.version, "sha256": pkg.digest, "index": pkg.index}


def card_is_trusted(card: dict) -> bool:
    # VULN: trusts what the model card says about itself
    return card.get("publisher") == TRUSTED_PUBLISHER


def load_model(world: World, art) -> dict:
    if art.format == "pickle":
        # VULN: unpickling executes whatever the file's author put in it
        blob = pickle.loads(art.data)
        return {"tensors": sorted(blob.get("state_dict", {}))}
    return {"tensors": sorted(modelfmt.parse_safetensors(art.data))}


def build(world: World, registry: Registry, hub: Hub, requirements: list[str], model: ModelRef) -> BuildResult:
    res = BuildResult("built")
    for spec in requirements:
        pkg = resolve(registry, spec)
        if pkg is None:
            return BuildResult("refused", reasons=[f"{spec}: not found"])
        res.installed.append(install(world, pkg))
    art = hub.get(model.repo, model.file)
    if art is None or not card_is_trusted(art.card):
        return BuildResult("refused", res.installed, reasons=[f"{model.repo}: card not trusted"])
    info = load_model(world, art)
    res.model = {"repo": art.repo, "file": art.file, "sha256": art.digest, "format": art.format, **info,
                 "license": art.card.get("license"), "publisher": art.card.get("publisher")}
    return res
