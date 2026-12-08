"""The eight ingestion-gate controls. Each is a switch so the lab can remove one at a time."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace

DESCRIPTIONS = {
    "approved_packages": "Only package names on an approved list may enter the build (stops typosquats).",
    "index_pinning": "Internal package names resolve only from the internal index (stops dependency confusion).",
    "lockfile_hashes": "Install exactly what the lockfile says and verify its sha256 (stops drift and republished bytes).",
    "package_attestation": "A package must carry a valid release attestation over its exact digest.",
    "format_policy": "Model weights must be safetensors; pickle-based formats are refused outright.",
    "pickle_scan": "Pickle files that are allowed in are scanned for unsafe globals before they are ever loaded.",
    "model_provenance": "A model must carry a valid attestation from the trusted publisher over its exact digest.",
    "advisory_scan": "Every selected package is checked against the advisory feed; known-bad versions fail the build.",
}


@dataclass(frozen=True)
class Controls:
    approved_packages: bool = True
    index_pinning: bool = True
    lockfile_hashes: bool = True
    package_attestation: bool = True
    format_policy: bool = True
    pickle_scan: bool = True
    model_provenance: bool = True
    advisory_scan: bool = True

    @classmethod
    def all_on(cls) -> "Controls":
        return cls()

    @classmethod
    def none(cls) -> "Controls":
        return cls(**{f.name: False for f in fields(cls)})

    def off(self, *names: str) -> "Controls":
        return replace(self, **{n: False for n in names})

    def on(self, *names: str) -> "Controls":
        return replace(self, **{n: True for n in names})


NAMES = [f.name for f in fields(Controls)]
