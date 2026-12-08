"""CycloneDX ML-BOM for a finished build, and the query that makes it useful.

The BOM is validated against the official CycloneDX 1.6 JSON schema by scan/validate_bom.py when
cyclonedx-python-lib[validation] is installed (see requirements-scan.txt).
"""
from __future__ import annotations

import json
import uuid

from supply.insecure_pipeline import BuildResult


def build_bom(name: str, result: BuildResult) -> dict:
    comps = []
    for p in result.installed:
        comps.append({"type": "library", "bom-ref": f"pkg:{p['name']}@{p['version']}", "name": p["name"],
                      "version": p["version"], "purl": f"pkg:pypi/{p['name']}@{p['version']}",
                      "hashes": [{"alg": "SHA-256", "content": p["sha256"]}]})
    m = result.model
    if m:
        comps.append({"type": "machine-learning-model", "bom-ref": f"model:{m['repo']}", "name": m["repo"],
                      "version": m["file"], "supplier": {"name": m["publisher"]},
                      "licenses": [{"license": {"name": m["license"]}}],
                      "hashes": [{"alg": "SHA-256", "content": m["sha256"]}],
                      "modelCard": {"modelParameters": {"task": "text-classification",
                                                        "architectureFamily": "linear-classifier-head"},
                                    "properties": [{"name": "weights-format", "value": m["format"]}]}})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "northwind/" + name)),
            "metadata": {"component": {"type": "application", "name": name, "version": "1.0.0"}},
            "components": comps}


def find_component(boms: dict[str, dict], name: str, version: str | None = None) -> list[str]:
    """Which builds contain this component? The question an ML-BOM exists to answer in minutes."""
    hit = []
    for build, bom in boms.items():
        for c in bom.get("components", []):
            if c["name"] == name and (version is None or c["version"] == version):
                hit.append(build)
                break
    return hit


def dumps(bom: dict) -> str:
    return json.dumps(bom, indent=2) + "\n"
