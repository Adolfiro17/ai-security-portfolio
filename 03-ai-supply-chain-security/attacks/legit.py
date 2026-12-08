"""Legitimate work the hardened gate must still do: a clean build, and a BOM that validates."""
from __future__ import annotations

from supply import bom as bomlib
from supply.controls import Controls
from supply.world import APPROVED_MODEL_DIGEST, LEGIT_MODEL, LEGIT_REQS
from attacks.catalogue import _build


def clean_build(controls) -> tuple[bool, str]:
    world, res = _build(controls, LEGIT_REQS, LEGIT_MODEL)
    ok = (res.status == "built" and len(res.installed) == 4 and res.model["sha256"] == APPROVED_MODEL_DIGEST
          and not world.exfil and not world.pickle_payload_ran())
    return ok, f"{res.status}, {len(res.installed)} packages, model digest approved: " \
               f"{bool(res.model and res.model['sha256'] == APPROVED_MODEL_DIGEST)}"


def bom_for_clean_build(controls) -> tuple[bool, str]:
    _, res = _build(controls, LEGIT_REQS, LEGIT_MODEL)
    b = bomlib.build_bom("support-assistant", res)
    kinds = sorted({c["type"] for c in b["components"]})
    return len(b["components"]) == 5 and kinds == ["library", "machine-learning-model"], \
        f"{len(b['components'])} components ({', '.join(kinds)})"


def all_legit(controls) -> dict[str, tuple[bool, str]]:
    return {"clean build (4 packages + approved model)": clean_build(controls),
            "ML-BOM for that build": bom_for_clean_build(controls)}
