"""Write the lab's model files to artefacts/ so real scanners (picklescan, modelscan) can be pointed at them.

    python -m lab.make_artefacts

The poisoned checkpoint is harmless by construction: loading it only appends a marker string to a list.
"""
from __future__ import annotations

from pathlib import Path

from supply import modelfmt
from supply.world import Hub

OUT = Path(__file__).resolve().parent.parent / "artefacts"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    hub = Hub()
    files = {"legit-model.safetensors": hub.get("northwind-ai/ticket-classifier", "model.safetensors").data,
             "POISONED-pytorch_model.bin": modelfmt.poisoned_checkpoint(),
             "benign-checkpoint.pkl": modelfmt.benign_checkpoint()}
    for name, data in files.items():
        (OUT / name).write_bytes(data)
        print(f"wrote artefacts/{name} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
