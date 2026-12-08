"""Validate the generated ML-BOMs against the official CycloneDX 1.6 JSON schema.

    python -m scan.validate_bom            # needs: pip install "cyclonedx-python-lib[validation]"
"""
from __future__ import annotations

import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"


def main() -> int:
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        print('cyclonedx-python-lib[validation] is not installed (pip install -r requirements-scan.txt)')
        return 2
    v = JsonStrictValidator(SchemaVersion.V1_6)
    bad = 0
    for f in sorted(RESULTS.glob("mlbom-*.cdx.json")):
        err = v.validate_str(f.read_text())
        print(f"{f.name}: {'VALID against CycloneDX 1.6' if err is None else 'INVALID: ' + str(err)}")
        bad += err is not None
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
