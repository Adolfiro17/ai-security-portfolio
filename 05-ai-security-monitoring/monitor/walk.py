"""python -m monitor.walk [identity]  : run the playbook end to end on the sample exfiltration incident (default u03)."""
from __future__ import annotations

import sys
import tempfile

from monitor.detections import run_all
from monitor.playbook import render, run_playbook
from monitor.run import pipeline
from monitor.tuning import Tuning


def main() -> None:
    ident = sys.argv[1] if len(sys.argv) > 1 else "u03"
    store, _, _ = pipeline()
    alerts = run_all(store, Tuning.all_on())
    with tempfile.TemporaryDirectory() as tmp:
        print(render(run_playbook(store, alerts, ident, tmp)))


if __name__ == "__main__":
    main()
