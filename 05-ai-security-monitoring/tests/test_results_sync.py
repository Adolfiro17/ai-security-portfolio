import json
from pathlib import Path

from monitor.run import build

R = Path(__file__).resolve().parent.parent / "results"


def test_committed_results_match_the_code():
    assert json.loads((R / "detections.json").read_text()) == json.loads(json.dumps(build(7), sort_keys=True)), "run: ./start.sh scoreboard --write"
