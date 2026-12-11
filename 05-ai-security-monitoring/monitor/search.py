"""Search the store from the terminal.   python -m monitor.search --identity u03 --kind retrieval
                                         python -m monitor.search --sql "select identity, count(*) from events group by 1 order by 2 desc limit 5" """
from __future__ import annotations

import argparse

from monitor.events import clock
from monitor.run import pipeline


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", default=""); ap.add_argument("--identity", default=""); ap.add_argument("--kind", default="")
    ap.add_argument("--source", default=""); ap.add_argument("--sql", default=""); ap.add_argument("--limit", type=int, default=20)
    a = ap.parse_args()
    store, _, _ = pipeline()
    if a.sql:
        for row in store.sql(a.sql):
            print(row)
        return
    for e in store.search(a.text, a.identity, a.kind, a.source, a.limit):
        print(f"{e.id:>5} {clock(e.ts)}  {e.source:<8}{e.kind:<15}{e.identity:<15}{str(e.data)[:90]}")


if __name__ == "__main__":
    main()
