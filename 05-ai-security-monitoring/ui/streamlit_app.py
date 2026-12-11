"""Project 5 workbench: scoreboard, search, alerts, the tuning matrix and the incident playbook. Offline; no key needed."""
import tempfile

import pandas as pd
import streamlit as st

from lab.mutations import matrix
from monitor.detections import CATALOG, run_all
from monitor.evaluate import DETS, evaluate, evasions
from monitor.events import clock
from monitor.playbook import correlate, render, run_playbook
from monitor.run import pipeline
from monitor.tuning import DESCRIPTIONS, Tuning

st.set_page_config(page_title="AI Security Monitoring Lab", layout="wide")
st.title("AI Security Monitoring and Detection Lab")
st.caption("Synthetic telemetry from four sources (RAG, agent, MCP, red-team). Every user, host and secret is invented.")


@st.cache_resource
def load(seed: int):
    return pipeline(seed)


seed = st.sidebar.number_input("Background seed", 1, 99, 7)
build = st.sidebar.radio("Rules", ["Tuned", "Naive (first draft)"])
tuning = Tuning.all_on() if build == "Tuned" else None
store, scenarios, report = load(int(seed))
scores, alerts = evaluate(store, scenarios, tuning)
st.sidebar.write(f"Shipper: {report.line()}")

tabs = st.tabs(["Scoreboard", "Search", "Alerts", "Tuning", "Playbook"])

with tabs[0]:
    rows = [{"rule": d, "detection": CATALOG[d][0], "caught": s.tp, "missed": s.fn, "false alerts": s.fp,
             "precision": f"{s.precision:.0%}", "recall": f"{s.recall:.0%}"} for d, s in scores.items()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    ev = evasions(alerts, scenarios)
    st.write(f"Attacks written to evade the tuned rules, caught: **{sum(ev.values())} of {len(ev)}**")
    st.dataframe(pd.DataFrame([{"evasion": s.id, "what": s.note, "caught": ev[s.id]} for s in scenarios if s.label == "evasion"]),
                 hide_index=True, use_container_width=True)

with tabs[1]:
    c = st.columns(4)
    text, ident = c[0].text_input("Text contains"), c[1].selectbox("Identity", [""] + sorted({e.identity for e in store.all()}))
    kind, src = c[2].selectbox("Kind", ["", "prompt", "response", "retrieval", "tool_call", "agent_step", "human_approval"]), c[3].selectbox("Source", ["", "rag", "agent", "mcp", "redteam"])
    found = store.search(text, ident, kind, src, 300)
    st.dataframe(pd.DataFrame([{"id": e.id, "when": clock(e.ts), "source": e.source, "kind": e.kind, "identity": e.identity,
                                "agent": e.agent, "detail": str(e.data)[:120]} for e in found]), hide_index=True, use_container_width=True)
    q = st.text_input("Read-only SQL", "select identity, count(*) as n from events group by 1 order by 2 desc limit 5")
    try:
        st.write(store.sql(q))
    except Exception as exc:  # noqa: BLE001
        st.error(str(exc))

with tabs[2]:
    pick = st.multiselect("Rules", DETS, default=DETS)
    for a in alerts:
        if a.detection in pick:
            with st.expander(a.line()):
                st.write(f"severity: {a.severity}")
                st.dataframe(pd.DataFrame([{"id": e.id, "when": clock(e.ts), "kind": e.kind, "detail": str(e.data)[:140]}
                                           for e in store.get(a.events)]), hide_index=True)

with tabs[3]:
    st.write("Remove one tuning measure and rerun the labelled scenarios.")
    st.dataframe(pd.DataFrame([{"measure": n, "rule": d, "what it does": DESCRIPTIONS[n], "precision": f"{a.precision:.0%} to {b.precision:.0%}",
                                "recall": f"{a.recall:.0%} to {b.recall:.0%}", "false alerts": f"{a.fp} to {b.fp}"}
                               for n, d, a, b in matrix(store, scenarios)]), hide_index=True, use_container_width=True)

with tabs[4]:
    tuned = run_all(store, Tuning.all_on())
    who = sorted({g[0].identity for g in correlate(tuned)})
    ident = st.selectbox("Walk an incident for", who, index=who.index("u03") if "u03" in who else 0)
    if st.button("Run the playbook"):
        with tempfile.TemporaryDirectory() as tmp:
            st.code(render(run_playbook(store, tuned, ident, tmp)))
