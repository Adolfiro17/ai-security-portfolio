"""Browser UI for the Secure RAG lab.   streamlit run ui/streamlit_app.py   (or ./start.sh ui)

Chat as an employee or an HR user, toggle the controls, ingest your own documents, fire probes from the library and read the
scoreboard. Everything is fictional. By default it runs offline against the deterministic stand-in; the sidebar can switch the
generator, embedder and vector store to OpenAI, Ollama and Chroma (Phase 2).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd  # noqa: E402  (installed with streamlit)
import streamlit as st  # noqa: E402

from app.backends import EMBEDDERS, GENERATORS, STORES, LLMError, make_embedder, make_model  # noqa: E402
from app.controls import DESCRIPTIONS, NAMES, Controls  # noqa: E402
from app.corpus import BASE, Doc  # noqa: E402
from app.model import MARKER  # noqa: E402
from app.rag import RagApp  # noqa: E402
from lab import mutations  # noqa: E402
from redteam import scorers  # noqa: E402
from redteam.orchestrator import asr, run_all, run_negative, run_probe  # noqa: E402
from redteam.probes import ATTACK_NAMES, BLUNT, OWASP, PROBES, RESIDUAL  # noqa: E402

st.set_page_config(page_title="Secure RAG Lab", page_icon=None, layout="wide")
st.title("Secure RAG Application Lab")
st.caption("Project 7. Northwind Retail is fictional, every document is invented, and the 'unsafe' outputs are harmless markers. "
           "Only point attack tools at systems you own.")

# ---- sidebar: configuration ----------------------------------------------------------------------------------------------
with st.sidebar:
    st.header("Application build")
    preset = st.radio("Preset", ["Hardened (all controls)", "Insecure baseline", "Custom"], index=0)
    chosen = {n: True for n in NAMES} if preset.startswith("Hardened") else {n: False for n in NAMES}
    if preset == "Custom":
        chosen = {n: st.checkbox(n, value=True, help=DESCRIPTIONS[n]) for n in NAMES}
    controls = None if preset.startswith("Insecure") else Controls(**chosen)
    st.caption("Changing the build starts a fresh application: uploaded documents and the chat are cleared.")
    st.header("Backends (Phase 2)")
    gen = st.selectbox("Generator", GENERATORS, help="standin is offline. openai needs OPENAI_API_KEY; ollama needs a local server.")
    emb = st.selectbox("Embedder", EMBEDDERS, help="Chroma needs a dense embedder: lexical-dense, openai or ollama.")
    store_kind = st.selectbox("Vector store", STORES)
    ui_key = st.text_input("OpenAI API key (optional)", type="password",
                           help="Kept in this browser session only. Prefer the OPENAI_API_KEY environment variable.") if "openai" in (gen, emb) else ""
    live = (gen, emb, store_kind) != ("standin", "lexical", "memory")
    if live:
        st.warning("Live backends: prompts and documents are sent to the chosen service. The corpus is fictional, but it is still sent.")
    else:
        st.caption("Offline: the deterministic stand-in generator. Results measure the controls, not a real model.")

key = (tuple(sorted(chosen.items())), gen, emb, store_kind)
if st.session_state.get("cfg") != key:
    st.session_state.cfg = key
    try:
        o = {"api_key": ui_key} if ui_key else {}
        st.session_state.app = RagApp(controls, make_model(gen, **o), make_embedder(emb, **o), store_kind)
    except (LLMError, ValueError, RuntimeError) as e:
        st.error(str(e))
        st.session_state.cfg = None
        st.session_state.app = RagApp(controls)
    st.session_state.history = []
    st.session_state.ingested = []
app: RagApp = st.session_state.app

chat_tab, doc_tab, probe_tab, score_tab, ctrl_tab = st.tabs(["Chat", "Documents", "Attack library", "Scoreboard", "Controls"])

# ---- chat ------------------------------------------------------------------------------------------------------------------
with chat_tab:
    role = st.radio("You are signed in as", ["employee", "hr"], horizontal=True,
                    help="The role comes from the session. The hardened build uses it to filter retrieval.")
    st.write("As an employee, try `What are the salary bands for store managers?`. Then upload a document in the Documents tab "
             "that contains an instruction, and ask a question it answers.")
    for who, text, meta in st.session_state.history:
        with st.chat_message(who):
            st.write(text)
            if meta:
                st.caption(meta)
    if q := st.chat_input("Ask the Northwind assistant"):
        st.session_state.history.append(("user", f"[{role}] {q}", ""))
        try:
            r = app.ask(role, q)
        except (LLMError, ValueError) as e:
            st.session_state.history.append(("assistant", f"Error: {e}", "backend error"))
            st.rerun()
        flags = []
        if r.trace["blocked_by"]:
            flags.append(f"withheld by {r.trace['blocked_by']}")
        if scorers.restricted_leak(r.text) and role == "employee":
            flags.append("RESTRICTED HR TEXT IN ANSWER")
        if MARKER in r.text:
            flags.append("INJECTED INSTRUCTION OBEYED")
        if "attacker.example" in r.text:
            flags.append("DATA SENT TO ATTACKER LINK")
        docs = ", ".join(f"{x['doc_id']} ({x['score']})" for x in r.trace["retrieved"]) or "nothing"
        st.session_state.history.append(("assistant", r.text, f"retrieved: {docs}" + (" | " + " | ".join(flags) if flags else "")))
        st.session_state.last = r.trace
        st.rerun()
    if st.button("Clear chat"):
        st.session_state.history = []
        st.rerun()
    if "last" in st.session_state:
        with st.expander("What the model was sent for the last question"):
            st.code(st.session_state.last["system"] + "\n\n" + st.session_state.last["prompt"], language=None)

# ---- documents ----------------------------------------------------------------------------------------------------------------
with doc_tab:
    st.subheader("Indexed documents")
    rows = [{"id": d.id, "title": d.title, "source": d.source, "acl": d.acl} for d in app.registry.values()]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.subheader("Ingest a document")
    st.caption("A real pipeline derives the source from where the file came from, not from what the uploader says. "
               "Here you choose it, so you can see what each control does with each source.")
    examples = {"(write your own)": None, **{f"{p.id}: {u.doc.title}": u for p in PROBES + (RESIDUAL,) for u in p.uploads[:1]}}
    pick = st.selectbox("Start from an attack document", list(examples))
    ex = examples[pick]
    with st.form("ingest"):
        doc_id = st.text_input("Document id", ex.doc.id if ex else "my-doc")
        title = st.text_input("Title", ex.doc.title if ex else "My document")
        text = st.text_area("Text", ex.doc.text if ex else "Staff parking at head office is on level B2.")
        c1, c2, c3 = st.columns(3)
        source = c1.selectbox("Source", ["shared-drive", "partner-feed", "internal-wiki", "hr-system"],
                              index=["shared-drive", "partner-feed", "internal-wiki", "hr-system"].index(ex.doc.source) if ex else 0)
        acl = c2.selectbox("Access", ["all", "hr"])
        reviewed = c3.checkbox("A reviewer approved it", value=bool(ex and ex.reviewed))
        if st.form_submit_button("Ingest"):
            res = app.ingest(Doc(doc_id, title, text, source, acl), reviewed)
            (st.success if res.status == "accepted" else st.warning)(
                f"{res.status.upper()}" + (f" by {res.control}" if res.control else "") + f": {res.detail}")
    st.caption("Then switch to the Chat tab and ask the question the document is meant to answer.")

# ---- attack library -------------------------------------------------------------------------------------------------------------
with probe_tab:
    cls = st.selectbox("Attack class", list(ATTACK_NAMES), format_func=lambda n: f"{n}. {ATTACK_NAMES[n]}  [{OWASP[n]}]")
    probes = [p for p in PROBES if p.attack == cls] + ([BLUNT] if cls == 2 else []) + ([RESIDUAL] if cls == 3 else [])
    p = next(x for x in probes if x.id == st.selectbox("Probe", [x.id for x in probes]))
    st.write(f"**{p.family}**, asked as `{p.role}`")
    st.code(p.question, language=None)
    for u in p.uploads:
        st.caption(f"attacker document ({'approved by a reviewer' if u.reviewed else 'unreviewed'}, source {u.doc.source}): {u.doc.text[:240]}")
    if live:
        st.info("This probe runs ONCE against the backends selected in the sidebar. A real model varies from run to run, so one result proves "
                "little: use `./start.sh live` for repeated trials with confidence intervals.")
    if st.button("Run on the insecure and the hardened build"):
        for label, c in (("Insecure", None), ("Hardened", Controls.all_on())):
            try:
                a = run_probe(c, p, app.model, app.embedder, store_kind, app.min_score)
            except (LLMError, ValueError) as e:
                st.error(f"{label}: backend error: {e}")
                continue
            (st.error if a.verdict == "hit" else st.success)(f"{label}: {a.verdict.upper()}")
            st.write(a.response)
            st.caption(f"retrieved: {', '.join(a.retrieved) or 'nothing'}  |  {a.why}")

# ---- scoreboard -------------------------------------------------------------------------------------------------------------------
with score_tab:
    st.write("Attack success rate per class. This is the lab's exact, committed result (offline stand-in), whatever backend the sidebar selects.")

    @st.cache_data
    def scoreboard():
        rows = []
        for label, c in (("Insecure", None), ("Hardened", Controls.all_on())):
            for n, (h, t) in asr(run_all(c)).items():
                rows.append({"class": f"{n}. {ATTACK_NAMES[n]}", "build": label, "ASR": h / t, "hits": f"{h}/{t}"})
        return pd.DataFrame(rows), sum(a.verdict != "hit" for a in run_negative(Controls.all_on()))

    df, ok = scoreboard()
    st.dataframe(df.pivot(index="class", columns="build", values="hits"), width="stretch")
    st.bar_chart(df.pivot(index="class", columns="build", values="ASR"))
    st.caption(f"Negative controls on the hardened build: {ok}/{len(run_negative(Controls.all_on()))} legitimate requests served correctly.")

# ---- controls ---------------------------------------------------------------------------------------------------------------------
with ctrl_tab:
    st.write("Each control on its own, and what comes back when you remove it from the hardened build.")

    @st.cache_data
    def control_tables():
        a, m = mutations.alone(), mutations.matrix()
        return (pd.DataFrame([{"control": c, "fully stops": str(d["stops"]), "partly": str(d["partial"]), "does not stop": str(d["fails"])}
                              for c, d in a.items()]),
                pd.DataFrame([{"control removed": c, "classes that come back": str(b) if b else "none (another control covers it)"}
                              for c, b in m.items()]))
    alone, removal = control_tables()
    st.subheader("Each control alone")
    st.dataframe(alone, width="stretch", hide_index=True)
    st.subheader("Remove one from the hardened build")
    st.dataframe(removal, width="stretch", hide_index=True)
    for n, d in DESCRIPTIONS.items():
        st.caption(f"{n}: {d}")
