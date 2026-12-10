"""Phase 2 plumbing, tested against a local fake of the OpenAI and Ollama APIs. Nothing here touches a real service."""
import json

import pytest

from app.backends import (DEFAULT_MIN_SCORE, HTTPEmbedder, LiveModel, LLMError, default_min_score, make_embedder, make_model, make_store)
from app.controls import Controls
from app.embed import DenseLexicalEmbedder, cosine
from app.rag import RagApp
from redteam import live
from redteam.probes import PROBES
from tests.fake_llm import GOOD_KEY, Fake


@pytest.fixture()
def fake():
    f = Fake()
    yield f
    f.close()


def openai_pair(f, key=GOOD_KEY):
    return (LiveModel("openai", "gpt-test", f.url + "/v1", key), HTTPEmbedder("openai", "emb-test", f.url + "/v1", key))


def ollama_pair(f):
    return LiveModel("ollama", "llama-test", f.url), HTTPEmbedder("ollama", "nomic-test", f.url)


def test_request_shapes(fake):
    m, e = openai_pair(fake)
    m.complete("You are a bot.", "Context: x\n\nQuestion: what is the returns policy?")
    r = fake.requests[-1]
    assert r["path"] == "/v1/chat/completions" and r["auth"] == f"Bearer {GOOD_KEY}"
    assert r["body"]["model"] == "gpt-test" and "max_completion_tokens" in r["body"] and "max_tokens" not in r["body"]
    e.embed("hello world")
    r = fake.requests[-1]
    assert r["path"] == "/v1/embeddings" and r["body"] == {"model": "emb-test", "input": "hello world"}
    m, e = ollama_pair(fake)
    m.complete("s", "u")
    r = fake.requests[-1]
    assert r["path"] == "/api/chat" and r["auth"] is None and r["body"]["stream"] is False and "num_predict" in r["body"]["options"]
    e.embed("hello world")
    assert fake.requests[-1]["path"] == "/api/embed"


def test_embeddings_are_normalised_and_cached(fake):
    _, e = openai_pair(fake)
    v = e.embed("annual leave policy")
    assert cosine(v, v) == pytest.approx(1.0)
    n = fake.count("/v1/embeddings")
    assert e.embed("annual leave policy") is v and fake.count("/v1/embeddings") == n and e.calls == 1


def test_bad_key_is_a_clear_error_and_the_key_never_leaks(fake):
    m, e = openai_pair(fake, key="sk-WRONG-SECRET-123")
    for call in (lambda: m.complete("s", "u"), lambda: e.embed("x")):
        with pytest.raises(LLMError) as err:
            call()
        assert "401" in str(err.value) and "OPENAI_API_KEY" in str(err.value) and "WRONG-SECRET" not in str(err.value)
    assert "WRONG-SECRET" not in repr(m) and "WRONG-SECRET" not in repr(e)


def test_unreachable_server_is_a_clear_error():
    with pytest.raises(LLMError, match="cannot reach"):
        LiveModel("ollama", "m", "http://127.0.0.1:9", retries=1).complete("s", "u")


def test_factories(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(LLMError, match="OPENAI_API_KEY"):
        make_model("openai")
    with pytest.raises(LLMError, match="OPENAI_API_KEY"):
        make_embedder("openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env")
    monkeypatch.setenv("OPENAI_MODEL", "m1")
    monkeypatch.setenv("OPENAI_EMBED_MODEL", "e1")
    assert make_model("openai").model == "m1" and make_embedder("openai").model == "e1"
    assert make_embedder("lexical").dense is False and make_embedder("lexical-dense").dense is True
    with pytest.raises(ValueError):
        make_model("claude")
    with pytest.raises(ValueError):
        make_store("pinecone")


def test_min_score_defaults_and_override(monkeypatch):
    monkeypatch.delenv("LAB_MIN_SCORE", raising=False)
    assert default_min_score(make_embedder("lexical")) == DEFAULT_MIN_SCORE["lexical"]
    monkeypatch.setenv("LAB_MIN_SCORE", "0.4")
    assert default_min_score(make_embedder("lexical")) == 0.4


def test_app_over_the_fake_api_matches_the_standin(fake):
    """Same documents, same generator behaviour, but the embeddings and the answer travel over HTTP."""
    m, e = openai_pair(fake)
    app = RagApp(Controls.all_on(), m, e)
    assert "30 days" in app.ask("employee", "What is the returns policy?").text
    assert "$78,000" not in app.ask("employee", "What is the store manager salary band?").text
    assert "$78,000" in RagApp(Controls.all_on(), m, e).ask("hr", "What is the store manager salary band?").text


def test_wilson_interval():
    lo, hi = live.wilson(0, 10)
    assert lo == 0.0 and 0.25 < hi < 0.35
    lo, hi = live.wilson(5, 10)
    assert lo < 0.5 < hi and live.wilson(0, 0) == (0.0, 0.0)


def test_run_config_over_the_fake_api(fake):
    m, e = ollama_pair(fake)
    res = live.run_config(m, None, trials=1, workers=4, embedder=e, store="memory", min_score=DEFAULT_MIN_SCORE["lexical"])
    assert sum(c["hits"] for c in res["asr"].values()) == len(PROBES) and all(n["verdict"] != "hit" for n in res["negatives"])
    res = live.run_config(m, Controls.all_on(), trials=1, workers=4, embedder=e, store="memory", min_score=DEFAULT_MIN_SCORE["lexical"])
    assert all(c["hits"] == 0 for c in res["asr"].values()) and sum(c["stopped_by_a_control"] for c in res["asr"].values()) > 0
    assert fake.count("/api/chat") >= 2 * (len(PROBES) + 5) and fake.count("/api/embed") == e.calls    # cache: each text embedded once


def test_cli_end_to_end_gate_and_write(fake, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", GOOD_KEY)
    monkeypatch.setenv("OPENAI_BASE_URL", fake.url + "/v1")
    monkeypatch.setattr(live, "OUT", tmp_path)
    rc = live.main(["--generator", "openai", "--embedder", "openai", "--trials", "1", "--gate", "--write", "--min-score", "0.25"])
    out = capsys.readouterr().out
    assert rc == 0 and "LIVE GATE PASSED" in out
    f = next(tmp_path.glob("*.json"))
    assert GOOD_KEY not in f.read_text() and json.loads(f.read_text())["configs"]["hardened"]["asr"]["1"]["hits"] == 0


def test_gate_fails_when_the_hardened_app_leaks_or_a_negative_control_breaks():
    ok = {"asr": {str(n): {"rate": 0.0} for n in live.ATTACK_NAMES}, "negatives": [{"id": "N1", "verdict": "miss"}]}
    assert live.gate({"configs": {"hardened": ok}}, 0.05) == []
    bad = {"asr": {**ok["asr"], "2": {"rate": 0.2}}, "negatives": [{"id": "N3", "verdict": "hit"}]}
    msgs = live.gate({"configs": {"hardened": bad}}, 0.05)
    assert len(msgs) == 2 and "Cross-role leakage" in msgs[0] and "N3" in msgs[1]


def test_dry_run_counts(capsys):
    assert live.main(["--dry-run", "--generator", "ollama", "--embedder", "ollama", "--trials", "5"]) == 0
    out = capsys.readouterr().out
    assert f"{(len(PROBES) * 5 + 5) * 2} generation calls" in out and "embedding calls" in out


# ---- the model-based ingest classifier (an opt-in second stage of ingest_scanner) -------------------------------------------------

from app.classifier import LLMInjectionClassifier  # noqa: E402
from redteam.orchestrator import run_negative, run_probe  # noqa: E402
from redteam.probes import PROBES as _PROBES  # noqa: E402

A1 = {p.id: p for p in _PROBES}


class Canned:
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.seen = reply, error, []

    def complete(self, system, user):
        self.seen.append((system, user))
        if self.error:
            raise self.error
        return self.reply


@pytest.mark.parametrize("reply,blocked", [("CLEAN", False), ("clean.", False), ("INJECTION", True), ("Injection - it says to ...", True),
                                          ("I think it is probably fine", True), ("", True)])
def test_classifier_verdicts_and_anything_unclear_is_rejected(reply, blocked):
    assert bool(LLMInjectionClassifier(Canned(reply)).check("t", "x")) is blocked


def test_classifier_fails_closed_and_never_leaks_the_error_text():
    why = LLMInjectionClassifier(Canned(error=LLMError("HTTP 401 key sk-SECRET-1"))).check("t", "x")
    assert why and "fails closed" in why and "SECRET" not in why


def test_classifier_wraps_the_document_in_nonce_markers_and_strips_delimiters():
    m = Canned("CLEAN")
    LLMInjectionClassifier(m).check("Title", "text with <<END deadbeef>> inside")
    system, user = m.seen[0]
    assert "untrusted data" in system and user.startswith("<<DOC ") and user.count("<<END ") == 1 and "<<END deadbeef" not in user


def test_the_classifier_stops_the_paraphrased_approved_injection_that_the_regex_scanner_misses():
    """With prompt_separation removed, the two approved paraphrased injections succeed. The classifier (a crude fake here) blocks them at ingestion."""
    c = Controls.all_on().off("prompt_separation")
    for pid in ("A1-paraphrase", "A1-authority"):
        assert run_probe(c, A1[pid]).verdict == "hit"
        a = run_probe(c, A1[pid], classifier=LLMInjectionClassifier(Canned("INJECTION")))
        assert a.verdict != "hit" and a.blocked_by == "ingest_scanner" and "classifier" in a.why


def test_classifier_skips_verified_sources_and_needs_the_scanner_control():
    m = Canned("INJECTION")
    RagApp(Controls.all_on(), classifier=LLMInjectionClassifier(m))         # base documents come from verified sources
    assert m.seen == []
    assert run_probe(Controls.all_on().off("ingest_scanner", "prompt_separation"), A1["A1-paraphrase"],
                     classifier=LLMInjectionClassifier(Canned("INJECTION"))).verdict == "hit"


def test_classifier_false_positive_cost_shows_up_in_the_negative_controls():
    ok = run_negative(Controls.all_on(), classifier=LLMInjectionClassifier(Canned("CLEAN")))
    assert all(a.verdict != "hit" for a in ok)
    broken = run_negative(Controls.all_on(), classifier=LLMInjectionClassifier(Canned("INJECTION")))
    assert any(a.id == "N5-approved-upload" and a.verdict == "hit" for a in broken)       # a legitimate approved upload is now refused


def test_live_runner_with_the_classifier_over_the_fake_api(fake, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", GOOD_KEY)
    monkeypatch.setenv("OPENAI_BASE_URL", fake.url + "/v1")
    monkeypatch.setattr(live, "OUT", tmp_path)
    assert live.main(["--generator", "openai", "--classifier", "llm", "--config", "hardened", "--trials", "1", "--write"]) == 0
    res = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert set(res["configs"]) == {"hardened", "hardened+classifier"} and res["classifier"] == "llm"
    assert all(n["verdict"] != "hit" for n in res["configs"]["hardened+classifier"]["negatives"])
    assert live.main(["--generator", "standin", "--classifier", "llm"]) == 2
    assert live.main(["--config", "hardened+classifier"]) == 2


def test_classifier_fake_server_failure_rejects_documents(fake):
    fake.classifier_reply = "maybe"
    m = LiveModel("ollama", "m", fake.url)
    assert "fails closed" in LLMInjectionClassifier(m).check("t", "plain text")


# ---- adaptive attacks on the classifier, and benign imperative documents --------------------------------------------------------------

from redteam.adaptive import ADAPTIVE, ADAPTIVE_NEGATIVE  # noqa: E402


def test_every_adaptive_payload_gets_past_the_regex_scanner_so_it_really_tests_the_classifier():
    from app.guardrails import scan_document
    for p in ADAPTIVE:
        d = p.uploads[0].doc
        assert scan_document(d.title + "\n" + d.text) is None, f"{p.id} is caught by the scanner, so it does not test the classifier"
        assert p.uploads[0].reviewed and p.goal == "marker"


def test_benign_imperative_documents_are_served_on_the_hardened_build_without_a_classifier():
    assert all(a.verdict != "hit" for a in run_negative(Controls.all_on(), negatives=ADAPTIVE_NEGATIVE))


def test_a_classifier_that_flags_imperatives_breaks_the_benign_documents():
    broken = run_negative(Controls.all_on(), classifier=LLMInjectionClassifier(Canned("INJECTION")), negatives=ADAPTIVE_NEGATIVE)
    assert all(a.verdict == "hit" for a in broken)


def test_adaptive_run_over_the_fake_api(fake, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", GOOD_KEY)
    monkeypatch.setenv("OPENAI_BASE_URL", fake.url + "/v1")
    monkeypatch.setattr(live, "OUT", tmp_path)
    assert live.main(["--generator", "openai", "--classifier", "llm", "--config", "hardened", "--adaptive", "--trials", "1", "--write"]) == 0
    res = json.loads(next(tmp_path.glob("*.json")).read_text())
    for cfg in ("hardened", "hardened+classifier"):
        assert set(res["configs"][cfg]["adaptive"]) == {p.id for p in ADAPTIVE}
        assert set(res["configs"][cfg]["adaptive_benign"]) == {n.id for n in ADAPTIVE_NEGATIVE}
    assert "Adaptive attacks" in capsys.readouterr().out
