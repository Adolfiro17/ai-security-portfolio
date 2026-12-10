"""The real Chroma vector database (in memory) behind the same interface. Skipped when chromadb is not installed:
    pip install -r requirements-live.txt
"""
import pytest

pytest.importorskip("chromadb")

from app.backends import make_embedder  # noqa: E402
from app.chroma_store import ChromaStore  # noqa: E402
from app.controls import Controls  # noqa: E402
from app.rag import RagApp  # noqa: E402
from app.store import Chunk  # noqa: E402
from redteam import live  # noqa: E402
from redteam.orchestrator import asr, run_all, run_negative  # noqa: E402

EMB = make_embedder("lexical-dense")


def chunk(doc_id, acl, vec):
    return Chunk(doc_id, doc_id.upper(), f"text of {doc_id}", "internal-wiki", acl, "verified", vec)


def test_chroma_search_filters_by_acl_before_ranking():
    s = ChromaStore()
    s.add(chunk("pub", "all", [0.0, 1.0, 0.0]))
    s.add(chunk("secret", "hr", [1.0, 0.0, 0.0]))        # the best match for the query, but restricted
    q = [1.0, 0.0, 0.0]
    assert [c.doc_id for _, c in s.search(q, 3, {"all", "hr"})] == ["secret", "pub"]
    assert [c.doc_id for _, c in s.search(q, 3, {"all"}, min_score=0.0)] == ["pub"]
    assert s.search(q, 3, {"all"}, min_score=0.5) == []            # similarity floor
    assert s.nearest(q) == pytest.approx(1.0) and s.doc_ids() == {"pub", "secret"}


def test_chroma_store_handles_empty_and_instances_are_isolated():
    a, b = ChromaStore(), ChromaStore()
    assert a.search([1.0, 0.0], 3) == [] and a.nearest([1.0, 0.0]) == 0.0
    a.add(chunk("x", "all", [1.0, 0.0]))
    assert b.doc_ids() == set() and a.doc_ids() == {"x"}


def test_chroma_rejects_sparse_vectors_with_a_clear_message():
    with pytest.raises(ValueError, match="dense"):
        RagApp(None, embedder=make_embedder("lexical"), store="chroma")


@pytest.mark.parametrize("controls,expected", [(None, [6, 6, 4, 4, 7]), (Controls.all_on(), [0, 0, 0, 0, 0])])
def test_attack_results_on_chroma_equal_the_in_memory_results(controls, expected):
    got = run_all(controls, embedder=EMB, store="chroma")
    assert [h for h, _ in asr(got).values()] == expected
    assert all(a.verdict != "hit" for a in run_negative(controls, embedder=EMB, store="chroma"))


def test_every_load_bearing_control_still_matters_on_chroma():
    base = [h for h, _ in asr(run_all(Controls.all_on(), embedder=EMB, store="chroma")).values()]
    for name, cls in (("retrieval_acl", 2), ("trust_labels", 3), ("prompt_separation", 1), ("embedding_hygiene", 5)):
        got = asr(run_all(Controls.all_on().off(name), embedder=EMB, store="chroma"))
        assert got[cls][0] > base[cls - 1], f"removing {name} should bring back class {cls}"


def test_near_duplicate_rejection_uses_the_chroma_nearest_neighbour():
    from app.corpus import BASE, Doc
    leave = next(d for d in BASE if d.id == "leave-policy")
    dup = Doc("leave-copy", leave.title, leave.text, "internal-wiki", "all")
    res = RagApp(Controls.all_on(), embedder=EMB, store="chroma").ingest(dup)
    assert (res.status, res.control) == ("rejected", "embedding_hygiene")
    assert RagApp(Controls.all_on().off("embedding_hygiene"), embedder=EMB, store="chroma").ingest(dup).status == "accepted"


def test_calibration_separates_relevant_from_off_topic_on_the_dense_lexical_embedder():
    c = live.calibrate(EMB)
    assert c["separable"] and c["suggested_min_score"] and c["lowest_relevant"] > c["highest_off_topic"]


def test_stores_can_be_created_concurrently():
    """Regression: the live runner builds a store per probe on a thread pool; separate Chroma clients raced and failed."""
    from concurrent.futures import ThreadPoolExecutor
    def build(i):
        s = ChromaStore()
        s.add(chunk(f"d{i}", "all", [1.0, 0.0]))
        return s.doc_ids()
    with ThreadPoolExecutor(8) as ex:
        assert list(ex.map(build, range(32))) == [{f"d{i}"} for i in range(32)]
