from attacks.catalogue import ATTACKS, DEFENDERS
from lab import mutations
from supply import bom as bomlib
from supply.controls import NAMES


def test_exact_matrix():
    m = mutations.matrix()
    assert {c for c, b in m.items() if b} == {"model_provenance", "advisory_scan"}
    assert m["model_provenance"] == [3] and m["advisory_scan"] == [6]
    assert set(mutations.overlapping_controls()) == set(NAMES) - {"model_provenance", "advisory_scan"}


def test_removing_all_defenders_brings_every_attack_back():
    assert all(mutations.without_defenders(n) for n in ATTACKS)


def test_all_controls_off_equals_the_baseline():
    assert mutations.nothing_on_equals_baseline()


def test_bom_answers_which_builds_contain_the_compromised_component():
    from attacks.catalogue import _build
    from supply.controls import Controls
    from supply.world import LEGIT_MODEL, LEGIT_REQS
    boms = {}
    for label, reqs, ctl in (("clean-hardened", LEGIT_REQS, Controls.all_on()),
                             ("drifted-baseline", ["tokenizer-lite>=2.0", *LEGIT_REQS[:2], LEGIT_REQS[3]], None)):
        _, res = _build(ctl, reqs, LEGIT_MODEL)
        boms[label] = bomlib.build_bom(label, res)
    assert bomlib.find_component(boms, "tokenizer-lite", "2.1.0") == ["drifted-baseline"]
    assert bomlib.find_component(boms, "tokenizer-lite") == ["clean-hardened", "drifted-baseline"]
