from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "ui" / "streamlit_app.py")


def load():
    return AppTest.from_file(APP, default_timeout=120).run()


def test_app_loads_with_five_tabs_and_no_errors():
    at = load()
    assert not at.exception and len(at.tabs) == 5


def test_switching_to_the_naive_rules_changes_the_scoreboard():
    at = load()
    tuned = at.tabs[0].dataframe[0].value
    at.sidebar.radio[0].set_value("Naive (first draft)").run()
    naive = at.tabs[0].dataframe[0].value
    assert (tuned["false alerts"] == 0).all() and naive["false alerts"].sum() > 50


def test_the_playbook_button_produces_an_incident():
    at = load()
    at.tabs[4].button[0].click().run()
    assert "INC-u03" in at.tabs[4].code[0].value and "true positive" in at.tabs[4].code[0].value
