import pytest

from monitor.run import pipeline


@pytest.fixture(scope="session")
def world():
    return pipeline(7)
