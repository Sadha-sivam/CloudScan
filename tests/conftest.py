import os

import pytest

os.environ.setdefault("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith("CLOUDSCAN_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("CLOUDSCAN_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("CLOUDSCAN_REPORT_DIR", str(tmp_path / "reports"))


@pytest.fixture
def db(tmp_path):
    from cloudscan.storage import Database

    return Database(tmp_path / "scan.db")


@pytest.fixture
def engine():
    from cloudscan.rules import RuleEngine

    return RuleEngine()


def collect(dataset):
    from cloudscan.collectors import MockCollector

    return MockCollector(dataset).collect()


@pytest.fixture
def insecure():
    return collect("insecure")


@pytest.fixture(autouse=True)
def _clear_streamlit_cache():
    """The dashboard caches its Database per process; tests use a fresh DB path each time."""
    import streamlit as st

    st.cache_resource.clear()
    yield
    st.cache_resource.clear()
