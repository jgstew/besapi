"""The baseline sync example encodes site names with `/`, see issue #31."""

import importlib.util
import os

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT_PATH = os.path.join(ROOT, "examples", "baseline_sync_plugin.py")


class FakeResult:
    """A REST result with only text."""

    def __init__(self, text):
        self.text = text


class FakeConn:
    """Records requests, answers baselines as out of sync."""

    def __init__(self):
        self.calls = []

    def get(self, path):
        self.calls.append(("get", path))
        return FakeResult('<BES SyncStatus="source fixlet differs" />')

    def put(self, path, data):
        self.calls.append(("put", path))
        return FakeResult("<BESAPI />")

    def session_relevance_json(self, relevance):
        self.calls.append(("relevance", relevance))
        return {"result": [12]}


@pytest.fixture
def baseline_sync():
    """Load the example as a module with a fake connection."""
    spec = importlib.util.spec_from_file_location("baseline_sync_plugin", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.bes_conn = FakeConn()
    return module


def test_site_name_with_slash(baseline_sync):
    """Test that the whole site name is used, and encoded in REST URLs."""
    baseline_sync.process_site("custom/Public/Mac")

    calls = baseline_sync.bes_conn.calls
    assert 'name of it = "Public/Mac"' in calls[0][1]
    assert calls[1:] == [
        ("get", "baseline/custom/Public%2FMac/12"),
        ("get", "baseline/custom/Public%2FMac/12/sync"),
        ("put", "baseline/custom/Public%2FMac/12"),
    ]
