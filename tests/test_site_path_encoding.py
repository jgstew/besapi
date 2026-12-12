"""Site names with reserved characters are URL encoded, see issue #31.

A site path is `<type>/<name>`. The `/` after the type separates path
segments, but a `/` (or `%`, `?`, `#`) inside the name must be encoded, or
the root server answers 404 for a site that exists.

No network is used, see the FakeSession in test_besapi_sdk.py.
"""

import os
import sys

import pytest

# Ensure the local `src/` is first on sys.path so tests import the workspace package
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from test_besapi_coverage import API, task_xml  # noqa: E402
from test_besapi_sdk import make_conn  # noqa: E402

import besapi  # noqa: E402

GROUPS_FILE = os.path.join(ROOT, "tests", "good", "ComputerGroupsExample.bes")


@pytest.mark.parametrize(
    "site_path, expected",
    [
        ("master", "master"),
        ("custom/Public", "custom/Public"),
        ("custom/Public/Mac", "custom/Public%2FMac"),
        ("external/BES Support", "external/BES%20Support"),
        ("operator/someone", "operator/someone"),
        ("custom/50%", "custom/50%25"),
        ("custom/what?", "custom/what%3F"),
        ("custom/a#b", "custom/a%23b"),
        # already encoded, the current workaround and the server's own form:
        ("custom/Public%2FMac", "custom/Public%2FMac"),
        ("custom/Public%2fWindows", "custom/Public%2FWindows"),
        ("external/BES%20Support", "external/BES%20Support"),
    ],
)
def test_quote_site_path(site_path, expected):
    """Test that only the name part of a site path is encoded, once."""
    assert besapi.besapi.quote_site_path(site_path) == expected


def test_validate_site_path_encodes_name(offline_login):
    """Test that the site exists check uses the encoded name."""
    conn = make_conn()
    assert conn.validate_site_path("custom/Public/Mac") == "custom/Public/Mac"
    assert conn.session.calls[-1][1] == f"{API}/site/custom/Public%2FMac"


def test_validate_site_path_prefix_must_start(offline_login):
    """Test that the site type must be at the start, not anywhere."""
    conn = make_conn()
    with pytest.raises(ValueError, match="valid prefix"):
        conn.validate_site_path("foo/custom/bar", check_site_exists=False)


def test_import_bes_xml_to_site_encodes_name(offline_login):
    """Test that an import posts to the encoded site path."""
    conn = make_conn()
    result = conn.import_bes_xml_to_site(task_xml("Encoded"), "custom/Public/Mac")

    assert result is not None
    assert conn.session.calls[-1][:2] == (
        "post",
        f"{API}/import/custom/Public%2FMac",
    )


def test_import_bes_xml_to_site_reports_failure(offline_login, caplog):
    """Test that a failed import is logged as an error, result unchanged."""
    conn = make_conn()
    conn.session.routes = {
        f"{API}/import/custom/Nope": ("Requested resource does not exist.", 404)
    }

    result = conn.import_bes_xml_to_site(task_xml("Missing"), "custom/Nope")

    assert result.request.status_code == 404
    assert any(
        record.levelname == "ERROR" and "404" in record.getMessage()
        for record in caplog.records
    )


def test_get_computergroup_encodes_name(offline_login):
    """Test that a group listing uses the encoded site path."""
    conn = make_conn()
    with open(GROUPS_FILE, encoding="utf-8") as groups:
        conn.session.response_text = groups.read()

    conn.get_computergroup("Docker - Hosts - Linux", "custom/Public/Mac")

    assert conn.session.calls[-1][1] == f"{API}/computergroups/custom/Public%2FMac"


def test_create_group_from_file_encodes_name(offline_login, monkeypatch, tmp_path):
    """Test that a new group is posted to the encoded site path."""
    group_file = tmp_path / "group.bes"
    group_file.write_text(
        "<BES><ComputerGroup><Title>New Group</Title></ComputerGroup></BES>",
        encoding="utf-8",
    )
    conn = make_conn()
    monkeypatch.setattr(conn, "get_computergroup", lambda *_a, **_k: None)

    conn.create_group_from_file(str(group_file), "custom/Public/Mac")

    assert conn.session.calls[-1][:2] == (
        "post",
        f"{API}/computergroups/custom/Public%2FMac",
    )


def test_export_site_contents_encodes_name(offline_login, tmp_path):
    """Test that a site export lists the encoded site path."""
    conn = make_conn()
    conn.session.response_status = 404

    conn.export_site_contents("custom/Public/Mac", str(tmp_path) + "/")

    assert conn.session.calls[-1][1] == f"{API}/site/custom/Public%2FMac/content"
