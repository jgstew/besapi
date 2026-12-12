"""Besapi logs through named loggers, never the root logger, see issue #29.

So a program that embeds besapi can route its records by name, and calling
besapi never configures the program's root logger.
"""

import logging
import os
import re
import sys

import pytest

# Ensure the local `src/` is first on sys.path so tests import the workspace package
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import besapi  # noqa: E402
import besapi.plugin_utilities  # noqa: E402

ROOT_LOG_CALL = re.compile(
    r"\blogging\.(root\.|getLogger\(\)\.)?"
    r"(debug|info|warning|warn|error|exception|critical|fatal|log)\("
)


@pytest.fixture
def no_connection(monkeypatch):
    """Make every connection method find nothing, with no network."""
    utils = besapi.plugin_utilities
    monkeypatch.setattr(utils, "get_besconn_root_server", lambda: None)
    monkeypatch.setattr(besapi.besapi, "get_bes_conn_using_env", lambda: None)
    monkeypatch.setattr(
        besapi.besapi, "get_bes_conn_using_config_file", lambda *a, **k: None
    )


def test_plugin_utilities_logger_name(no_connection, caplog):
    """Test that connection records are named besapi.plugin_utilities."""
    with caplog.at_level(logging.DEBUG, logger="besapi"):
        assert besapi.plugin_utilities.get_besapi_connection(None) is None

    assert caplog.records
    assert {r.name for r in caplog.records} == {"besapi.plugin_utilities"}


def test_embedding_leaves_root_handlers_alone(no_connection):
    """Test that getting a connection never configures the root logger.

    A root logger call with no root handlers runs basicConfig() itself.
    NOTE: emptied here, not in a fixture: pytest adds its capture handlers
    to root at the start of each test phase.
    """
    root = logging.getLogger()
    saved = root.handlers[:]
    root.handlers = []
    try:
        besapi.plugin_utilities.get_besapi_connection(None)
        handlers_after = root.handlers[:]
    finally:
        root.handlers = saved

    assert handlers_after == []


def test_init_plugin_configure_logging_false(no_connection, monkeypatch, tmp_path):
    """Test that init_plugin(configure_logging=False) keeps root's handlers."""
    monkeypatch.setattr(sys, "argv", ["plugin"])
    root = logging.getLogger()
    handlers_before = root.handlers[:]
    level_before = root.level

    with besapi.plugin_utilities.init_plugin(
        log_file_path=str(tmp_path / "plugin.log"),
        require_connection=False,
        configure_logging=False,
    ) as (_args, bes_conn):
        assert bes_conn is None

    assert root.handlers == handlers_before
    assert root.level == level_before
    assert not (tmp_path / "plugin.log").exists()


@pytest.mark.parametrize("module", ["besapi.py", "plugin_utilities.py"])
def test_no_root_logger_calls(module):
    """Test that the library modules never log through the root logger."""
    with open(os.path.join(SRC, "besapi", module), encoding="utf-8") as source:
        calls = [
            f"{number}: {line.strip()}"
            for number, line in enumerate(source, 1)
            if ROOT_LOG_CALL.search(line)
        ]

    assert calls == []
