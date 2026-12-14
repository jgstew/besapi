"""The config file loader logs instead of printing, and reads passwords with
`%` in them, see issue #28.

No network is used: BESConnection is replaced by a recorder.
"""

import logging
import os
import sys

import pytest

# Ensure the local `src/` is first on sys.path so tests import the workspace package
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import besapi  # noqa: E402

SERVER = "https://bigfix.example:52311"


@pytest.fixture
def created(monkeypatch):
    """Record (user, password, server) for each connection, no network."""
    calls = []

    def recorder(username, password, rootserver, **_kwargs):
        calls.append((username, password, rootserver))
        return "CONNECTION"

    monkeypatch.setattr(besapi.besapi, "BESConnection", recorder)
    return calls


def conf_with_password(tmp_path, password):
    """Write a complete config file with this password.

    NOTE: a backslash in the folder, as in every Windows path, so a log
    message showing the path as a list repr (doubled backslashes) is caught.
    """
    # one folder on POSIX, two on Windows, where the path has them anyway:
    folder = tmp_path / "back\\slash"
    folder.mkdir(parents=True)
    path = folder / "besapi.conf"
    path.write_text(
        "[besapi]\n"
        f"BES_ROOT_SERVER = {SERVER}\n"
        "BES_USER_NAME = me\n"
        f"BES_PASSWORD = {password}\n",
        encoding="utf-8",
    )
    return str(path)


@pytest.mark.parametrize(
    "written, expected",
    [
        ("ab%cd", "ab%cd"),
        ("abc%", "abc%"),
        # escaped and interpolated values keep working as before:
        ("ab%%cd", "ab%cd"),
        ("a%(BES_USER_NAME)sb", "ameb"),
    ],
)
def test_password_with_percent(created, tmp_path, written, expected):
    """Test that a `%` in the password no longer means no config."""
    conf = conf_with_password(tmp_path, written)

    assert besapi.besapi.get_bes_conn_using_config_file(conf) == "CONNECTION"
    assert created == [("me", expected, SERVER)]


def test_interpolation_warning_names_key_not_value(created, tmp_path, caplog):
    """Test that the fallback warns with the key and file, never the value."""
    conf = conf_with_password(tmp_path, "s3cr%t")

    with caplog.at_level(logging.DEBUG, logger="besapi"):
        besapi.besapi.get_bes_conn_using_config_file(conf)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings
    assert all(r.name.startswith("besapi") for r in warnings)
    message = " ".join(r.getMessage() for r in warnings)
    assert "BES_PASSWORD" in message and conf in message
    assert "s3cr%t" not in caplog.text


def test_no_stdout_and_info_logged(created, tmp_path, capsys, caplog):
    """Test that the config file used is logged, not printed."""
    conf = conf_with_password(tmp_path, "plain")

    with caplog.at_level(logging.DEBUG, logger="besapi"):
        besapi.besapi.get_bes_conn_using_config_file(conf)

    assert capsys.readouterr().out == ""
    assert any(
        r.levelno == logging.INFO and r.name == "besapi" and conf in r.getMessage()
        for r in caplog.records
    )


def test_missing_section_returns_none(created, tmp_path, caplog):
    """Test that a file without the besapi section does not connect."""
    path = tmp_path / "besapi.conf"
    path.write_text("[other]\nBES_PASSWORD = x%y\n", encoding="utf-8")

    with caplog.at_level(logging.DEBUG, logger="besapi"):
        assert besapi.besapi.get_bes_conn_using_config_file(str(path)) is None

    assert created == []
    assert "BES_ROOT_SERVER" in caplog.text
    assert "x%y" not in caplog.text


def test_keyboard_interrupt_not_swallowed(created, tmp_path, monkeypatch):
    """Test that only a missing key is treated as no value."""
    conf = conf_with_password(tmp_path, "plain")

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(besapi.besapi.configparser.RawConfigParser, "get", interrupted)

    with pytest.raises(KeyboardInterrupt):
        besapi.besapi.get_bes_conn_using_config_file(conf)
