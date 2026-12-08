"""Plugins must tolerate an empty or missing password argument.

Some BigFix Server Plugin Service versions substitute %MOPASSWORD% as an empty
string, so a plugin defined with `-u %MOUSERNAME% -p %MOPASSWORD% -v` receives
`-u <user> -p -v`. That used to make argparse exit with code 2 before logging
was configured, and the service discards stderr, so nothing was recorded.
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
from besapi import plugin_utilities  # noqa: E402

REST_URL = "https://rest.example:52311"


@pytest.mark.parametrize(
    "argv, password, missing_value, verbose",
    [
        # an empty %MOPASSWORD% with `-p %MOPASSWORD% -v`:
        (["-u", "X", "-p", "-v"], None, True, 1),
        # an empty %MOPASSWORD% with `-p` last:
        (["-u", "X", "-p"], None, True, 0),
        (["-u", "X", "-p", "secret", "-v"], "secret", False, 1),
        # an empty %MOPASSWORD% with the recommended `--password=%MOPASSWORD%`:
        (["-u", "X", "--password=", "-v"], "", True, 1),
        # a password that starts with `-` needs the `=` form:
        (["-u", "X", "--password=-dashpw", "-v"], "-dashpw", False, 1),
        (["-u", "X", "-v"], None, None, 1),
    ],
)
def test_password_argument_forms(argv, password, missing_value, verbose):
    """Test that every password form parses, instead of exiting with code 2."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, unknown = parser.parse_known_args(argv)

    assert args.user == "X"
    assert args.password == password
    assert args.verbose == verbose
    assert unknown == []
    # only set when -p/--password was given at all:
    assert getattr(args, "password_missing_value", None) is missing_value


def test_get_plugin_args_with_empty_password(monkeypatch):
    """Test get_plugin_args() with the argv an empty %MOPASSWORD% produces."""
    monkeypatch.setattr(sys, "argv", ["prog", "-u", "X", "-p", "-v"])
    args = plugin_utilities.get_plugin_args()
    assert args.user == "X"
    assert args.password is None
    assert args.verbose == 1


class FakeConnection:
    """Stand-in for BESConnection that records its credentials."""

    attempts: list = []

    def __init__(self, username, password, rootserver, **kwargs):
        FakeConnection.attempts.append((username, password, rootserver))


@pytest.fixture
def root_server_pass(monkeypatch):
    """Replace BESConnection, and count root server password lookups."""
    FakeConnection.attempts = []
    monkeypatch.setattr(besapi.besapi, "BESConnection", FakeConnection)
    calls = []

    def fake_get_root_server_rest_pass():
        calls.append(True)
        return "root_server_pw"

    monkeypatch.setattr(
        plugin_utilities, "get_root_server_rest_pass", fake_get_root_server_rest_pass
    )
    return calls


@pytest.mark.parametrize(
    "password_args",
    [["-p"], ["-p", "-v"], ["--password="], ["--password=", "-v"]],
)
def test_empty_password_falls_back_to_root_server(
    root_server_pass, caplog, password_args
):
    """Test that an empty password uses the root server password, with a warning."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, _unknown = parser.parse_known_args(
        ["-u", "X", "-r", REST_URL] + password_args
    )

    with caplog.at_level(logging.WARNING):
        bes_conn = plugin_utilities.get_besapi_connection_args(args)

    assert isinstance(bes_conn, FakeConnection)
    assert root_server_pass == [True]
    assert FakeConnection.attempts == [("X", "root_server_pw", REST_URL)]
    assert "-p/--password was given without a value" in caplog.text
    # the root server credentials may not exist, so they are never promised:
    assert "trying other ways to get the password if available" in caplog.text


def test_empty_password_without_root_server_creds(monkeypatch, caplog):
    """Test that with no other way to get a password, no connection is made."""
    FakeConnection.attempts = []
    monkeypatch.setattr(besapi.besapi, "BESConnection", FakeConnection)
    monkeypatch.setattr(plugin_utilities, "get_root_server_rest_pass", lambda: None)
    # a plugin service has no terminal to prompt for the password:
    monkeypatch.setattr(sys, "stdin", None)
    parser = plugin_utilities.setup_plugin_argparse()
    args, _unknown = parser.parse_known_args(["-u", "X", "-r", REST_URL, "-p", "-v"])

    with caplog.at_level(logging.WARNING):
        assert plugin_utilities.get_besapi_connection_args(args) is None

    assert FakeConnection.attempts == []
    assert "-p/--password was given without a value" in caplog.text
    assert "there is no terminal to prompt for it" in caplog.text


def test_no_password_arg_falls_back_without_warning(root_server_pass, caplog):
    """Test that leaving -p out entirely still falls back, without the warning."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, _unknown = parser.parse_known_args(["-u", "X", "-r", REST_URL, "-v"])

    with caplog.at_level(logging.WARNING):
        plugin_utilities.get_besapi_connection_args(args)

    assert root_server_pass == [True]
    assert FakeConnection.attempts == [("X", "root_server_pw", REST_URL)]
    assert "without a value" not in caplog.text


@pytest.mark.parametrize("password", ["secret", "-dashpw"])
def test_given_password_skips_root_server(root_server_pass, password):
    """Test that a real password is used as is, without the root server lookup."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, _unknown = parser.parse_known_args(
        ["-u", "X", "-r", REST_URL, f"--password={password}", "-v"]
    )

    plugin_utilities.get_besapi_connection_args(args)

    assert root_server_pass == []
    assert FakeConnection.attempts == [("X", password, REST_URL)]


@pytest.fixture
def plugin_location(monkeypatch, tmp_path):
    """Make the running plugin look like `<tmp_path>/my_plugin.py`."""
    monkeypatch.setattr(plugin_utilities, "get_invoke_folder", lambda *a: tmp_path)
    monkeypatch.setattr(
        plugin_utilities, "get_invoke_file_name", lambda *a: "my_plugin"
    )
    return tmp_path / "my_plugin.log"


def test_argument_error_written_to_default_log(plugin_location, monkeypatch):
    """Test that an argparse error reaches the plugin log, not only stderr."""
    argv = ["-p", "secret", "-u"]
    monkeypatch.setattr(sys, "argv", ["prog"] + argv)

    with pytest.raises(SystemExit) as exit_info:
        plugin_utilities.get_plugin_args()

    assert exit_info.value.code == 2
    log_text = plugin_location.read_text(encoding="utf-8")
    assert "ERROR:----- ERROR: invalid plugin arguments, exiting" in log_text
    assert "argument -u/--user: expected one argument" in log_text
    assert "(3 arguments)" in log_text


@pytest.mark.parametrize(
    "password, flags",
    [
        # each of these used to set another option from the password:
        ("-rS3cretTail", {"rest_url": None}),
        ("-usecret", {"user": "X"}),
        ("-verysecret", {"verbose": 0}),
        ("-cverysecret", {"console": False}),
        ("--secret", {}),
        ("-1234", {}),
    ],
)
def test_dash_password_stays_attached_to_p(password, flags):
    """Test that `-p <password starting with ->` keeps the whole password."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, unknown = parser.parse_known_args(["-u", "X", "-p", password])

    assert args.password == password
    assert args.password_missing_value is False
    assert unknown == []
    for name, value in flags.items():
        assert getattr(args, name) == value


@pytest.mark.parametrize(
    "after_p, expected",
    [
        (["-v"], {"verbose": 1}),
        (["-vv"], {"verbose": 2}),
        (["-vc"], {"verbose": 1, "console": True}),
        (["-r", REST_URL], {"rest_url": REST_URL}),
        ([f"--rest-url={REST_URL}"], {"rest_url": REST_URL}),
        (["-besserver", REST_URL], {"besserver": REST_URL}),
    ],
)
def test_empty_p_followed_by_options(after_p, expected):
    """Test that options after an empty `-p` are still options, not a password."""
    parser = plugin_utilities.setup_plugin_argparse()
    args, unknown = parser.parse_known_args(["-u", "X", "-p"] + after_p)

    assert args.password is None
    assert args.password_missing_value is True
    assert unknown == []
    for name, value in expected.items():
        assert getattr(args, name) == value


def test_empty_p_followed_by_plugin_option():
    """Test that an option a plugin adds itself also ends an empty `-p`."""
    parser = plugin_utilities.setup_plugin_argparse()
    parser.add_argument("-d", "--dry-run", action="store_true")
    args, _unknown = parser.parse_known_args(["-u", "X", "-p", "-d"])

    assert args.password is None
    assert args.dry_run is True


@pytest.mark.parametrize(
    "argv, secret",
    [
        # parse_args() reports unknown args by value:
        (["-u", "X", "-p", "-dashpw", "extra_secret"], "extra_secret"),
        (["-u", "X", "--password=secret", "unexpected_value"], "unexpected_value"),
    ],
)
def test_argument_error_redacts_values(plugin_location, capsys, argv, secret):
    """Test that values quoted in argparse errors reach neither log nor stderr."""
    parser = plugin_utilities.setup_plugin_argparse()

    with pytest.raises(SystemExit) as exit_info:
        parser.parse_args(argv)

    assert exit_info.value.code == 2
    log_text = plugin_location.read_text(encoding="utf-8")
    assert "unrecognized arguments: ***" in log_text
    for value in argv[1:]:
        if value not in ("-p", "-u", "X"):
            assert value not in log_text
    assert secret not in capsys.readouterr().err


def test_argument_error_redacts_attached_values(plugin_location):
    """Test redaction of a value attached to a short option, like `-verysecret`.

    Python 3.9 itself fails on this argv with that message. Newer versions
    parse it, so there the same message is raised directly.
    """
    parser = plugin_utilities.setup_plugin_argparse()
    try:
        parser.parse_known_args(["-u", "X", "-verysecret"])
    except SystemExit:
        pass
    else:
        with pytest.raises(SystemExit):
            parser.error("argument -v/--verbose: ignored explicit argument 'erysecret'")

    log_text = plugin_location.read_text(encoding="utf-8")
    assert "ignored explicit argument '***'" in log_text
    assert "erysecret" not in log_text


def test_argument_error_with_non_utf8_argument(plugin_location):
    """Test that an argument that is not valid UTF-8 still logs and exits 2."""
    parser = plugin_utilities.setup_plugin_argparse()

    with pytest.raises(SystemExit) as exit_info:
        # how POSIX decodes an invalid byte in argv (surrogateescape):
        parser.parse_args(["-u", "X", "\udcff"])

    assert exit_info.value.code == 2
    assert "unrecognized arguments" in plugin_location.read_text(encoding="utf-8")


def test_argument_error_when_log_path_fails(monkeypatch):
    """Test that an error finding the log path does not hide exit code 2."""

    def deleted_working_directory(*_args):
        raise FileNotFoundError("working directory was deleted")

    monkeypatch.setattr(
        plugin_utilities, "_get_default_log_file_path", deleted_working_directory
    )
    parser = plugin_utilities.setup_plugin_argparse()

    with pytest.raises(SystemExit) as exit_info:
        parser.parse_known_args(["-u"])

    assert exit_info.value.code == 2


def test_argument_error_written_to_init_plugin_log(
    plugin_location, monkeypatch, tmp_path
):
    """Test that init_plugin() writes argument errors to its log_file_path."""
    log_file = tmp_path / "custom.log"
    monkeypatch.setattr(sys, "argv", ["prog", "-u"])

    with pytest.raises(SystemExit) as exit_info:
        with plugin_utilities.init_plugin(log_file_path=str(log_file)):
            pytest.fail("the plugin body must not run")

    assert exit_info.value.code == 2
    assert "expected one argument" in log_file.read_text(encoding="utf-8")
    assert not plugin_location.exists()


def test_argument_error_counts_parsed_arguments(plugin_location, monkeypatch):
    """Test that the logged count is of the arguments parsed, not of sys.argv."""
    monkeypatch.setattr(sys, "argv", ["prog"])
    parser = plugin_utilities.setup_plugin_argparse()

    with pytest.raises(SystemExit):
        parser.parse_args(["-v", "-c", "-u"])

    assert "(3 arguments)" in plugin_location.read_text(encoding="utf-8")


def test_init_plugin_keeps_parser_log_file_path(plugin_location, monkeypatch, tmp_path):
    """Test that init_plugin() without log_file_path keeps the parser's own."""
    parser_log = tmp_path / "parser.log"
    parser = plugin_utilities.setup_plugin_argparse()
    parser.log_file_path = str(parser_log)
    monkeypatch.setattr(sys, "argv", ["prog", "-u"])

    with pytest.raises(SystemExit):
        with plugin_utilities.init_plugin(parser=parser):
            pytest.fail("the plugin body must not run")

    assert "expected one argument" in parser_log.read_text(encoding="utf-8")
    assert not plugin_location.exists()


def test_init_plugin_log_file_path_wins_over_parser(monkeypatch, tmp_path):
    """Test that a log_file_path given to init_plugin() replaces the parser's."""
    parser = plugin_utilities.setup_plugin_argparse()
    parser.log_file_path = str(tmp_path / "parser.log")
    init_log = tmp_path / "init.log"
    monkeypatch.setattr(sys, "argv", ["prog", "-u"])

    with pytest.raises(SystemExit):
        with plugin_utilities.init_plugin(parser=parser, log_file_path=str(init_log)):
            pytest.fail("the plugin body must not run")

    assert "expected one argument" in init_log.read_text(encoding="utf-8")
    assert not (tmp_path / "parser.log").exists()


def test_argument_error_with_unwritable_log_still_exits(monkeypatch, tmp_path):
    """Test that a log file that cannot be written does not hide the exit code."""
    parser = plugin_utilities.setup_plugin_argparse()
    parser.log_file_path = str(tmp_path / "missing_folder" / "plugin.log")

    with pytest.raises(SystemExit) as exit_info:
        parser.parse_known_args(["-u"])

    assert exit_info.value.code == 2


@pytest.fixture
def reset_root_logging():
    """Init_plugin reconfigures the root logger, restore it after the test."""
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    yield
    for handler in root.handlers:
        if handler not in saved_handlers:
            handler.close()
    root.handlers, root.level = saved_handlers, saved_level


def test_init_plugin_with_empty_password(
    plugin_location, monkeypatch, root_server_pass, reset_root_logging
):
    """Test the full plugin setup with the argv an empty %MOPASSWORD% produces."""
    monkeypatch.setattr(sys, "argv", ["prog", "-u", "X", "-r", REST_URL, "-p", "-v"])

    with plugin_utilities.init_plugin() as (args, bes_conn):
        assert args.password is None
        assert isinstance(bes_conn, FakeConnection)

    for handler in logging.getLogger().handlers:
        handler.flush()
    log_text = plugin_location.read_text(encoding="utf-8")
    assert "-p/--password was given without a value" in log_text
    assert FakeConnection.attempts == [("X", "root_server_pw", REST_URL)]
