"""Startup banner: shown only for a bare `cloudscan`; every existing command, --help and --version stay unchanged."""

import io
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from cloudscan import __version__, banner, cli
from cloudscan.cli import main

ANSI = re.compile(r"\033\[[0-9;]*m")
MARKERS = ("AWS CLOUD SECURITY SCANNER", "Discover. Analyze. Secure.", "[ READY ]", banner.LOGO[1])


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture(autouse=True)
def _clean_terminal_env(monkeypatch):
    for k in ("NO_COLOR", "FORCE_COLOR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")


def run(*argv, out=None):
    out = out or io.StringIO()
    return main(list(argv), out=out), out.getvalue()


def assert_banner(text):
    for marker in MARKERS:
        assert marker in text


def assert_no_banner(text):
    for marker in MARKERS:
        assert marker not in text


# --- bare `cloudscan` shows the banner -------------------------------------------------------------------------

def test_bare_command_shows_banner_and_exits_ok():
    code, out = run()
    assert code == 0
    assert_banner(out)
    assert "Status:" in out and "Initializing CloudScan" in out


def test_bare_command_via_sys_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["cloudscan"])
    buf = io.StringIO()
    assert main(None, out=buf) == 0
    assert_banner(buf.getvalue())
    monkeypatch.setattr(sys, "argv", ["cloudscan", "datasets"])
    buf = io.StringIO()
    assert main(None, out=buf) == 0
    assert_no_banner(buf.getvalue())


def test_banner_fits_80_columns_and_is_ascii():
    for color in (False, True):
        text = banner.render_banner("2.1.0", color=color, rule_count=96)
        assert text.isascii()
        assert max(len(ANSI.sub("", line)) for line in text.splitlines()) <= 80


# --- version ---------------------------------------------------------------------------------------------------

def test_banner_shows_project_version():
    _, out = run()
    assert f"v{__version__}" in out


def test_banner_version_is_read_dynamically(monkeypatch):
    monkeypatch.setattr(cli, "__version__", "9.9.9")
    assert "v9.9.9" in run()[1]


def test_banner_version_matches_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    printed = capsys.readouterr().out.strip()
    assert printed == f"cloudscan {__version__}"
    assert f"v{printed.split()[-1]}" in run()[1]


# --- --help / --version / subcommands are untouched ------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_unchanged_and_without_banner(capsys, flag):
    with pytest.raises(SystemExit) as exc:
        main([flag])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert out == cli._build_parser().format_help()
    assert_no_banner(out)
    assert out.startswith("usage: cloudscan")


def test_version_flag_works_without_banner(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    out = capsys.readouterr().out
    assert exc.value.code == 0 and out == f"cloudscan {__version__}\n"


def test_global_options_alone_still_error_without_banner(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--log-level", "INFO"])
    captured = capsys.readouterr()
    assert exc.value.code == 2 and "required: command" in captured.err
    assert_no_banner(captured.out + captured.err)


@pytest.mark.parametrize(
    "argv, code",
    [
        (["scan", "--mock", "--no-save"], 0),
        (["scan", "--dataset", "hardened", "--no-save"], 0),
        (["history"], 0),
        (["show", "42"], 1),
        (["report", "42"], 1),
        (["rules"], 0),
        (["rules", "--service", "s3"], 0),
        (["explain", "net-001"], 0),
        (["datasets"], 0),
        (["compare", "1", "2"], 1),
        (["executive", "42"], 1),
    ],
)
def test_existing_subcommands_have_no_banner(capsys, argv, code):
    rc, out = run(*argv)
    captured = capsys.readouterr()
    assert rc == code
    assert_no_banner(out + captured.out + captured.err)


def test_scan_output_still_starts_with_its_own_summary():
    _, out = run("scan", "--mock", "--no-save")
    assert out.startswith("MOCK SCAN - sample data (mock:insecure), not a real AWS account\n")
    assert "90 findings" in out


# --- commands listed are real ----------------------------------------------------------------------------------

def test_every_listed_command_is_a_registered_subcommand():
    registered = cli._registered_commands(cli._build_parser())
    for name, _ in banner.FEATURED_COMMANDS:
        assert name in registered, f"banner advertises {name!r} but the CLI has no such command"
    out = run()[1]
    for name in ("scan", "history", "report", "rules", "compare", "dashboard"):
        assert re.search(rf"^\s+{name}\s{{2,}}\S", out, re.M)


def test_missing_commands_are_not_advertised():
    text = banner.render_banner("2.1.0", available_commands={"scan", "rules"})
    assert re.search(r"^\s+scan\s", text, re.M) and re.search(r"^\s+rules\s", text, re.M)
    for gone in ("history", "report", "compare", "dashboard", "explain"):
        assert not re.search(rf"^\s+{gone}\s", text, re.M)
    no_scan = banner.render_banner("2.1.0", available_commands={"rules"})
    assert "Quick start" not in no_scan
    assert "Commands" not in banner.render_banner("2.1.0", available_commands=set())


# --- no AWS calls, no sensitive data ---------------------------------------------------------------------------

def test_banner_makes_no_aws_or_network_calls(monkeypatch, tmp_path):
    import boto3
    import botocore.client

    def boom(*a, **k):
        raise AssertionError("the banner must not touch AWS or the network")

    monkeypatch.setattr(boto3, "client", boom)
    monkeypatch.setattr(boto3, "resource", boom)
    monkeypatch.setattr(boto3.session.Session, "__init__", boom)
    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    from cloudscan.collectors import aws

    monkeypatch.setattr(aws.AWSCollector, "__init__", boom)
    code, out = run()
    assert code == 0
    assert_banner(out)
    assert not (tmp_path / "test.db").exists(), "the banner must not create or open the scan database"


def test_banner_module_does_not_import_aws_libraries():
    source = open(banner.__file__, encoding="utf-8").read()
    assert "boto" not in source and "collectors" not in source


def test_banner_shows_no_credentials_or_account_ids(monkeypatch):
    secrets = {"AWS_ACCESS_KEY_ID": "AKIA" + "EXAMPLESENTINEL0", "AWS_SECRET_ACCESS_KEY": "sentinel-secret-key-value",
               "AWS_SESSION_TOKEN": "sentinel-session-token", "AWS_PROFILE": "sentinel-profile",
               "CLOUDSCAN_API_KEY": "sentinel-api-key-1234567890"}
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)
    out = run()[1]
    for v in secrets.values():
        assert v not in out
    assert not re.search(r"\b\d{12}\b", out)


def test_rule_count_failure_does_not_break_startup(monkeypatch):
    def broken():
        raise OSError("rules unreadable")

    monkeypatch.setattr(cli, "load_rules", broken)
    code, out = run()
    assert code == 0 and "[ READY ]" in out and "Rule engine" not in out


def test_rule_count_is_real():
    from cloudscan.rules import load_rules

    assert f"{len(load_rules())} security rules" in run()[1]


# --- colour and fallback ---------------------------------------------------------------------------------------

def test_no_colour_when_output_is_not_a_terminal():
    assert "\033" not in run()[1]


def test_colour_on_a_terminal():
    code, out = run(out=FakeTTY())
    assert code == 0 and "\033[" in out and ANSI.sub("", out).rstrip().endswith("cloudscan --help")


def test_colour_output_has_identical_text(monkeypatch):
    plain = banner.render_banner("2.1.0", color=False, rule_count=96)
    coloured = banner.render_banner("2.1.0", color=True, rule_count=96)
    assert coloured != plain and "\033[" in coloured
    # Plain mode brackets READY; coloured mode shows it as a badge. Everything else is character-for-character the same.
    assert ANSI.sub("", coloured).replace("Status:  READY ", "Status: [ READY ]") == plain


def test_no_color_env_disables_colour(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\033" not in run(out=FakeTTY())[1]


def test_no_color_wins_over_force_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert "\033" not in run(out=FakeTTY())[1]


def test_force_color_enables_colour_on_pipes(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert "\033[" in run()[1]
    monkeypatch.setenv("FORCE_COLOR", "0")
    assert "\033" not in run()[1]


def test_dumb_terminal_gets_no_colour(monkeypatch):
    monkeypatch.setenv("TERM", "dumb")
    assert "\033" not in run(out=FakeTTY())[1]


def test_supports_color_rules():
    tty, pipe = FakeTTY(), io.StringIO()
    assert banner.supports_color(tty, {}, "posix") is True
    assert banner.supports_color(pipe, {}, "posix") is False
    assert banner.supports_color(tty, {"NO_COLOR": "1"}, "posix") is False
    assert banner.supports_color(tty, {"NO_COLOR": ""}, "posix") is True  # an empty NO_COLOR is ignored, per the convention
    assert banner.supports_color(tty, {"TERM": "dumb"}, "posix") is False
    assert banner.supports_color(pipe, {"FORCE_COLOR": "1"}, "posix") is True
    assert banner.supports_color(tty, {}, "nt") is False  # legacy Windows console
    assert banner.supports_color(tty, {"WT_SESSION": "x"}, "nt") is True  # Windows Terminal
    closed = io.StringIO()
    closed.close()
    assert banner.supports_color(closed, {}, "posix") is False


# --- the real installed entry point ----------------------------------------------------------------------------

def _cli(tmp_path, *args):
    source_path = str(Path(__file__).resolve().parents[1] / "src")
    env = os.environ.copy()
    env.update({
        "CLOUDSCAN_DB_PATH": str(tmp_path / "e2e.db"),
        "AWS_EC2_METADATA_DISABLED": "true",
        "PYTHONPATH": source_path + os.pathsep + env.get("PYTHONPATH", ""),
    })
    return subprocess.run(
        [sys.executable, "-m", "cloudscan.cli", *args],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
        timeout=120,
        check=False,
    )

def test_real_process_bare_vs_commands(tmp_path):
    bare = _cli(tmp_path)
    assert bare.returncode == 0 and bare.stderr == ""
    assert_banner(bare.stdout)
    assert "\033" not in bare.stdout  # piped, so no colour
    ver = _cli(tmp_path, "--version")
    assert ver.returncode == 0 and ver.stdout == f"cloudscan {__version__}\n"
    helped = _cli(tmp_path, "--help")
    assert helped.returncode == 0
    assert_no_banner(helped.stdout)
    scanned = _cli(tmp_path, "scan", "--mock", "--no-save")
    assert scanned.returncode == 0 and "90 findings" in scanned.stdout
    assert_no_banner(scanned.stdout)
