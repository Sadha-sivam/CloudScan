"""Startup banner shown when CloudScan is run with no arguments.

Presentation only: this module reads nothing from AWS, the network, the database or the scanner configuration, and
prints no account identifiers or credentials. The logo is plain ASCII so it renders on any console encoding.
"""

from __future__ import annotations

import os
from collections.abc import Collection, Mapping
from typing import TextIO

LOGO: tuple[str, ...] = (
    r"  ____ _     ___  _   _ ____  ____   ____    _    _   _",
    r" / ___| |   / _ \| | | |  _ \/ ___| / ___|  / \  | \ | |",
    r"| |   | |  | | | | | | | | | \___ \| |     / _ \ |  \| |",
    r"| |___| |__| |_| | |_| | |_| |___) | |___ / ___ \| |\  |",
    r" \____|_____\___/ \___/|____/|____/ \____/_/   \_\_| \_|",
)
PRODUCT = "AWS CLOUD SECURITY SCANNER"
TAGLINE = "Discover. Analyze. Secure."

# Commands worth advertising, in display order. A command is only listed if the CLI really registers it.
FEATURED_COMMANDS: tuple[tuple[str, str], ...] = (
    ("scan", "Run a scan (sample data by default, or read-only AWS)"),
    ("history", "List previous scans"),
    ("report", "Generate JSON / CSV / HTML reports for a stored scan"),
    ("rules", "List the security rules"),
    ("compare", "Compare two stored scans"),
    ("explain", "Explain one rule in detail"),
    ("dashboard", "Launch the local web dashboard"),
)

_RESET = "\033[0m"
# Basic 16-colour SGR codes only, so they work on every ANSI terminal. One entry per logo line (top to bottom).
_LOGO_CODES = ("96;1", "96", "36", "94", "34")
_STYLE = {"product": "97;1", "tagline": "36", "rule": "90", "info": "36;1", "ok": "32;1", "ready": "30;42;1",
          "command": "36;1", "dim": "90", "text": "0"}
_WIDTH = 62


def supports_color(stream: TextIO, environ: Mapping[str, str] | None = None, platform: str | None = None) -> bool:
    """True if ANSI colour should be used for `stream`. Honours NO_COLOR, FORCE_COLOR and TERM=dumb; never colours pipes/files."""
    env = os.environ if environ is None else environ
    if env.get("NO_COLOR"):
        return False
    force = env.get("FORCE_COLOR", "")
    if force and force != "0":
        return True
    if env.get("TERM") == "dumb":
        return False
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):  # not a real stream, or already closed
        return False
    if (platform or os.name) == "nt":  # legacy Windows consoles do not interpret ANSI; modern terminals announce themselves
        return bool(env.get("WT_SESSION") or env.get("ANSICON") or env.get("ConEmuANSI") == "ON" or env.get("TERM"))
    return True


def render_banner(
    version: str,
    *,
    color: bool = False,
    available_commands: Collection[str] | None = None,
    rule_count: int | None = None,
) -> str:
    """Build the banner text. `available_commands` limits the command list to commands that exist (None = list all featured)."""

    def paint(text: str, style: str) -> str:
        return f"\033[{_STYLE[style]}m{text}{_RESET}" if color else text

    rule = paint("  " + "-" * _WIDTH, "rule")
    lines: list[str] = [""]
    for i, row in enumerate(LOGO):
        lines.append(f"\033[{_LOGO_CODES[i]}m{row}{_RESET}" if color else row)
    lines += ["", f"  {paint(PRODUCT, 'product')}", f"  {paint(TAGLINE, 'tagline')}", rule]
    lines.append(f"  {paint('[*]', 'info')} Initializing CloudScan {paint('v' + version, 'product')}")
    if rule_count is not None:
        lines.append(f"  {paint('[*]', 'info')} Rule engine loaded: {rule_count} security rules")
    lines.append(f"  {paint('[*]', 'info')} Mode: read-only (CloudScan never changes cloud resources)")
    ready = paint(" READY ", "ready") if color else "[ READY ]"  # coloured: green badge; plain: bracketed
    lines.append(f"  {paint('[+]', 'ok')} Status: {ready}")
    lines.append(rule)

    shown = [(n, d) for n, d in FEATURED_COMMANDS if available_commands is None or n in available_commands]
    if shown:
        lines += ["", f"  {paint('Commands', 'product')}"]
        width = max(len(n) for n, _ in shown)
        lines += [f"    {paint(n.ljust(width), 'command')}  {d}" for n, d in shown]
    lines.append("")
    if available_commands is None or "scan" in available_commands:
        lines.append(f"  {paint('Quick start:', 'dim')} cloudscan scan --mock   {paint('(sample data, no credentials needed)', 'dim')}")
    lines.append(f"  {paint('Help:       ', 'dim')} cloudscan --help")
    lines.append("")
    return "\n".join(lines)
