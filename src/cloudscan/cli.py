"""Command-line interface. Uses exactly the same core (collectors, rules, storage, reports) as the API and dashboard."""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess  # nosec B404
import sys
from collections.abc import Sequence
from importlib import resources as importlib_resources
from pathlib import Path

from . import __version__
from .banner import render_banner, supports_color
from .collectors.mock import MockCollector, builtin_dataset_names
from .config import ScannerConfig
from .exceptions import CloudScanError, ConfigurationError
from .logging_setup import configure_logging
from .models import SEVERITY_ORDER, ScanResult, Severity
from .reporting import FORMATS, write_reports
from .rules import RuleEngine, load_rules
from .rules.config import load_rule_config
from .scanner import run_scan
from .storage import Database

EXIT_OK, EXIT_ERROR, EXIT_THRESHOLD = 0, 1, 2
_COLORS = {"CRITICAL": "31;1", "HIGH": "33;1", "MEDIUM": "33", "LOW": "34", "INFORMATIONAL": "90"}


def _color(text: str, sev: str, enabled: bool) -> str:
    return f"\033[{_COLORS[sev]}m{text}\033[0m" if enabled else text


def format_summary(result: ScanResult, min_severity: Severity = Severity.INFO, color: bool = False) -> str:
    scan = result.scan
    lines: list[str] = []
    if scan.is_mock:
        lines.append(f"MOCK SCAN - sample data ({scan.dataset}), not a real AWS account")
    else:
        lines.append(f"LIVE AWS SCAN (read-only) - account {scan.account_id}, regions {', '.join(scan.regions)}")
    lines.append(f"Scan #{scan.scan_id or '-'}  CloudScan {scan.tool_version}  finished {scan.finished_at:%Y-%m-%d %H:%M:%S} UTC")
    lines.append("")
    lines.append(f"{scan.finding_count} findings across {scan.resource_count} resources. Posture score {scan.posture_score}/100.")
    lines.append("  " + "   ".join(f"{s.label} {scan.severity_counts.get(s.value, 0)}" for s in SEVERITY_ORDER))
    lines.append(f"  New {scan.new_count}   Still open {scan.open_count}   Reopened {scan.reopened_count}   Resolved {scan.resolved_count}"
                 + (f"   Could not verify {scan.unverified_count}" if scan.unverified_count else ""))
    if scan.previous_scan_id is None:
        lines.append("  (first scan of this account; every finding is new)")
    else:
        lines.append(f"  (compared with scan #{scan.previous_scan_id})")
    shown = [f for f in result.findings if f.severity.rank >= min_severity.rank]
    lines.append("")
    for f in shown:
        tag = {"NEW": "NEW ", "REOPENED": "REOP"}.get(f.status.value, "OPEN")
        lines.append(f"{_color(f'{f.severity.value:<13}', f.severity.value, color)} {f.rule_id:<8} [{tag}] {f.title}")
        lines.append(f"{'':<13} {f.resource_name}  ({f.summary})")
    hidden = len(result.findings) - len(shown)
    if hidden:
        lines.append(f"... {hidden} finding(s) below {min_severity.label} hidden")
    if result.resolved:
        lines.append("")
        lines.append("Resolved since the previous scan:")
        for r in result.resolved:
            lines.append(f"  RESOLVED  {r.rule_id:<8} {r.resource_name}  ({r.title})")
    if result.unverified:
        lines.append("")
        lines.append("Could not verify (collection errors):")
        for r in result.unverified:
            lines.append(f"  ?  {r.rule_id:<8} {r.resource_name}")
    if scan.collection_issues:
        lines.append("")
        lines.append("Collection issues (findings for these areas may be incomplete):")
        for i in scan.collection_issues:
            lines.append(f"  {i.service}/{i.operation} {i.kind}: {i.message}")
    if scan.rule_errors:
        lines.append("")
        for e in scan.rule_errors:
            lines.append(f"  Rule error {e.rule_id}: {e.message}")
    lines.append("")
    lines.append("CloudScan never changes cloud resources. Remediation commands in reports are suggestions only.")
    return "\n".join(lines)


def _parse_severity(text: str | Severity) -> Severity:
    if isinstance(text, Severity):  # argparse may pass non-string defaults through `type`
        return text
    try:
        return Severity.parse(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloudscan", description="Read-only cloud security misconfiguration scanner.")
    p.add_argument("--version", action="version", version=f"cloudscan {__version__}")
    p.add_argument("--db", help="SQLite database path (default: $CLOUDSCAN_DB_PATH or ~/.cloudscan/cloudscan.db)")
    p.add_argument("--log-level", help="DEBUG, INFO, WARNING, ERROR")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Run a scan (mock data by default, or a live read-only AWS scan)")
    mode = s.add_mutually_exclusive_group()
    mode.add_argument("--mock", action="store_true", help="Scan bundled sample data (default; needs no credentials)")
    mode.add_argument("--aws", action="store_true", help="Scan a real AWS account with read-only API calls")
    s.add_argument("--dataset", default="insecure", help="Built-in mock dataset name (see 'cloudscan datasets')")
    s.add_argument("--dataset-file", help="Path to your own mock dataset JSON file")
    s.add_argument("--profile", help="AWS profile name (credentials are never stored by CloudScan)")
    s.add_argument("--region", action="append", help="AWS region to scan (repeatable; default: all enabled regions)")
    s.add_argument("--role-arn", help="IAM role to assume for the scan")
    s.add_argument("--external-id", help="External ID for the role")
    s.add_argument("--expect-account", help="12-digit account ID the credentials MUST belong to; aborts before reading anything else if not")
    s.add_argument("--services", help="Comma-separated services to scan (e.g. s3,iam,rds). Others are recorded as skipped, never as resolved")
    s.add_argument("--rule-config", help="JSON file: disabled rules, severity overrides, trusted accounts, exclusions")
    s.add_argument("--no-save", action="store_true", help="Do not store the scan in the history database")
    s.add_argument("--report-dir", help="Write JSON/CSV/HTML reports to this directory")
    s.add_argument("--format", default=",".join(FORMATS), help="Report formats, comma separated (default: all)")
    s.add_argument("--min-severity", type=_parse_severity, default=Severity.INFO, help="Only print findings at or above this severity")
    s.add_argument("--fail-on", type=_parse_severity, help="Exit with status 2 if any finding is at or above this severity")

    h = sub.add_parser("history", help="List previous scans")
    h.add_argument("--limit", type=int, default=20)

    sh = sub.add_parser("show", help="Show a stored scan")
    sh.add_argument("scan_id", type=int)
    sh.add_argument("--min-severity", type=_parse_severity, default=Severity.INFO)

    r = sub.add_parser("report", help="Generate reports for a stored scan")
    r.add_argument("scan_id", type=int)
    r.add_argument("--format", default=",".join(FORMATS))
    r.add_argument("--output-dir")

    sub.add_parser("datasets", help="List built-in mock datasets")
    ru = sub.add_parser("rules", help="List security rules")
    ru.add_argument("--service")
    cp = sub.add_parser("compare", help="Compare two stored scans (new / resolved / unable to verify)")
    cp.add_argument("base", type=int)
    cp.add_argument("target", type=int)
    cp.add_argument("--format", choices=["text", "json", "html"], default="text")
    ex_ = sub.add_parser("executive", help="Executive summary of a stored scan (HTML)")
    ex_.add_argument("scan_id", type=int)
    ex = sub.add_parser("explain", help="Explain one rule in detail")
    ex.add_argument("rule_id")

    a = sub.add_parser("api", help="Run the REST API (binds to 127.0.0.1 by default)")
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=8000)
    d = sub.add_parser("dashboard", help="Launch the Streamlit dashboard")
    d.add_argument("--port", type=int, default=8501)
    d.add_argument("--host", default="127.0.0.1")
    return p


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _guard_bind(what: str, host: str, authenticated: bool) -> None:
    """Never expose the API/dashboard beyond this machine without authentication. The dashboard has no
    authentication of its own, so it may only listen on loopback (use an SSH tunnel or an authenticating reverse proxy)."""
    if host in _LOOPBACK:
        return
    if what == "api" and authenticated:
        print("WARNING: the API is listening on a non-loopback address. Put it behind TLS (reverse proxy); the API key is sent in a header.", file=sys.stderr)
        return
    raise ConfigurationError(
        f"Refusing to bind the {what} to {host!r}: it would be reachable from the network"
        + (" without authentication. Set CLOUDSCAN_API_KEY (16+ chars) first." if what == "api"
           else " and the dashboard has no authentication. Use 127.0.0.1 with an SSH tunnel or an authenticating reverse proxy."))


def _formats(text: str) -> tuple[str, ...]:
    fmts = tuple(x.strip().lower() for x in text.split(",") if x.strip())
    bad = [x for x in fmts if x not in FORMATS]
    if bad or not fmts:
        raise ConfigurationError(f"Unknown report format(s) {bad or text!r}; choose from {', '.join(FORMATS)}")
    return fmts


def _cmd_scan(args: argparse.Namespace, cfg: ScannerConfig, out) -> int:
    fmts = _formats(args.format)
    if args.aws:
        from .collectors.aws import AWSCollector

        collector = AWSCollector(
            profile=args.profile or cfg.aws_profile,
            regions=args.region or list(cfg.aws_regions) or None,
            role_arn=args.role_arn or cfg.aws_role_arn,
            external_id=args.external_id or (cfg.aws_external_id.get_secret_value() if cfg.aws_external_id else None),
            expected_account_id=args.expect_account or cfg.expected_account_id,
            services=[x for x in args.services.split(",") if x.strip()] if args.services else None,
        )
        print("Starting a READ-ONLY scan of a real AWS account. Only Get/List/Describe calls are made.", file=sys.stderr)
    else:
        collector = MockCollector(dataset=args.dataset, path=args.dataset_file)
    db = None if args.no_save else Database(cfg.db_path)
    engine = RuleEngine(config=load_rule_config(args.rule_config or cfg.rule_config_path))
    result = run_scan(collector, db, engine=engine)
    print(format_summary(result, args.min_severity, color=out.isatty() and "NO_COLOR" not in os.environ), file=out)
    if args.report_dir:
        for path in write_reports(result, args.report_dir, fmts):
            print(f"Report written: {path}", file=out)
    if args.fail_on and any(f.severity.rank >= args.fail_on.rank for f in result.findings):
        return EXIT_THRESHOLD
    return EXIT_OK


def _cmd_history(args: argparse.Namespace, cfg: ScannerConfig, out) -> int:
    scans = Database(cfg.db_path).list_scans(args.limit)
    if not scans:
        print("No scans stored yet. Run: cloudscan scan --mock", file=out)
        return EXIT_OK
    print(f"{'ID':>4}  {'Finished (UTC)':<16} {'Source':<6} {'Account':<13} {'Find.':>5} {'Crit':>4} {'High':>4} {'New':>4} {'Open':>4} {'Resolved':>8} {'Score':>5}", file=out)
    for s in scans:
        c = s.severity_counts
        print(f"{s.scan_id:>4}  {s.finished_at:%Y-%m-%d %H:%M} {s.source:<6} {s.account_id or '-':<13} {s.finding_count:>5} "
              f"{c.get('CRITICAL', 0):>4} {c.get('HIGH', 0):>4} {s.new_count:>4} {s.open_count:>4} {s.resolved_count:>8} {s.posture_score:>5}", file=out)
    return EXIT_OK


def _cmd_show(args: argparse.Namespace, cfg: ScannerConfig, out) -> int:
    result = Database(cfg.db_path).get_scan(args.scan_id)
    if result is None:
        print(f"No scan with id {args.scan_id}", file=sys.stderr)
        return EXIT_ERROR
    print(format_summary(result, args.min_severity), file=out)
    return EXIT_OK


def _cmd_report(args: argparse.Namespace, cfg: ScannerConfig, out) -> int:
    fmts = _formats(args.format)
    result = Database(cfg.db_path).get_scan(args.scan_id)
    if result is None:
        print(f"No scan with id {args.scan_id}", file=sys.stderr)
        return EXIT_ERROR
    for path in write_reports(result, args.output_dir or cfg.report_dir, fmts):
        print(f"Report written: {path}", file=out)
    return EXIT_OK


def _cmd_rules(args: argparse.Namespace, out) -> int:
    rules = load_rules()
    if args.service:
        rules = [r for r in rules if r.service.lower() == args.service.lower()]
    for r in rules:
        print(f"{r.id:<8} {r.severity.value:<13} {r.service:<10} {r.title}", file=out)
    print(f"{len(rules)} rule(s)", file=out)
    return EXIT_OK


def _cmd_explain(args: argparse.Namespace, out) -> int:
    rule = RuleEngine().get(args.rule_id.upper())
    if rule is None:
        print(f"Unknown rule {args.rule_id}", file=sys.stderr)
        return EXIT_ERROR
    print(f"{rule.id}  {rule.title}\nSeverity: {rule.severity.label}   Service: {rule.service}\n", file=out)
    print(f"What it checks\n  {rule.description}\n\nWhy it matters\n  {rule.impact}\n", file=out)
    print("Evidence collected\n" + "\n".join(f"  - {e}" for e in rule.evidence_requirements) + "\n", file=out)
    print(f"How to fix\n  {rule.remediation.summary}\n" + "\n".join(f"  {i}. {s}" for i, s in enumerate(rule.remediation.steps, 1)), file=out)
    if rule.remediation.cli_example:
        print(f"\nExample (not run by CloudScan)\n  {rule.remediation.cli_example}", file=out)
    print("\nReferences\n" + "\n".join(f"  - {r.title}: {r.url}" for r in rule.references), file=out)
    return EXIT_OK


def _registered_commands(parser: argparse.ArgumentParser) -> set[str]:
    """Names of the subcommands the parser really registers (so the banner never advertises a missing command)."""
    return {name for action in parser._actions if isinstance(action, argparse._SubParsersAction) for name in action.choices}


def _cmd_banner(parser: argparse.ArgumentParser, out) -> int:
    """Startup banner for a bare `cloudscan`. Local only: no AWS calls, no database, no credentials or account IDs."""
    try:
        rule_count: int | None = len(load_rules())
    except (CloudScanError, OSError, ValueError):  # the banner must never stop the CLI from starting
        rule_count = None
    print(render_banner(__version__, color=supports_color(out), available_commands=_registered_commands(parser),
                        rule_count=rule_count), file=out)
    return EXIT_OK


def main(argv: Sequence[str] | None = None, out=None) -> int:
    out = out or sys.stdout
    parser = _build_parser()
    if not (sys.argv[1:] if argv is None else argv):  # bare `cloudscan`: banner only; every real command is untouched
        return _cmd_banner(parser, out)
    args = parser.parse_args(argv)
    try:
        cfg = ScannerConfig.from_env()
        if args.db:
            cfg = cfg.model_copy(update={"db_path": Path(args.db).expanduser()})
        configure_logging(args.log_level or cfg.log_level)
        cmd = args.command
        if cmd == "scan":
            return _cmd_scan(args, cfg, out)
        if cmd == "history":
            return _cmd_history(args, cfg, out)
        if cmd == "show":
            return _cmd_show(args, cfg, out)
        if cmd == "report":
            return _cmd_report(args, cfg, out)
        if cmd == "datasets":
            print("\n".join(builtin_dataset_names()), file=out)
            return EXIT_OK
        if cmd in ("compare", "executive"):
            from .compare import compare_scans, render_comparison_html, render_executive_html

            db = Database(cfg.db_path)
            if cmd == "executive":
                r = db.get_scan(args.scan_id)
                if r is None:
                    raise ConfigurationError(f"Scan {args.scan_id} not found")
                print(render_executive_html(r), file=out)
                return EXIT_OK
            a, b = db.get_scan(args.base), db.get_scan(args.target)
            if a is None or b is None:
                raise ConfigurationError("Both scans must exist (see 'cloudscan history')")
            c = compare_scans(a, b)
            if args.format == "json":
                print(json.dumps(c, indent=2), file=out)
            elif args.format == "html":
                print(render_comparison_html(c), file=out)
            else:
                print(f"Scans #{args.base} -> #{args.target}: score {c['base_score']} -> {c['target_score']} ({c['score_delta']:+d}); "
                      f"{len(c['new'])} new, {len(c['resolved'])} resolved, {len(c['unable_to_verify'])} unable to verify, {c['persisting']} still open", file=out)
            return EXIT_OK
        if cmd == "rules":
            return _cmd_rules(args, out)
        if cmd == "explain":
            return _cmd_explain(args, out)
        if cmd == "api":
            _guard_bind("api", args.host, authenticated=cfg.api_key is not None)
            import uvicorn

            os.environ["CLOUDSCAN_DB_PATH"] = str(cfg.db_path)
            uvicorn.run("cloudscan.api:create_app", factory=True, host=args.host, port=args.port, log_level="info")
            return EXIT_OK
        if cmd == "dashboard":
            _guard_bind("dashboard", args.host, authenticated=False)
            app = importlib_resources.files("cloudscan.dashboard").joinpath("app.py")
            env = {**os.environ, "CLOUDSCAN_DB_PATH": str(cfg.db_path)}
            # Fixed argument list, shell=False: nothing here is interpreted by a shell.
            return subprocess.call(  # nosec B603
                [sys.executable, "-m", "streamlit", "run", str(app), "--server.port", str(args.port),
                 "--server.address", args.host, "--browser.gatherUsageStats", "false",
                 "--theme.base", "dark", "--theme.primaryColor", "#22d3ee", "--theme.backgroundColor", "#0a0f1c", "--theme.secondaryBackgroundColor", "#111a2e", "--theme.textColor", "#e6edf7"], env=env)
    except CloudScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
    logging.getLogger(__name__).error("Unhandled command %s", args.command)
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
