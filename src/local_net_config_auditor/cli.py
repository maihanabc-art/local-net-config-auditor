from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config_checker import audit_config_directory
from .port_checker import check_ports
from .reporter import build_report, render_json, render_terminal
from .utils import AuditInputError, parse_ports, validate_target


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="local-net-config-auditor",
        description="Defensive TCP port and local project configuration auditor.",
        epilog=(
            "Authorized use only. Non-loopback targets require "
            "--allow-non-loopback and must be private or link-local IPs."
        ),
    )
    parser.add_argument("--target", default="127.0.0.1",
                        help="Literal IP address to check (default: 127.0.0.1).")
    parser.add_argument("--allow-non-loopback", action="store_true",
                        help="Explicitly authorize checks against a private/link-local lab IP.")
    parser.add_argument("--ports", default=None,
                        help="Ports, comma-separated ports, or ranges (e.g. 22,80,8000-8010).")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="TCP connection timeout in seconds (default: 1.0).")
    parser.add_argument("--config-dir", type=Path,
                        help="Optional project directory to inspect.")
    parser.add_argument("--json", action="store_true",
                        help="Print machine-readable JSON instead of terminal output.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def run_audit(args: argparse.Namespace) -> tuple[dict, int]:
    """Run requested checks and return report plus process exit code."""
    target = validate_target(args.target, args.allow_non_loopback)
    ports = parse_ports(args.ports)
    if not 0.05 <= args.timeout <= 10:
        raise AuditInputError("Timeout must be between 0.05 and 10 seconds.")

    port_results = check_ports(target, ports, args.timeout)
    findings = audit_config_directory(args.config_dir) if args.config_dir else []
    report = build_report(target, ports, port_results, findings)

    warning_found = any(
        item.severity in {"WARN", "FAIL"} for item in port_results
    ) or any(item.severity in {"WARN", "FAIL"} for item in findings)
    return report, 1 if warning_found else 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; return documented exit codes."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        report, exit_code = run_audit(args)
        output = render_json(report) if args.json else render_terminal(report)
        print(output)
        return exit_code
    except (AuditInputError, ValueError, OSError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2
