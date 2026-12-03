"""Terminal and JSON report generation."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .config_checker import Finding
from .port_checker import PortResult
from .utils import Severity


def build_report(target: str, ports: list[int], port_results: list[PortResult],
                 findings: list[Finding]) -> dict[str, Any]:
    """Build a JSON-safe report; values are already redacted at source."""
    severity_counts = Counter(
        item.severity for item in findings
    )
    severity_counts.update(item.severity for item in port_results)
    return {
        "audit_timestamp": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "checked_ports": ports,
        "ports": [item.to_dict() for item in port_results],
        "configuration_findings": [item.to_dict() for item in findings],
        "summary": {
            "ports_checked": len(port_results),
            "open_ports": sum(item.status == "open" for item in port_results),
            "closed_ports": sum(item.status == "closed" for item in port_results),
            "unreachable_ports": sum(
                item.status == "filtered_or_unreachable" for item in port_results
            ),
            "configuration_findings": len(findings),
            "severity_counts": dict(severity_counts),
        },
    }


def render_terminal(report: dict[str, Any]) -> str:
    """Render a concise, readable terminal report."""
    lines = [
        "LOCAL NETWORK CONFIGURATION AUDITOR",
        f"Target: {report['target']}",
        f"Timestamp: {report['audit_timestamp']}",
        "",
        "PORT AUDIT",
    ]
    if not report["ports"]:
        lines.append("[INFO] No ports selected.")
    for item in report["ports"]:
        marker = {
            "OK": "[OK]", "INFO": "[INFO]", "WARN": "[WARN]", "FAIL": "[FAIL]"
        }.get(item["severity"], "[INFO]")
        lines.append(
            f"{marker} TCP/{item['port']} ({item['service']}): {item['status']} — {item['detail']}"
        )
        if item.get("binding"):
            lines.append(
                f"       Binding: {item['binding']} "
                f"({'verified' if item['binding_verified'] else 'not verified'})"
            )
        if item.get("recommendation"):
            lines.append(f"       Recommendation: {item['recommendation']}")
    lines.append("")
    lines.append("CONFIGURATION AUDIT")
    if not report["configuration_findings"]:
        lines.append("[OK] No configuration findings.")
    for item in report["configuration_findings"]:
        lines.append(
            f"[{item['severity']}] {item['file']} — {item['message']}"
        )
        lines.append(f"       Recommendation: {item['recommendation']}")
    summary = report["summary"]
    lines.extend([
        "",
        "SUMMARY",
        f"Ports checked: {summary['ports_checked']}",
        f"Open: {summary['open_ports']} | Closed: {summary['closed_ports']} "
        f"| Filtered/unreachable: {summary['unreachable_ports']}",
        f"Configuration findings: {summary['configuration_findings']}",
    ])
    return "\n".join(lines)


def render_json(report: dict[str, Any]) -> str:
    """Serialize report as formatted JSON."""
    return json.dumps(report, indent=2, sort_keys=True)
