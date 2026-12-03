"""Shared validation, severity, and utility functions."""
from __future__ import annotations

import ipaddress
import re
from enum import Enum
from pathlib import Path
from typing import Iterable


class Severity(str, Enum):
    """Finding severity levels used throughout the application."""

    OK = "OK"
    INFO = "INFO"
    WARN = "WARN"
    FAIL = "FAIL"


class AuditInputError(ValueError):
    """Raised when user-supplied audit parameters are invalid."""


def validate_target(target: str, allow_non_loopback: bool = False) -> str:
    """Validate an IP address and enforce the authorized-target guardrail.

    Hostnames are intentionally not accepted: accepting only literal IP
    addresses prevents accidental DNS-based scanning of unrelated systems.
    """
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise AuditInputError(
            "Target must be a literal IPv4 or IPv6 address."
        ) from exc

    if address.is_loopback:
        return str(address)

    if not allow_non_loopback:
        raise AuditInputError(
            "Non-loopback targets require --allow-non-loopback and must be "
            "private or link-local addresses."
        )

    if not (address.is_private or address.is_link_local):
        raise AuditInputError(
            "Only loopback, private, or link-local IP addresses are permitted."
        )
    return str(address)


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse ports such as '22,80,8000-8010'; return unique sorted ports."""
    if port_spec is None or not port_spec.strip():
        return [22, 80, 443, 3000, 5432, 8000, 8080]

    ports: set[int] = set()
    for part in port_spec.split(","):
        item = part.strip()
        if not item:
            raise AuditInputError("Empty item in port specification.")
        if "-" in item:
            if item.count("-") != 1:
                raise AuditInputError(f"Invalid port range: {item}")
            start_text, end_text = item.split("-", 1)
            if not start_text.isdigit() or not end_text.isdigit():
                raise AuditInputError(f"Invalid port range: {item}")
            start, end = int(start_text), int(end_text)
            if start > end:
                raise AuditInputError(f"Port range starts after it ends: {item}")
            if end - start > 1023:
                raise AuditInputError("A single port range may contain at most 1024 ports.")
            ports.update(range(start, end + 1))
        else:
            if not item.isdigit():
                raise AuditInputError(f"Invalid port: {item}")
            ports.add(int(item))

    if not ports:
        raise AuditInputError("At least one port must be specified.")
    if any(port < 1 or port > 65535 for port in ports):
        raise AuditInputError("Ports must be between 1 and 65535.")
    if len(ports) > 2048:
        raise AuditInputError("No more than 2048 ports may be checked in one run.")
    return sorted(ports)


def safe_relative_path(path: Path, base: Path) -> str:
    """Return a project-relative path where possible."""
    try:
        return str(path.resolve().relative_to(base.resolve()))
    except ValueError:
        return path.name


def redact_text(value: str) -> str:
    """Redact common credential assignments in arbitrary text."""
    patterns = [
        r'(?im)^(\s*(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY)[A-Z0-9_]*)\s*[:=]\s*).+$',
        r'(?i)(://[^:/\s]+:)[^@\s]+(@)',
    ]
    result = value
    for pattern in patterns:
        if "://" in pattern:
            result = re.sub(pattern, r"\1[REDACTED]\2", result)
        else:
            result = re.sub(pattern, r"\1[REDACTED]", result)
    return result


def unique(items: Iterable[str]) -> list[str]:
    """Return unique strings while preserving their original order."""
    return list(dict.fromkeys(items))
