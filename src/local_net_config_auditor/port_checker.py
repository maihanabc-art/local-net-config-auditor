"""Controlled TCP connectivity checks and local listening-socket inspection."""
from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from dataclasses import asdict, dataclass
from typing import Any

from .utils import Severity


SERVICE_NAMES = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    3000: "Development server",
    5432: "PostgreSQL",
    8000: "Development server",
    8080: "Alternative HTTP server",
}
SENSITIVE_PORTS = {22, 3306, 5432, 6379, 27017, 9200}


@dataclass
class PortResult:
    """Result for one TCP port."""

    port: int
    service: str
    status: str
    detail: str
    binding: str | None = None
    binding_verified: bool = False
    severity: str = Severity.INFO.value
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this result."""
        return asdict(self)


def inspect_local_listeners() -> dict[int, list[str]]:
    """Return local listening addresses by port when supported.

    Linux is read from /proc/net/tcp{,6}. Windows uses netstat. macOS uses
    lsof when installed. Failure to inspect is non-fatal and yields an empty
    mapping; callers must not interpret that as proof that no listener exists.
    """
    system = platform.system().lower()
    listeners: dict[int, list[str]] = {}

    def add(port: int, address: str) -> None:
        listeners.setdefault(port, [])
        if address not in listeners[port]:
            listeners[port].append(address)

    try:
        if system == "linux":
            for filename in ("/proc/net/tcp", "/proc/net/tcp6"):
                try:
                    with open(filename, encoding="ascii") as handle:
                        next(handle, None)
                        for line in handle:
                            fields = line.split()
                            if len(fields) < 4 or fields[3] != "0A":
                                continue
                            local = fields[1]
                            address_hex, port_hex = local.split(":")
                            port = int(port_hex, 16)
                            if filename.endswith("tcp6"):
                                raw = bytes.fromhex(address_hex)
                                address = str(ipaddress.IPv6Address(raw))
                            else:
                                raw = bytes.fromhex(address_hex)
                                address = str(ipaddress.IPv4Address(raw[::-1]))
                            add(port, address)
                except OSError:
                    continue
        elif system == "windows":
            output = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True, text=True, timeout=3, check=False,
            ).stdout
            for line in output.splitlines():
                match = re.search(r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING", line, re.I)
                if match:
                    add(int(match.group(2)), match.group(1).strip("[]"))
        elif system == "darwin":
            output = subprocess.run(
                ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
                capture_output=True, text=True, timeout=3, check=False,
            ).stdout
            for line in output.splitlines()[1:]:
                match = re.search(r"\*:(\d+)|(?:\d{1,3}\.){3}\d{1,3}:(\d+)|\[.*?\]:(\d+)", line)
                if match:
                    port = int(next(group for group in match.groups() if group))
                    if "*:" in match.group(0):
                        address = "0.0.0.0"
                    else:
                        address = match.group(0).rsplit(":", 1)[0].strip("[]")
                    add(port, address)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    return listeners


def _binding_risk(addresses: list[str], port: int) -> tuple[str, str, str]:
    """Describe verified local binding risk."""
    wildcard = any(address in {"0.0.0.0", "::"} for address in addresses)
    loopback_only = bool(addresses) and all(
        _is_loopback(address) for address in addresses
    )
    if wildcard:
        return (
            ", ".join(addresses),
            Severity.WARN.value,
            "Restrict the service to 127.0.0.1 or ::1 if remote access is unnecessary.",
        )
    if loopback_only:
        return ", ".join(addresses), Severity.OK.value, "No change required for local-only use."
    if addresses and port in SENSITIVE_PORTS:
        return (
            ", ".join(addresses),
            Severity.WARN.value,
            "Review whether this sensitive service should listen on a network interface.",
        )
    return ", ".join(addresses), Severity.INFO.value, "Review the binding if network access is not intended."


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def check_ports(target: str, ports: list[int], timeout: float = 1.0) -> list[PortResult]:
    """Check TCP connectivity and annotate results with local binding data."""
    listeners = inspect_local_listeners()
    results: list[PortResult] = []

    for port in ports:
        service = SERVICE_NAMES.get(port, "Unknown service")
        try:
            with socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET,
                               socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                code = sock.connect_ex((target, port))
            if code == 0:
                status, detail = "open", "TCP connection succeeded."
            elif code in {socket.timeout.errno if hasattr(socket.timeout, "errno") else -1}:
                status, detail = "filtered_or_unreachable", "Connection timed out."
            elif code in {111, 10061, 61}:  # Linux, Windows, macOS connection refused
                status, detail = "closed", "Connection was actively refused."
            else:
                status, detail = "filtered_or_unreachable", f"Connection failed (socket error {code})."
        except (OSError, OverflowError) as exc:
            status, detail = "filtered_or_unreachable", f"Connection could not be completed: {exc.__class__.__name__}."

        binding = None
        verified = False
        severity = Severity.INFO.value
        recommendation = ""
        local_addresses = listeners.get(port, [])
        if local_addresses:
            binding, severity, recommendation = _binding_risk(local_addresses, port)
            verified = True
        elif status == "open" and target in {"127.0.0.1", "::1"}:
            detail += " No local binding data was available from the operating system."
        if status == "open" and severity == Severity.INFO.value:
            severity = Severity.WARN.value
            recommendation = "Confirm that this service is expected and properly secured."
        results.append(PortResult(
            port, service, status, detail, binding, verified, severity, recommendation
        ))
    return results
