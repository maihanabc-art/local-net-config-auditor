"""Read-only checks for common project configuration and environment hygiene."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .utils import Severity, safe_relative_path


PLACEHOLDERS = {
    "", "password", "changeme", "change_me", "your_secret_here",
    "example", "123456", "secret", "your_password", "replace_me",
}
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)", re.I)
HEADER_NAMES = {
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "content-security-policy": "Content-Security-Policy",
    "referrer-policy": "Referrer-Policy",
}


@dataclass
class Finding:
    """A redacted configuration finding."""

    severity: str
    check: str
    file: str
    message: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding without configuration values."""
        return asdict(self)


def _finding(severity: Severity, check: str, path: Path, base: Path,
             message: str, recommendation: str) -> Finding:
    return Finding(severity.value, check, safe_relative_path(path, base),
                   message, recommendation)


def _parse_env(path: Path, base: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [_finding(Severity.WARN, "file_read", path, base,
                         "Configuration file could not be read.",
                         "Check file permissions and encoding.")]
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key, value = key.strip(), value.strip().strip("\"'")
        if SECRET_KEY_RE.search(key):
            if not value:
                findings.append(_finding(
                    Severity.WARN, "empty_secret", path, base,
                    f"Potential secret variable '{key}' is empty (line {number}).",
                    "Provide the secret through a secure environment mechanism; do not commit real credentials."
                ))
            elif value.lower() in PLACEHOLDERS or any(
                marker in value.lower() for marker in ("your_secret", "changeme", "example")
            ):
                findings.append(_finding(
                    Severity.WARN, "placeholder_secret", path, base,
                    f"Potential secret variable '{key}' uses a placeholder (line {number}).",
                    "Replace the placeholder outside version control and keep real secrets out of Git."
                ))
    return findings


def _inspect_text_file(path: Path, base: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [_finding(Severity.WARN, "file_read", path, base,
                         "Configuration file could not be read.",
                         "Check file permissions and encoding.")]

    lower_name = path.name.lower()
    is_nginx = lower_name.endswith(".conf") or "nginx" in lower_name
    for number, line in enumerate(content.splitlines(), start=1):
        # Docker Compose and common server directives.
        if re.search(r"(?:0\.0\.0\.0|['\"]?::['\"]?)", line):
            if re.search(r"(?:ports|listen|host|bind|address|0\.0\.0\.0|::)", line, re.I):
                findings.append(_finding(
                    Severity.WARN, "wildcard_binding", path, base,
                    f"Possible wildcard network binding found (line {number}).",
                    "If the service is intended to be local-only, bind it to 127.0.0.1; verify the effective runtime configuration."
                ))
        # Explicit published ports without a loopback host can expose containers.
        if re.search(r"^\s*-\s*[\"']?\d{1,5}:\d{1,5}", line):
            findings.append(_finding(
                Severity.INFO, "published_container_port", path, base,
                f"Container port publishing is configured (line {number}); host binding was not explicit.",
                "For local-only services, use an explicit 127.0.0.1 host binding such as 127.0.0.1:8000:8000."
            ))
        if re.search(r"\bhttp://", line, re.I):
            findings.append(_finding(
                Severity.INFO, "plain_http_url", path, base,
                f"Plain HTTP URL found (line {number}); this may be intentional for local development.",
                "Use HTTPS for production or sensitive traffic; assess the URL's context before changing it."
            ))

    if is_nginx:
        configured = {
            match.group(1).lower()
            for match in re.finditer(
                r"(?im)^\s*add_header\s+([A-Za-z0-9-]+)\b", content
            )
        }
        # Only make contextual recommendations: HSTS is meaningful on HTTPS
        # virtual hosts; the remaining headers are commonly relevant to web apps.
        for key, display in HEADER_NAMES.items():
            if key == "strict-transport-security" and not re.search(
                r"(?im)^\s*listen\s+.*ssl", content
            ):
                continue
            if key not in configured:
                findings.append(_finding(
                    Severity.INFO, "missing_security_header", path, base,
                    f"{display} was not found in the supported Nginx add_header directives.",
                    f"Review whether {display} is appropriate for this server and configure it where applicable."
                ))
    return findings


def audit_config_directory(directory: str | Path) -> list[Finding]:
    """Inspect explicitly supported configuration files under a project folder."""
    base = Path(directory).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Configuration directory does not exist or is not a directory: {directory}")

    supported: list[Path] = []
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name in {".env", ".env.example", "docker-compose.yml", "docker-compose.yaml"}:
            supported.append(path)
        elif name.endswith(".conf") and (
            "nginx" in name or name in {"default.conf", "httpd.conf", "apache.conf"}
        ):
            supported.append(path)

    findings: list[Finding] = []
    for path in sorted(supported):
        if path.name.lower() in {".env", ".env.example"}:
            findings.extend(_parse_env(path, base))
        else:
            findings.extend(_inspect_text_file(path, base))
    if not supported:
        findings.append(Finding(
            Severity.INFO.value, "no_supported_files", ".",
            "No supported configuration files were found.",
            "Add a supported .env, Docker Compose, or web-server configuration file if you want it inspected."
        ))
    return findings
