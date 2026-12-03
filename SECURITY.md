# Security Policy

## Authorized use only

`local-net-config-auditor` is a defensive auditing utility. Use it only on
localhost, systems you own, or private/link-local laboratory systems for which
you have explicit permission. You are responsible for obtaining authorization
before testing any non-loopback system.

The default target is `127.0.0.1`. A non-loopback target requires the explicit
`--allow-non-loopback` option and must be a private or link-local IP address.
Public IP addresses and hostnames are rejected.

## Supported environments

The tool is intended for local development machines and isolated labs. Local
socket binding inspection uses `/proc/net` on Linux, `netstat` on Windows, and
`lsof` on macOS when available. Binding inspection may be unavailable or
incomplete depending on operating-system permissions and tools installed.

## Prohibited activity

Do not use this project for unauthorized scanning, network discovery,
exploitation, brute force, credential harvesting, stealth activity, or denial
of service. The project does not implement these capabilities.

## Sensitive information

Do not commit real `.env` files, passwords, API keys, tokens, private keys, or
other credentials. The auditor reports variable names and finding locations,
not discovered secret values. It does not transmit or persist discovered
secrets. Treat source configuration files as sensitive and protect access to
your working environment.

## Reporting vulnerabilities

Please report security defects privately to the repository maintainer rather
than publishing exploit details in an issue. Include the affected version,
reproduction steps limited to an authorized test environment, and potential
impact. Do not include real credentials or personal data.

## Known limitations

This is a basic defensive configuration auditor, not a vulnerability scanner.
TCP results cannot reliably distinguish filtering from routing failures.
A successful TCP connection does not identify the listening interface.
Configuration parsing is intentionally lightweight and does not fully evaluate
Docker Compose interpolation, Nginx inheritance, runtime container state, or
all possible secret formats. Findings require human review.
