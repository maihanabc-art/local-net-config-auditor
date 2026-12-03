# Local Network Configuration Auditor

A beginner-friendly Python command-line tool for auditing TCP port exposure and
common configuration hygiene issues on authorized local development machines
and laboratory environments.

## Project overview

`local-net-config-auditor` combines controlled TCP connectivity checks with
read-only inspection of supported project configuration files. It produces
readable terminal findings or a structured JSON report.

This project demonstrates Python modular architecture, TCP/IP fundamentals,
local socket inspection, defensive configuration review, test automation, and
secure reporting practices.

## Key features

- TCP port checks using Python's standard `socket` library.
- Default target `127.0.0.1` and a conservative default port list.
- Individual ports, comma-separated lists, and ranges.
- Platform-aware local listening socket inspection where supported.
- Separate indication of verified binding data and inferred risks.
- `.env`, Docker Compose, and selected Nginx configuration checks.
- Placeholder and empty secret detection without printing secret values.
- Contextual plain-HTTP and missing-security-header findings.
- Terminal and JSON reporting with severity summaries.
- Unit tests that do not require external network access.

## Security and authorized-use disclaimer

Use this tool only on localhost, systems you own, or private/link-local lab
systems for which you have explicit permission. Non-loopback targets require
`--allow-non-loopback`; public IPs and hostnames are rejected. Unauthorized
scanning or testing is prohibited. The tool does not exploit services, perform
brute force, harvest credentials, or conduct stealth scanning.

See [SECURITY.md](SECURITY.md) before use.

## Technology stack

- Python 3.10+
- Python standard library: `argparse`, `socket`, `ipaddress`, `json`, `pathlib`,
  `subprocess`, `re`, and related modules.
- `pytest` for development tests only.

No third-party runtime dependency is required.

## Repository structure

```text
local-net-config-auditor/
├── main.py
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── .gitignore
├── .env.example
├── src/local_net_config_auditor/
│   ├── __init__.py
│   ├── cli.py
│   ├── port_checker.py
│   ├── config_checker.py
│   ├── reporter.py
│   └── utils.py
├── tests/
└── sample_project/
```

## System requirements

- Python 3.10 or newer.
- Windows, Linux, or macOS.
- Permission to inspect local socket information may vary by platform.
- `pytest` is needed only to run the test suite.

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/local-net-config-auditor.git
cd local-net-config-auditor
```

Create and activate a virtual environment.

**Windows PowerShell**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install test tooling:

```bash
python -m pip install -r requirements.txt
```

The application itself uses only the Python standard library.

## Running the application

Run the default localhost audit:

```bash
python main.py
```

Check selected ports:

```bash
python main.py --target 127.0.0.1 --ports 22,80,443,3000,5432
```

Check a limited range:

```bash
python main.py --target 127.0.0.1 --ports 1-100 --timeout 2
```

Inspect the included demonstration project:

```bash
python main.py --config-dir ./sample_project
```

Generate JSON:

```bash
python main.py --json --config-dir ./sample_project
```

A private or link-local lab address can be used only when you own it or have
explicit permission:

```bash
python main.py --target 192.168.1.20 --allow-non-loopback --ports 22,80
```

The tool rejects public IP addresses and hostnames. The explicit flag is an
authorization acknowledgement, not proof of permission.

## CLI options

| Option | Description |
|---|---|
| `--target` | Literal IP address; defaults to `127.0.0.1` |
| `--allow-non-loopback` | Required for private/link-local lab IPs |
| `--ports` | Port list or ranges |
| `--timeout` | TCP timeout from 0.05 to 10 seconds |
| `--config-dir` | Directory to inspect |
| `--json` | Emit JSON instead of terminal output |
| `--version` | Display version |
| `--help` | Display help |

Default ports: 22, 80, 443, 3000, 5432, 8000, and 8080.

## Sample terminal output

Output depends on services running on your machine. A typical result looks like:

```text
LOCAL NETWORK CONFIGURATION AUDITOR
Target: 127.0.0.1

PORT AUDIT
[INFO] TCP/22 (SSH): closed — Connection was actively refused.
[INFO] TCP/80 (HTTP): closed — Connection was actively refused.

CONFIGURATION AUDIT
[WARN] docker-compose.yml — Possible wildcard network binding found.
       Recommendation: If local-only, bind to 127.0.0.1.

SUMMARY
Ports checked: 2
Open: 0 | Closed: 2 | Filtered/unreachable: 0
Configuration findings: 1
```

This is illustrative output, not a claim about your computer.

## JSON report example

The actual report includes a timestamp, checked ports, status details,
available binding information, findings, recommendations, and summary counts.
For example:

```json
{
  "target": "127.0.0.1",
  "checked_ports": [80],
  "ports": [
    {
      "port": 80,
      "service": "HTTP",
      "status": "closed",
      "binding": null,
      "binding_verified": false,
      "severity": "INFO"
    }
  ],
  "configuration_findings": [],
  "summary": {
    "ports_checked": 1,
    "open_ports": 0,
    "closed_ports": 1,
    "unreachable_ports": 0,
    "configuration_findings": 0
  }
}
```

The real report also contains `audit_timestamp`, detailed messages,
recommendations, and severity counts. Secret values are not included.

## Running unit tests

From the repository root:

```bash
python -m pytest -v
```

Tests use mocks and temporary files. They do not connect to external networks
or require real credentials.

## Understanding audit results

- **OK**: No issue detected by that check.
- **INFO**: Contextual information or a review suggestion.
- **WARN**: A potential security concern requiring human review.
- **FAIL**: An execution or serious validation failure.

Port states:

- `open`: TCP connection succeeded.
- `closed`: the target actively refused the connection.
- `filtered_or_unreachable`: timeout or another connection failure; this does
  not prove that a firewall is filtering traffic.

Binding information is marked verified only when obtained from local operating
system socket data. A TCP connection test alone cannot determine whether a
service listens on `127.0.0.1`, `0.0.0.0`, or another interface.

## Limitations and known issues

- Configuration parsing uses targeted text checks, not complete YAML or Nginx
  semantic parsing.
- Docker Compose port publishing and wildcard-binding findings need human
  review; the auditor does not query Docker runtime state.
- Nginx security-header checks inspect supported `add_header` directives and
  cannot resolve all inheritance or conditional behavior.
- HTTP may be appropriate for localhost, health checks, or internal test
  environments; context matters.
- Socket inspection depends on platform facilities and permissions.
- A port that times out may be filtered, unreachable, or affected by routing.
- The tool does not assess vulnerabilities in the software behind an open port.

This is a basic defensive auditing tool, not a replacement for professional
vulnerability assessment, comprehensive network monitoring, or penetration
testing platforms.

## Future improvements

- Structured YAML parsing with a minimal optional dependency.
- Additional Apache and Caddy configuration checks.
- More complete Windows/macOS socket inspection.
- SARIF output and configurable policy profiles.
- CI workflow and code-quality checks.
- Optional report file output with restrictive file permissions.

## Contribution guidelines

Contributions are welcome. Please open an issue describing the proposed change,
keep changes focused, add tests, avoid introducing secrets, and preserve the
authorized-use restrictions. Run `python -m pytest -v` before submitting a
pull request.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).
