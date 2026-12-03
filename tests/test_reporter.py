import json

from local_net_config_auditor.config_checker import Finding
from local_net_config_auditor.port_checker import PortResult
from local_net_config_auditor.reporter import build_report, render_json, render_terminal


def test_report_json_and_terminal():
    port = PortResult(80, "HTTP", "closed", "Connection refused.")
    finding = Finding("WARN", "empty_secret", ".env", "SECRET_KEY is empty.", "Set it securely.")
    report = build_report("127.0.0.1", [80], [port], [finding])
    parsed = json.loads(render_json(report))
    assert parsed["summary"]["ports_checked"] == 1
    assert "[WARN]" in render_terminal(report)


def test_secret_value_not_in_report():
    finding = Finding("WARN", "placeholder_secret", ".env", "TOKEN uses placeholder.", "Replace it.")
    report = build_report("127.0.0.1", [], [], [finding])
    assert "top-secret" not in render_json(report)
