import json
from pathlib import Path

from local_net_config_auditor.config_checker import audit_config_directory


def test_env_placeholder_and_empty_secret_are_redacted(tmp_path: Path):
    (tmp_path / ".env").write_text(
        "API_TOKEN=super-secret-value\nSECRET_KEY=your_secret_here\nDB_PASSWORD=\n",
        encoding="utf-8",
    )
    findings = audit_config_directory(tmp_path)
    rendered = json.dumps([item.to_dict() for item in findings])
    assert "placeholder_secret" in rendered
    assert "empty_secret" in rendered
    assert "super-secret-value" not in rendered
    assert "your_secret_here" not in rendered


def test_wildcard_binding_and_http_warning(tmp_path: Path):
    (tmp_path / "docker-compose.yml").write_text(
        'services:\n  web:\n    ports:\n      - "0.0.0.0:8000:8000"\n    environment:\n      URL: http://localhost\n',
        encoding="utf-8",
    )
    findings = audit_config_directory(tmp_path)
    checks = {item.check for item in findings}
    assert "wildcard_binding" in checks
    assert "plain_http_url" in checks


def test_nginx_missing_headers(tmp_path: Path):
    (tmp_path / "nginx.conf").write_text(
        "server {\n listen 443 ssl;\n}\n", encoding="utf-8"
    )
    findings = audit_config_directory(tmp_path)
    missing = [item for item in findings if item.check == "missing_security_header"]
    assert len(missing) == 5


def test_no_supported_files(tmp_path: Path):
    findings = audit_config_directory(tmp_path)
    assert findings[0].check == "no_supported_files"


def test_missing_directory_raises(tmp_path: Path):
    try:
        audit_config_directory(tmp_path / "missing")
        assert False
    except ValueError:
        assert True
