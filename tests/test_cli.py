import json
from argparse import Namespace
from unittest.mock import patch

import pytest

from local_net_config_auditor.cli import build_parser, main, run_audit
from local_net_config_auditor.utils import AuditInputError, validate_target


def test_default_arguments():
    args = build_parser().parse_args([])
    assert args.target == "127.0.0.1"
    assert args.timeout == 1.0


def test_non_loopback_requires_explicit_authorization():
    with pytest.raises(AuditInputError):
        validate_target("192.168.1.10")
    assert validate_target("192.168.1.10", True) == "192.168.1.10"


def test_public_target_rejected_even_with_flag():
    with pytest.raises(AuditInputError):
        validate_target("8.8.8.8", True)


def test_invalid_timeout_returns_execution_error(capsys):
    code = main(["--timeout", "0"])
    assert code == 2
    assert "[FAIL]" in capsys.readouterr().err


def test_json_output_and_exit_code(capsys):
    with patch("local_net_config_auditor.cli.check_ports", return_value=[]):
        code = main(["--json", "--ports", "80"])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["target"] == "127.0.0.1"
