import socket
from unittest.mock import patch

import pytest

from local_net_config_auditor.port_checker import check_ports
from local_net_config_auditor.utils import AuditInputError, parse_ports


def test_parse_ports_and_ranges():
    assert parse_ports("22,80,8000-8002,80") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("spec", ["0", "65536", "abc", "10-2", "1,,2"])
def test_invalid_ports(spec):
    with pytest.raises(AuditInputError):
        parse_ports(spec)


def test_open_port_detection():
    fake = socket.socket
    class FakeSocket:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def settimeout(self, value): pass
        def connect_ex(self, address): return 0
    with patch("local_net_config_auditor.port_checker.inspect_local_listeners", return_value={}), \
         patch("local_net_config_auditor.port_checker.socket.socket", FakeSocket):
        result = check_ports("127.0.0.1", [8000])[0]
    assert result.status == "open"


def test_closed_port_detection():
    class FakeSocket:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def settimeout(self, value): pass
        def connect_ex(self, address): return 111
    with patch("local_net_config_auditor.port_checker.inspect_local_listeners", return_value={}), \
         patch("local_net_config_auditor.port_checker.socket.socket", FakeSocket):
        result = check_ports("127.0.0.1", [80])[0]
    assert result.status == "closed"


def test_timeout_or_unreachable():
    class FakeSocket:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def settimeout(self, value): pass
        def connect_ex(self, address): return 110
    with patch("local_net_config_auditor.port_checker.inspect_local_listeners", return_value={}), \
         patch("local_net_config_auditor.port_checker.socket.socket", FakeSocket):
        result = check_ports("127.0.0.1", [443])[0]
    assert result.status == "filtered_or_unreachable"


def test_wildcard_binding_is_verified_warning():
    class FakeSocket:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def settimeout(self, value): pass
        def connect_ex(self, address): return 0
    with patch("local_net_config_auditor.port_checker.inspect_local_listeners", return_value={5432: ["0.0.0.0"]}), \
         patch("local_net_config_auditor.port_checker.socket.socket", FakeSocket):
        result = check_ports("127.0.0.1", [5432])[0]
    assert result.binding_verified is True
    assert result.severity == "WARN"
