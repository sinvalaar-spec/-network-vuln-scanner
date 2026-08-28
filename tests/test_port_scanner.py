"""
Basic tests for the port scanner module.

These tests spin up a local TCP server on a random free port and confirm
the scanner correctly detects it as open, and detects a closed port as
closed. This avoids scanning any real external host during CI.
"""

import socket
import threading
import time

import pytest

from scanner import port_scanner


@pytest.fixture
def local_open_port():
    """Start a throwaway TCP server on localhost and yield its port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        try:
            server.settimeout(3)
            conn, _ = server.accept()
            conn.sendall(b"TEST-BANNER\r\n")
            conn.close()
        except socket.timeout:
            pass
        finally:
            server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    time.sleep(0.1)  # let the server start listening
    yield port


def test_detects_open_port(local_open_port):
    result = port_scanner.scan(
        "127.0.0.1", ports=[local_open_port], timeout=1.0, grab_banners=True
    )
    assert len(result.open_ports) == 1
    assert result.open_ports[0].port == local_open_port
    assert "TEST-BANNER" in result.open_ports[0].banner


def test_detects_closed_port():
    # Port 1 is virtually always closed/filtered on localhost in test envs
    result = port_scanner.scan("127.0.0.1", ports=[1], timeout=0.5)
    assert len(result.open_ports) == 0


def test_resolve_target_valid():
    ip = port_scanner.resolve_target("localhost")
    assert ip == "127.0.0.1"


def test_resolve_target_invalid():
    with pytest.raises(socket.gaierror):
        port_scanner.resolve_target("this-domain-should-not-exist-12345.invalid")
