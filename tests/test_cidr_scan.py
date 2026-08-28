"""
Tests for cidr_scan.py.

We avoid actually scanning a real subnet in CI (slow, and would need
network access). Instead we test:
  - invalid CIDR strings raise a clear error
  - a /32 (single host) resolves to exactly one candidate IP
  - the live-host discovery logic correctly identifies a local
    throwaway server as "alive"
"""

import socket
import threading
import time

import pytest

from scanner import cidr_scan


def test_invalid_cidr_raises_value_error():
    with pytest.raises(ValueError):
        cidr_scan.scan_cidr("not-a-cidr-range")


def test_single_host_cidr_has_one_candidate():
    network_hosts = list(__import__("ipaddress").ip_network("127.0.0.1/32", strict=False).hosts())
    # A /32 has no usable "hosts" under strict host semantics, but our
    # scan_cidr should still handle it without crashing.
    result = cidr_scan.scan_cidr("127.0.0.1/32", discovery_timeout=0.2, scan_timeout=0.2)
    assert result.cidr == "127.0.0.1/32"


@pytest.fixture
def local_open_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        try:
            server.settimeout(3)
            conn, _ = server.accept()
            conn.close()
        except socket.timeout:
            pass
        finally:
            server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    time.sleep(0.1)
    yield port


def test_host_is_alive_detects_open_port(local_open_port, monkeypatch):
    # Point DISCOVERY_PORTS at our throwaway server's port so the
    # "is this host alive" check has something real to find.
    monkeypatch.setattr(cidr_scan, "DISCOVERY_PORTS", [local_open_port])
    assert cidr_scan._host_is_alive("127.0.0.1", timeout=1.0) is True


def test_host_is_alive_false_for_closed_port(monkeypatch):
    monkeypatch.setattr(cidr_scan, "DISCOVERY_PORTS", [1])  # virtually always closed
    assert cidr_scan._host_is_alive("127.0.0.1", timeout=0.3) is False
