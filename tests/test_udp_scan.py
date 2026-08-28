"""
Tests for udp_scan.py.

We spin up a local UDP "echo" server to test the OPEN classification,
and rely on an unbound port to test the CLOSED classification (the OS
will send back ICMP port-unreachable for a UDP packet to a closed
local port, which Python surfaces as ConnectionRefusedError).

We don't test the OPEN_FILTERED path directly since reliably producing
"silence" without a real firewall is environment-dependent - it's
covered implicitly by the fact that _probe_port has a socket.timeout
except clause returning that state.
"""

import socket
import threading
import time

import pytest

from scanner import udp_scan


@pytest.fixture
def local_udp_echo_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve():
        try:
            server.settimeout(3)
            data, addr = server.recvfrom(1024)
            server.sendto(b"pong", addr)
        except socket.timeout:
            pass
        finally:
            server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    time.sleep(0.1)
    yield port


def test_open_udp_port_detected(local_udp_echo_port):
    result = udp_scan._probe_port("127.0.0.1", local_udp_echo_port, timeout=1.5)
    assert result.state == udp_scan.OPEN
    assert result.port == local_udp_echo_port


def test_closed_udp_port_detected():
    # Bind and immediately close a socket to reserve then free a port
    # that's very unlikely to have anything listening on it.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    result = udp_scan._probe_port("127.0.0.1", port, timeout=1.0)
    # Depending on OS/firewall config this is usually CLOSED (ICMP
    # unreachable) but some CI sandboxes silently drop it instead.
    assert result.state in (udp_scan.CLOSED, udp_scan.OPEN_FILTERED)


def test_scan_udp_returns_sorted_results(local_udp_echo_port):
    result = udp_scan.scan_udp(
        "127.0.0.1", ports=[local_udp_echo_port, 1], timeout=1.0
    )
    assert result.resolved_ip == "127.0.0.1"
    ports_scanned = [r.port for r in result.results]
    assert ports_scanned == sorted(ports_scanned)
    assert local_udp_echo_port in [p.port for p in result.open_ports]


def test_open_ports_property_excludes_filtered():
    result = udp_scan.UDPScanResult(target="x", resolved_ip="127.0.0.1")
    result.results = [
        udp_scan.UDPPortResult(port=53, state=udp_scan.OPEN),
        udp_scan.UDPPortResult(port=123, state=udp_scan.OPEN_FILTERED),
        udp_scan.UDPPortResult(port=161, state=udp_scan.CLOSED),
    ]
    assert [p.port for p in result.open_ports] == [53]
    assert [p.port for p in result.open_or_filtered_ports] == [123]
