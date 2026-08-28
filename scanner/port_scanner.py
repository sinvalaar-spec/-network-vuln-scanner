"""
port_scanner.py

Simple multithreaded TCP connect-scan port scanner.
Uses the socket module directly (no external dependencies) so students
can see exactly how a basic scanner works under the hood before
moving on to the nmap-powered deep scan.
"""

import socket
import concurrent.futures
from dataclasses import dataclass, field
from typing import List


COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
]


@dataclass
class OpenPort:
    port: int
    banner: str = ""


@dataclass
class ScanResult:
    target: str
    resolved_ip: str
    open_ports: List[OpenPort] = field(default_factory=list)


def resolve_target(target: str) -> str:
    """Resolve a hostname to an IP address. Raises socket.gaierror if invalid."""
    return socket.gethostbyname(target)


def _scan_port(ip: str, port: int, timeout: float, grab_banners: bool):
    """Connect once to the port; if open, optionally read a banner from
    that same connection. Using a single connection (rather than one to
    check the port and a second to grab the banner) matters because many
    services only accept one client at a time or behave differently on
    a second connection.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        if result != 0:
            return None

        banner = ""
        if grab_banners:
            try:
                s.settimeout(timeout)
                banner = s.recv(1024).decode(errors="ignore").strip()
            except (socket.timeout, ConnectionResetError, OSError):
                banner = ""

        return OpenPort(port=port, banner=banner)


def scan(
    target: str,
    ports: List[int] = None,
    timeout: float = 1.0,
    max_workers: int = 100,
    grab_banners: bool = True,
) -> ScanResult:
    """Scan `target` across `ports` (defaults to COMMON_PORTS).

    Returns a ScanResult with all open ports found and, optionally,
    a banner string grabbed from each.
    """
    ports = ports or COMMON_PORTS
    ip = resolve_target(target)
    result = ScanResult(target=target, resolved_ip=ip)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_scan_port, ip, port, timeout, grab_banners): port
            for port in ports
        }
        for future in concurrent.futures.as_completed(futures):
            open_port = future.result()
            if open_port:
                result.open_ports.append(open_port)

    result.open_ports.sort(key=lambda p: p.port)
    return result
