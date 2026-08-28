"""
udp_scan.py

UDP port scanning. This works very differently from the TCP scanner:
UDP has no handshake, so there's no reliable "connect succeeded" signal.
Instead we send a small probe packet to each port and classify based on
what (if anything) comes back:

  - We get a response back on the socket        -> OPEN
  - The OS tells us the port refused it (ICMP
    "port unreachable", surfaced as a Python
    ConnectionRefusedError on most platforms)   -> CLOSED
  - We get nothing at all within the timeout     -> OPEN|FILTERED
    (this is the honest, ambiguous case: the port could be open and
    just not responding to an empty/generic probe, or a firewall could
    be silently dropping the packet. nmap has the same limitation.)

Because of this ambiguity, UDP scans are inherently slower and less
precise than TCP scans, and take one send+wait cycle per port rather
than being resolvable with a single instant connect() like TCP.
"""

import socket
import concurrent.futures
from dataclasses import dataclass, field
from typing import List

# A handful of UDP services worth checking by default. Full 65535-port
# UDP sweeps are slow and rarely necessary for a learning project.
COMMON_UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1900]

OPEN = "open"
CLOSED = "closed"
OPEN_FILTERED = "open|filtered"


@dataclass
class UDPPortResult:
    port: int
    state: str  # one of OPEN, CLOSED, OPEN_FILTERED


@dataclass
class UDPScanResult:
    target: str
    resolved_ip: str
    results: List[UDPPortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> List[UDPPortResult]:
        """Ports we're reasonably confident are open (excludes the
        ambiguous open|filtered bucket)."""
        return [r for r in self.results if r.state == OPEN]

    @property
    def open_or_filtered_ports(self) -> List[UDPPortResult]:
        return [r for r in self.results if r.state == OPEN_FILTERED]


def _probe_port(ip: str, port: int, timeout: float) -> UDPPortResult:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(b"", (ip, port))
            s.recvfrom(1024)
            return UDPPortResult(port=port, state=OPEN)
        except ConnectionRefusedError:
            return UDPPortResult(port=port, state=CLOSED)
        except socket.timeout:
            return UDPPortResult(port=port, state=OPEN_FILTERED)
        except OSError:
            # Some platforms surface ICMP unreachable as a generic OSError
            # rather than ConnectionRefusedError - treat the same way.
            return UDPPortResult(port=port, state=CLOSED)


def scan_udp(
    target: str,
    ports: List[int] = None,
    timeout: float = 1.5,
    max_workers: int = 50,
) -> UDPScanResult:
    """UDP-scan `target` across `ports` (defaults to COMMON_UDP_PORTS).

    Note: timeout defaults higher than the TCP scanner's, since UDP
    responses (and the ICMP unreachable messages that signal "closed")
    are often slower and less reliable than a TCP handshake.
    """
    ports = ports or COMMON_UDP_PORTS
    ip = socket.gethostbyname(target)
    result = UDPScanResult(target=target, resolved_ip=ip)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_probe_port, ip, port, timeout) for port in ports]
        for future in concurrent.futures.as_completed(futures):
            result.results.append(future.result())

    result.results.sort(key=lambda r: r.port)
    return result
