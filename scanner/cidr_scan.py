"""
cidr_scan.py

Scans an entire subnet (e.g. "192.168.1.0/24") rather than a single
host. Two phases:

  1. Host discovery - quickly find which IPs in the range are alive,
     by attempting a fast connect on a small set of common ports.
  2. Port scan - run the normal port_scanner.scan() against each live
     host found in phase 1.

Splitting it into these two phases matters: a /24 has 254 addresses,
and running a full multi-port scan against every single one (including
hosts that don't exist) would be extremely slow. Discovery first means
we only spend time on hosts that actually respond.
"""

import ipaddress
import concurrent.futures
from dataclasses import dataclass, field
from typing import List

from scanner.port_scanner import scan as scan_host, ScanResult

# Small, fast set of ports used just to check "is this host alive".
DISCOVERY_PORTS = [22, 80, 443, 445, 3389]


@dataclass
class CIDRScanResult:
    cidr: str
    total_hosts_checked: int = 0
    live_hosts: List[ScanResult] = field(default_factory=list)


def _host_is_alive(ip: str, timeout: float) -> bool:
    """Quick check: is anything listening on any of the discovery ports?"""
    result = scan_host(
        ip, ports=DISCOVERY_PORTS, timeout=timeout,
        max_workers=len(DISCOVERY_PORTS), grab_banners=False,
    )
    return len(result.open_ports) > 0


def scan_cidr(
    cidr: str,
    ports: List[int] = None,
    discovery_timeout: float = 0.5,
    scan_timeout: float = 1.0,
    max_concurrent_hosts: int = 20,
) -> CIDRScanResult:
    """Scan every host in a CIDR range (e.g. '192.168.1.0/24').

    Raises ValueError if `cidr` isn't a valid network in CIDR notation.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        raise ValueError(f"'{cidr}' is not a valid CIDR range: {e}")

    all_ips = [str(ip) for ip in network.hosts()]
    result = CIDRScanResult(cidr=cidr, total_hosts_checked=len(all_ips))

    # Phase 1: discovery - which hosts respond at all?
    live_ips = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrent_hosts) as pool:
        futures = {
            pool.submit(_host_is_alive, ip, discovery_timeout): ip
            for ip in all_ips
        }
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            try:
                if future.result():
                    live_ips.append(ip)
            except Exception:
                # Unreachable / firewalled host - not alive, not fatal.
                continue

    # Phase 2: full port scan on each live host.
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrent_hosts) as pool:
        futures = {
            pool.submit(scan_host, ip, ports, scan_timeout): ip
            for ip in live_ips
        }
        for future in concurrent.futures.as_completed(futures):
            try:
                result.live_hosts.append(future.result())
            except Exception:
                continue

    result.live_hosts.sort(key=lambda r: ipaddress.ip_address(r.resolved_ip))
    return result
