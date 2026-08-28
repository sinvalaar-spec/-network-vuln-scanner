"""
nmap_scan.py

Wraps python-nmap to run a service/version detection scan (-sV) and,
optionally, OS detection (-O, requires root/admin).

This gives you far richer data than the raw-socket scanner:
- service name (http, ssh, etc.)
- product + version string (e.g. "OpenSSH 8.2p1")
- which is exactly what we need to feed into the CVE lookup step.

Requires: nmap installed on the system (`apt install nmap` / `brew install nmap`)
          pip install python-nmap
"""

from dataclasses import dataclass, field
from typing import List

try:
    import nmap
except ImportError:
    nmap = None


@dataclass
class ServiceInfo:
    port: int
    protocol: str
    state: str
    service: str
    product: str = ""
    version: str = ""

    @property
    def cpe_query(self) -> str:
        """Best-effort 'product version' string to use for CVE search."""
        return f"{self.product} {self.version}".strip()


@dataclass
class NmapScanResult:
    target: str
    services: List[ServiceInfo] = field(default_factory=list)


def deep_scan(target: str, ports: str = None, detect_os: bool = False) -> NmapScanResult:
    """Run an nmap -sV scan (service/version detection) against target.

    `ports` is an nmap-style port spec, e.g. "1-1024" or "22,80,443".
    Defaults to nmap's top 1000 ports if not specified.
    """
    if nmap is None:
        raise RuntimeError(
            "python-nmap is not installed. Run: pip install python-nmap "
            "(and make sure the `nmap` binary is installed on your system)."
        )

    scanner = nmap.PortScanner()
    arguments = "-sV"
    if detect_os:
        arguments += " -O"

    scanner.scan(hosts=target, ports=ports, arguments=arguments)

    result = NmapScanResult(target=target)
    if target not in scanner.all_hosts():
        return result

    host_data = scanner[target]
    for proto in host_data.all_protocols():
        for port, data in host_data[proto].items():
            if data.get("state") != "open":
                continue
            result.services.append(
                ServiceInfo(
                    port=port,
                    protocol=proto,
                    state=data.get("state", ""),
                    service=data.get("name", ""),
                    product=data.get("product", ""),
                    version=data.get("version", ""),
                )
            )

    result.services.sort(key=lambda s: s.port)
    return result
