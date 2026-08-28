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
class OSMatch:
    name: str
    accuracy: int  # 0-100, nmap's confidence percentage


@dataclass
class NmapScanResult:
    target: str
    services: List[ServiceInfo] = field(default_factory=list)
    os_matches: List[OSMatch] = field(default_factory=list)


def deep_scan(target: str, ports: str = None, detect_os: bool = False) -> NmapScanResult:
    """Run an nmap -sV scan (service/version detection) against target.

    `ports` is an nmap-style port spec, e.g. "1-1024" or "22,80,443".
    Defaults to nmap's top 1000 ports if not specified.

    If `detect_os=True`, also runs nmap's OS fingerprinting (-O). This
    requires raw socket access, which means the scanner process must be
    running as root/administrator. If nmap can't get a confident match
    it may return zero os_matches - that's normal, not a bug.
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

    if detect_os:
        for match in host_data.get("osmatch", []):
            result.os_matches.append(
                OSMatch(
                    name=match.get("name", "Unknown"),
                    accuracy=int(match.get("accuracy", 0)),
                )
            )
        # Most confident match first
        result.os_matches.sort(key=lambda m: m.accuracy, reverse=True)

    return result
