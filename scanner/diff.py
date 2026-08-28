"""
diff.py

Compares two JSON scan reports (produced by report.save_json) and
highlights what changed: newly opened ports, ports that closed since
the last scan, and newly discovered CVEs on services that were already
open. This is the kind of thing a real monitoring setup would run on
a schedule to catch configuration drift or new exposures.

Only supports comparing two single-host reports (the ones produced by
report.build_report_dict), not CIDR range reports.
"""

from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class ReportDiff:
    newly_open_ports: List[int] = field(default_factory=list)
    newly_closed_ports: List[int] = field(default_factory=list)
    new_cves_by_port: Dict[int, List[str]] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return bool(
            self.newly_open_ports or self.newly_closed_ports or self.new_cves_by_port
        )


def _services_by_port(report_dict: dict) -> Dict[int, dict]:
    return {svc["port"]: svc for svc in report_dict.get("open_services", [])}


def diff_reports(old_report: dict, new_report: dict) -> ReportDiff:
    """Compare an older report against a newer one for the same host."""
    old_services = _services_by_port(old_report)
    new_services = _services_by_port(new_report)

    old_ports = set(old_services.keys())
    new_ports = set(new_services.keys())

    diff = ReportDiff(
        newly_open_ports=sorted(new_ports - old_ports),
        newly_closed_ports=sorted(old_ports - new_ports),
    )

    # For ports open in both scans, check whether any new CVEs appeared.
    for port in sorted(old_ports & new_ports):
        old_cve_ids = {c["cve_id"] for c in old_services[port].get("cves", [])}
        new_cve_ids = {c["cve_id"] for c in new_services[port].get("cves", [])}
        newly_found = sorted(new_cve_ids - old_cve_ids)
        if newly_found:
            diff.new_cves_by_port[port] = newly_found

    return diff


def format_diff(diff: ReportDiff) -> str:
    """Human-readable summary of a ReportDiff, for CLI output."""
    if not diff.has_changes:
        return "No changes detected since the previous scan."

    lines = []
    if diff.newly_open_ports:
        lines.append(f"New open ports: {', '.join(map(str, diff.newly_open_ports))}")
    if diff.newly_closed_ports:
        lines.append(f"Ports no longer open: {', '.join(map(str, diff.newly_closed_ports))}")
    for port, cve_ids in diff.new_cves_by_port.items():
        lines.append(f"New CVEs on port {port}: {', '.join(cve_ids)}")

    return "\n".join(lines)
