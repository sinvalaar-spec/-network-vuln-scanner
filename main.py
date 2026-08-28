#!/usr/bin/env python3
"""
Network Vulnerability Scanner - CLI entry point.

Usage examples:
  python main.py scanme.nmap.org
  python main.py 192.168.1.1 --deep
  python main.py 192.168.1.1 --deep --ports 1-1024 --output report.html

IMPORTANT: Only scan hosts you own or have explicit written permission
to test. Unauthorized scanning may be illegal in your jurisdiction.
See LEGAL.md for details.
"""

import argparse
import json
import sys

from scanner import port_scanner, report
from scanner import cve_lookup
from scanner import cidr_scan
from scanner import diff as diff_module
from scanner import udp_scan

try:
    from scanner import nmap_scan
    NMAP_AVAILABLE = True
except Exception:
    NMAP_AVAILABLE = False


def confirm_authorization(target: str) -> bool:
    print(f"\n[!] You are about to scan: {target}")
    answer = input(
        "    Do you own this system or have explicit written authorization "
        "to test it? [y/N]: "
    ).strip().lower()
    return answer == "y"


def run_basic_scan(target: str, timeout: float):
    print(f"\n[*] Running basic port scan against {target}...")
    result = port_scanner.scan(target, timeout=timeout)
    print(f"[*] Resolved IP: {result.resolved_ip}")
    print(f"[*] Open ports found: {len(result.open_ports)}\n")

    services = []
    for op in result.open_ports:
        print(f"  PORT {op.port:<6} OPEN   banner: {op.banner[:80]}")
        services.append(
            {
                "port": op.port,
                "service": "",
                "product": "",
                "version": "",
                "banner": op.banner,
                "cves": [],
            }
        )
    return result.resolved_ip, services


def run_udp_scan(target: str):
    print(f"\n[*] Running UDP scan against {target} (common ports)...")
    result = udp_scan.scan_udp(target)

    open_count = len(result.open_ports)
    filtered_count = len(result.open_or_filtered_ports)
    print(
        f"[*] {open_count} confirmed open, {filtered_count} open|filtered "
        f"(no response - could be open behind a firewall, or just not answering)\n"
    )

    for r in result.results:
        if r.state == udp_scan.CLOSED:
            continue  # don't clutter output with the (usually long) closed list
        print(f"  PORT {r.port:<6} UDP   {r.state}")

    return result


def run_deep_scan(target: str, ports: str, lookup_cves: bool, detect_os: bool = False):
    if not NMAP_AVAILABLE:
        print(
            "[!] python-nmap / nmap binary not available. "
            "Install with `pip install python-nmap` and `apt install nmap`. "
            "Falling back to basic scan."
        )
        return None

    print(f"\n[*] Running nmap service/version scan against {target}...")
    result = nmap_scan.deep_scan(target, ports=ports, detect_os=detect_os)
    print(f"[*] Open services found: {len(result.services)}\n")

    if detect_os:
        if result.os_matches:
            print("[*] OS detection guesses:")
            for match in result.os_matches[:3]:
                print(f"      {match.name}  (confidence: {match.accuracy}%)")
        else:
            print(
                "[*] OS detection returned no confident match "
                "(often needs root/admin privileges and open+closed ports to work well)."
            )
        print()

    services = []
    for svc in result.services:
        print(
            f"  PORT {svc.port:<6} {svc.service:<12} "
            f"{svc.product} {svc.version}"
        )
        cves = []
        if lookup_cves and svc.cpe_query:
            cves_found = cve_lookup.search_cves(svc.cpe_query)
            for c in cves_found:
                print(f"      -> {c.cve_id} [{c.severity}] score {c.score}")
                cves.append(
                    {
                        "cve_id": c.cve_id,
                        "severity": c.severity,
                        "score": c.score,
                        "description": c.description,
                    }
                )
        services.append(
            {
                "port": svc.port,
                "service": svc.service,
                "product": svc.product,
                "version": svc.version,
                "banner": "",
                "cves": cves,
            }
        )
    return services


def run_range_scan(cidr: str, timeout: float):
    print(f"\n[*] Discovering live hosts in {cidr} (this can take a moment)...")
    result = cidr_scan.scan_cidr(cidr, scan_timeout=timeout)
    print(
        f"[*] Checked {result.total_hosts_checked} addresses, "
        f"{len(result.live_hosts)} host(s) responded.\n"
    )

    all_services_by_host = {}
    for host_result in result.live_hosts:
        print(f"  HOST {host_result.resolved_ip} - {len(host_result.open_ports)} open port(s)")
        services = []
        for op in host_result.open_ports:
            print(f"      PORT {op.port:<6} OPEN   banner: {op.banner[:60]}")
            services.append(
                {
                    "port": op.port,
                    "service": "",
                    "product": "",
                    "version": "",
                    "banner": op.banner,
                    "cves": [],
                }
            )
        all_services_by_host[host_result.resolved_ip] = services

    return all_services_by_host


def confirm_range_authorization(cidr: str) -> bool:
    print(f"\n[!] You are about to scan an entire subnet: {cidr}")
    print("    This will probe every host in the range.")
    answer = input(
        "    Do you own this network or have explicit written authorization "
        "to test it? [y/N]: "
    ).strip().lower()
    return answer == "y"


def main():
    parser = argparse.ArgumentParser(
        description="Educational network vulnerability scanner."
    )
    parser.add_argument(
        "target",
        help="Hostname, IP address, or CIDR range to scan (e.g. 192.168.1.0/24 for a subnet)"
    )
    parser.add_argument(
        "--deep", action="store_true",
        help="Use nmap for service/version detection (requires nmap installed)"
    )
    parser.add_argument(
        "--os-detect", action="store_true",
        help="Also run nmap OS fingerprinting (-O). Requires --deep and root/admin privileges."
    )
    parser.add_argument(
        "--ports", default=None,
        help="Port range for --deep scan, e.g. '1-1024' or '22,80,443'"
    )
    parser.add_argument(
        "--no-cve", action="store_true",
        help="Skip CVE lookups even in deep scan mode"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Per-port timeout in seconds for basic scan (default: 1.0)"
    )
    parser.add_argument(
        "--output", default=None,
        help="Save report to file (.json or .html)"
    )
    parser.add_argument(
        "--udp", action="store_true",
        help="Also run a UDP scan of common UDP ports (DNS, SNMP, NTP, etc.)"
    )
    parser.add_argument(
        "--diff-against", default=None, metavar="OLD_REPORT.json",
        help="Compare this scan against a previous JSON report and show what changed "
             "(new/closed ports, new CVEs). Single-host scans only."
    )
    parser.add_argument(
        "-y", "--yes", action="store_true",
        help="Skip the authorization confirmation prompt (use in CI/your own labs)"
    )
    args = parser.parse_args()

    if args.os_detect and not args.deep:
        parser.error("--os-detect requires --deep")

    is_cidr = "/" in args.target

    if args.diff_against and is_cidr:
        parser.error("--diff-against only supports single-host scans, not CIDR ranges")

    if args.udp and is_cidr:
        parser.error("--udp is not supported with a CIDR range yet; run it against individual hosts instead")

    if is_cidr and args.deep:
        parser.error("--deep is not supported with a CIDR range yet; run it against individual live hosts instead")

    if not args.yes:
        authorized = (
            confirm_range_authorization(args.target)
            if is_cidr else confirm_authorization(args.target)
        )
        if not authorized:
            print("[!] Aborting. Only scan systems/networks you're authorized to test.")
            sys.exit(1)

    if is_cidr:
        services_by_host = run_range_scan(args.target, args.timeout)

        if args.output:
            if args.output.endswith(".html"):
                print("[!] HTML output isn't supported for range scans yet; saving as JSON instead.")
                args.output = args.output.rsplit(".", 1)[0] + ".json"
            combined = {
                "cidr": args.target,
                "hosts": {
                    ip: report.build_report_dict(ip, ip, services)
                    for ip, services in services_by_host.items()
                },
            }
            report.save_json(combined, args.output)
            print(f"\n[*] Report saved to {args.output}")

        print("\n[*] Scan complete.")
        return

    resolved_ip = None
    services = None

    if args.deep:
        services = run_deep_scan(
            args.target, args.ports, lookup_cves=not args.no_cve,
            detect_os=args.os_detect,
        )
        resolved_ip = args.target

    if services is None:
        resolved_ip, services = run_basic_scan(args.target, args.timeout)

    report_dict = report.build_report_dict(args.target, resolved_ip, services)

    if args.udp:
        udp_result = run_udp_scan(args.target)
        report_dict["udp_scan"] = {
            "open_ports": [r.port for r in udp_result.open_ports],
            "open_or_filtered_ports": [r.port for r in udp_result.open_or_filtered_ports],
        }

    if args.diff_against:
        try:
            with open(args.diff_against) as f:
                old_report = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"[!] Could not read --diff-against file '{args.diff_against}': {e}")
        else:
            print(f"\n[*] Diffing against previous scan: {args.diff_against}")
            result_diff = diff_module.diff_reports(old_report, report_dict)
            print(diff_module.format_diff(result_diff))

    if args.output:
        if args.output.endswith(".html"):
            report.save_html(report_dict, args.output)
        else:
            report.save_json(report_dict, args.output)
        print(f"\n[*] Report saved to {args.output}")

    print("\n[*] Scan complete.")


if __name__ == "__main__":
    main()
