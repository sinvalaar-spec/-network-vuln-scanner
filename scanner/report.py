"""
report.py

Generates JSON and simple HTML reports from scan results.
"""

import json
from datetime import datetime, timezone
from pathlib import Path


def build_report_dict(target, resolved_ip, services_with_cves):
    """
    services_with_cves: list of dicts like
        {
          "port": 22, "service": "ssh", "product": "OpenSSH", "version": "8.2p1",
          "banner": "SSH-2.0-OpenSSH_8.2p1",
          "cves": [{"cve_id": "...", "severity": "...", "score": ..., "description": "..."}]
        }
    """
    return {
        "target": target,
        "resolved_ip": resolved_ip,
        "scan_time_utc": datetime.now(timezone.utc).isoformat(),
        "open_services": services_with_cves,
        "total_open_ports": len(services_with_cves),
        "total_cves_found": sum(len(s.get("cves", [])) for s in services_with_cves),
    }


def save_json(report: dict, path: str):
    Path(path).write_text(json.dumps(report, indent=2))


def save_html(report: dict, path: str):
    rows = ""
    for svc in report["open_services"]:
        cve_html = "".join(
            f'<li><b>{c["cve_id"]}</b> ({c["severity"]}, score {c["score"]}) '
            f'- {c["description"][:150]}...</li>'
            for c in svc.get("cves", [])
        ) or "<i>No known CVEs found</i>"

        rows += f"""
        <tr>
          <td>{svc['port']}</td>
          <td>{svc.get('service', '')}</td>
          <td>{svc.get('product', '')} {svc.get('version', '')}</td>
          <td>{svc.get('banner', '')}</td>
          <td><ul>{cve_html}</ul></td>
        </tr>
        """

    html = f"""
    <html>
    <head>
      <title>Scan Report - {report['target']}</title>
      <style>
        body {{ font-family: sans-serif; margin: 2rem; background: #0d1117; color: #c9d1d9; }}
        h1 {{ color: #58a6ff; }}
        table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
        th, td {{ border: 1px solid #30363d; padding: 8px; text-align: left; vertical-align: top; }}
        th {{ background: #161b22; }}
        tr:nth-child(even) {{ background: #161b22; }}
        .summary {{ margin: 1rem 0; }}
      </style>
    </head>
    <body>
      <h1>Vulnerability Scan Report</h1>
      <div class="summary">
        <p><b>Target:</b> {report['target']} ({report['resolved_ip']})</p>
        <p><b>Scan time (UTC):</b> {report['scan_time_utc']}</p>
        <p><b>Open ports:</b> {report['total_open_ports']} |
           <b>CVEs found:</b> {report['total_cves_found']}</p>
      </div>
      <table>
        <tr><th>Port</th><th>Service</th><th>Product/Version</th><th>Banner</th><th>Known CVEs</th></tr>
        {rows}
      </table>
    </body>
    </html>
    """
    Path(path).write_text(html)
