"""
Tests for diff.py - comparing two scan reports.
"""

from scanner.diff import diff_reports, format_diff, ReportDiff


def _report(ports_with_cves):
    """Build a minimal report dict.
    ports_with_cves: {port: [cve_id, ...]}
    """
    return {
        "open_services": [
            {
                "port": port,
                "service": "",
                "product": "",
                "version": "",
                "cves": [{"cve_id": cid, "severity": "HIGH", "score": 7.0, "description": ""} for cid in cves],
            }
            for port, cves in ports_with_cves.items()
        ]
    }


def test_detects_newly_open_port():
    old = _report({22: []})
    new = _report({22: [], 80: []})
    result = diff_reports(old, new)
    assert result.newly_open_ports == [80]
    assert result.newly_closed_ports == []


def test_detects_newly_closed_port():
    old = _report({22: [], 8080: []})
    new = _report({22: []})
    result = diff_reports(old, new)
    assert result.newly_closed_ports == [8080]
    assert result.newly_open_ports == []


def test_detects_new_cve_on_existing_port():
    old = _report({22: ["CVE-2020-0001"]})
    new = _report({22: ["CVE-2020-0001", "CVE-2024-9999"]})
    result = diff_reports(old, new)
    assert result.new_cves_by_port == {22: ["CVE-2024-9999"]}


def test_no_changes_reports_no_changes():
    old = _report({22: ["CVE-2020-0001"]})
    new = _report({22: ["CVE-2020-0001"]})
    result = diff_reports(old, new)
    assert result.has_changes is False
    assert format_diff(result) == "No changes detected since the previous scan."


def test_format_diff_includes_all_change_types():
    diff = ReportDiff(
        newly_open_ports=[443],
        newly_closed_ports=[21],
        new_cves_by_port={22: ["CVE-2024-1111"]},
    )
    text = format_diff(diff)
    assert "443" in text
    assert "21" in text
    assert "CVE-2024-1111" in text
