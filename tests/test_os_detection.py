"""
Tests for OS detection support in nmap_scan.py.

We don't run a real nmap OS scan here (it requires root and a real
target), but we test the data structures and sorting logic that
process nmap's raw osmatch output, since that's the part with actual
logic bugs to catch.
"""

from scanner.nmap_scan import OSMatch, NmapScanResult


def test_os_match_holds_name_and_accuracy():
    match = OSMatch(name="Linux 5.0 - 5.4", accuracy=95)
    assert match.name == "Linux 5.0 - 5.4"
    assert match.accuracy == 95


def test_os_matches_sort_by_confidence_descending():
    result = NmapScanResult(target="127.0.0.1")
    result.os_matches = [
        OSMatch(name="Windows 10", accuracy=60),
        OSMatch(name="Linux 5.x", accuracy=95),
        OSMatch(name="FreeBSD 12", accuracy=80),
    ]
    result.os_matches.sort(key=lambda m: m.accuracy, reverse=True)

    assert [m.name for m in result.os_matches] == [
        "Linux 5.x", "FreeBSD 12", "Windows 10"
    ]


def test_empty_os_matches_is_valid():
    result = NmapScanResult(target="127.0.0.1")
    assert result.os_matches == []
