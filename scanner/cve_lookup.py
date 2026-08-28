"""
cve_lookup.py

Queries the NVD (National Vulnerability Database) REST API for known
CVEs matching a product/version string detected during the nmap scan.

NVD API docs: https://nvd.nist.gov/developers/vulnerabilities
No API key is required for light use, but you'll be rate-limited to
about 5 requests / 30s. Get a free key from NVD to raise that to 50/30s
and set it via the NVD_API_KEY environment variable.
"""

import os
import time
import requests
from dataclasses import dataclass, field
from typing import List

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class CVEEntry:
    cve_id: str
    description: str
    severity: str = "UNKNOWN"
    score: float = 0.0


def _get_headers():
    api_key = os.environ.get("NVD_API_KEY")
    return {"apiKey": api_key} if api_key else {}


def search_cves(keyword: str, results_limit: int = 5) -> List[CVEEntry]:
    """Search NVD for CVEs matching a free-text keyword
    (typically a 'product version' string like 'OpenSSH 8.2p1').

    Returns an empty list if the keyword is blank or nothing is found.
    """
    keyword = keyword.strip()
    if not keyword:
        return []

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": results_limit,
    }

    try:
        response = requests.get(
            NVD_API_URL, params=params, headers=_get_headers(), timeout=10
        )
        response.raise_for_status()
    except requests.RequestException as e:
        print(f"[!] NVD lookup failed for '{keyword}': {e}")
        return []

    data = response.json()
    entries = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )

        severity, score = _extract_severity(cve)
        entries.append(
            CVEEntry(
                cve_id=cve_id,
                description=description,
                severity=severity,
                score=score,
            )
        )

    # Be polite to the free-tier rate limit.
    time.sleep(1.2 if not os.environ.get("NVD_API_KEY") else 0.2)
    return entries


def _extract_severity(cve: dict):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            cvss_data = metrics[key][0].get("cvssData", {})
            severity = metrics[key][0].get(
                "baseSeverity", cvss_data.get("baseSeverity", "UNKNOWN")
            )
            score = cvss_data.get("baseScore", 0.0)
            return severity, score
    return "UNKNOWN", 0.0
