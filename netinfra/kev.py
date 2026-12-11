"""CISA Known Exploited Vulnerabilities lookup (bulk JSON)."""
from __future__ import annotations
import json
import logging
import urllib.request

log = logging.getLogger("net_scan.kev")
_kev_set: set | None = None


def _load_kev() -> set:
    global _kev_set
    if _kev_set is not None:
        return _kev_set
    _kev_set = set()
    try:
        url = ("https://www.cisa.gov/sites/default/files/feeds/"
               "known_exploited_vulnerabilities.json")
        req = urllib.request.Request(url, headers={"User-Agent": "net_scan/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode())
        for v in data.get("vulnerabilities") or []:
            cve = v.get("cveID")
            if cve:
                _kev_set.add(cve)
        log.info("KEV loaded: %d CVE", len(_kev_set))
    except Exception as e:  # noqa: BLE001
        log.warning("Failed to load KEV: %s", e)
    return _kev_set


def kev_lookup(cve_id: str) -> bool:
    if not cve_id:
        return False
    return cve_id in _load_kev()


def lookup(cve_id: str) -> bool:
    return kev_lookup(cve_id)


def run(cve_id: str) -> bool:
    return kev_lookup(cve_id)