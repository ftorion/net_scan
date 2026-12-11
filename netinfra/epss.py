"""EPSS lookup via FIRST API (https://api.first.org/data/v1/epss)."""
from __future__ import annotations
import json
import logging
import urllib.request

log = logging.getLogger("net_scan.epss")
_cache: dict = {}


def epss_lookup(cve_id: str) -> float:
    """Returns EPSS score 0.0-1.0 for a CVE."""
    if not cve_id or not cve_id.startswith("CVE-"):
        return 0.0
    if cve_id in _cache:
        return _cache[cve_id]

    try:
        url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
        req = urllib.request.Request(url, headers={"User-Agent": "net_scan/1.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode())
        rows = data.get("data") or []
        if rows:
            score = float(rows[0].get("epss", 0.0))
            _cache[cve_id] = score
            return score
    except Exception as e:  # noqa: BLE001
        log.debug("EPSS failed for %s: %s", cve_id, e)

    _cache[cve_id] = 0.0
    return 0.0


# алиасы
def lookup(cve_id: str) -> float:
    return epss_lookup(cve_id)


def run(cve_id: str) -> float:
    return epss_lookup(cve_id)