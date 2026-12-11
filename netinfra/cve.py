import logging
import re

log = logging.getLogger(__name__)

_BUILTIN = {
    r"openssh[ _]?.*?(?P<v>\d+\.\d+)": [
        ("CVE-2023-38408", "OpenSSH < 9.3p2 RCE", "critical",
         lambda v: _lt(v, "9.3")),
    ],
    r"apache[ _]?httpd[ /]?(?P<v>\d+\.\d+\.\d+)": [
        ("CVE-2021-41773", "Apache 2.4.49 path traversal", "critical",
         lambda v: v == "2.4.49"),
        ("CVE-2021-42013", "Apache 2.4.50 path traversal", "critical",
         lambda v: v == "2.4.50"),
    ],
    r"nginx[ /]?(?P<v>\d+\.\d+\.\d+)": [
        ("CVE-2021-23017", "nginx < 1.20.1 DNS resolver", "high",
         lambda v: _lt(v, "1.20.1")),
    ],
    r"vsftpd[ /]?(?P<v>\d+\.\d+\.\d+)": [
        ("CVE-2011-2523", "vsftpd 2.3.4 backdoor", "critical",
         lambda v: v == "2.3.4"),
    ],
}


def _lt(a: str, b: str) -> bool:
    try:
        return tuple(map(int, a.split("."))) < tuple(map(int, b.split(".")))
    except Exception:
        return False


def find_cves(scans) -> dict:
    findings = {}
    for ip, info in scans.items():
        hits = []
        for s in (info or {}).get("services", []):
            product = (s.get("product") or "").lower().strip()
            version = (s.get("version") or "").strip()
            if not product:
                continue
            text = f"{product} {version}".lower()
            for pattern, cves in _BUILTIN.items():
                m = re.search(pattern, text)
                if not m:
                    continue
                v = m.groupdict().get("v") or version
                for cve, desc, sev, cond in cves:
                    try:
                        if cond(v):
                            hits.append({"cve": cve, "description": desc,
                                         "severity": sev, "service": product,
                                         "version": version})
                    except Exception:
                        pass
        if hits:
            findings[ip] = hits
    return findings