"""ISP / external IP / ASN / geolocation / traceroute (fast & reliable).

- Primary: ipwho.is (HTTPS, fast, free)
- Fallback: freeipapi.com, ipinfo.io, ip-api.com (HTTP-only, often blocked)
- Traceroute enrichment runs in parallel (ThreadPoolExecutor)
"""
from __future__ import annotations
import concurrent.futures
import json
import logging
import re
import socket
import subprocess
import sys
import urllib.request
from typing import Any, Dict, List, Optional

log = logging.getLogger("net_scan.isp")

_WIN_ENC = "cp866" if sys.platform == "win32" else "utf-8"


# ------------------------------------------------------------------ HTTP
def _http_json(url: str, timeout: int = 4) -> Dict[str, Any]:
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; net_scan/1.0)",
                "Accept": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read().decode("utf-8", errors="replace")
            return json.loads(data) if data else {}
    except Exception as e:  # noqa: BLE001
        log.debug("HTTP %s failed: %s", url, e)
        return {}


def _http_text(url: str, timeout: int = 4) -> str:
    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace").strip()
    except Exception:  # noqa: BLE001
        return ""


def _is_ip(s: str) -> bool:
    try:
        import ipaddress
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------ public IP
def _public_ip() -> str:
    candidates = [
        ("https://api.ipify.org?format=json", "json", "ip"),
        ("https://ipwho.is/", "json", "ip"),
        ("https://icanhazip.com", "text", None),
        ("https://checkip.amazonaws.com", "text", None),
    ]
    for url, kind, key in candidates:
        if kind == "json":
            d = _http_json(url)
            if isinstance(d, dict):
                val = d.get(key) or d.get("ip")
                if val and _is_ip(str(val)):
                    return str(val).strip()
        else:
            val = _http_text(url)
            if val and _is_ip(val):
                return val.strip()
    return ""


def _reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return ""


# ------------------------------------------------------------------ провайдеры
def _lookup_ipwhois(ip: str) -> Dict[str, Any]:
    d = _http_json(f"https://ipwho.is/{ip}", timeout=4)
    if not d or not d.get("success"):
        return {}
    conn = d.get("connection") or {}
    return {
        "public_ip": ip,
        "country": d.get("country"),
        "country_code": d.get("country_code"),
        "region": d.get("region"),
        "city": d.get("city"),
        "isp": conn.get("isp"),
        "org": conn.get("org"),
        "asn": conn.get("asn"),
        "timezone": (d.get("timezone") or {}).get("id"),
        "latitude": d.get("latitude"),
        "longitude": d.get("longitude"),
    }


def _lookup_freeipapi(ip: str) -> Dict[str, Any]:
    d = _http_json(f"https://freeipapi.com/api/json/{ip}", timeout=4)
    if not d or "ipVersion" not in d:
        return {}
    return {
        "public_ip": ip,
        "country": d.get("countryName"),
        "country_code": d.get("countryCode"),
        "region": d.get("regionName"),
        "city": d.get("cityName"),
        "isp": d.get("asnOrganization"),
        "asn": f"AS{d.get('asn')}" if d.get("asn") else None,
        "timezone": (d.get("timeZones") or [None])[0],
        "latitude": d.get("latitude"),
        "longitude": d.get("longitude"),
    }


def _lookup_ipinfo(ip: str) -> Dict[str, Any]:
    d = _http_json(f"https://ipinfo.io/{ip}/json", timeout=4)
    if not d or "bogon" in d or "error" in d:
        return {}
    org = d.get("org") or ""
    asn = ""
    isp = org
    if org.startswith("AS"):
        parts = org.split(" ", 1)
        if len(parts) == 2:
            asn = parts[0]
            isp = parts[1]
    loc = d.get("loc", "").split(",")
    return {
        "public_ip": ip,
        "country": d.get("country"),
        "region": d.get("region"),
        "city": d.get("city"),
        "isp": isp,
        "org": org,
        "asn": asn,
        "timezone": d.get("timezone"),
        "latitude": loc[0] if len(loc) == 2 else None,
        "longitude": loc[1] if len(loc) == 2 else None,
    }


def _lookup_ip_api(ip: str) -> Dict[str, Any]:
    # HTTP-only (free tier). Часто блокируется — идёт последним.
    d = _http_json(
        f"http://ip-api.com/json/{ip}?fields="
        "status,country,countryCode,regionName,city,isp,org,as,asname,"
        "timezone,lat,lon,mobile,proxy,hosting",
        timeout=4,
    )
    if d.get("status") == "success":
        return {
            "public_ip": ip,
            "country": d.get("country"),
            "country_code": d.get("countryCode"),
            "region": d.get("regionName"),
            "city": d.get("city"),
            "isp": d.get("isp"),
            "org": d.get("org"),
            "asn": d.get("as"),
            "asname": d.get("asname"),
            "timezone": d.get("timezone"),
            "latitude": d.get("lat"),
            "longitude": d.get("lon"),
            "mobile": d.get("mobile"),
            "proxy": d.get("proxy"),
            "hosting": d.get("hosting"),
        }
    return {}


# Порядок важен: HTTPS-провайдеры первыми (ip-api.com — HTTP, часто блокируется)
PROVIDERS = [
    ("ipwho.is", _lookup_ipwhois),
    ("freeipapi.com", _lookup_freeipapi),
    ("ipinfo.io", _lookup_ipinfo),
    ("ip-api.com", _lookup_ip_api),
]


def get_isp_info() -> Dict[str, Any]:
    ip = _public_ip()
    if not ip:
        return {"error": "cannot determine public IP (no internet?)"}

    info: Dict[str, Any] = {"public_ip": ip,
                             "reverse_dns": _reverse_dns(ip)}
    for name, fn in PROVIDERS:
        log.debug("ISP lookup via %s", name)
        data = fn(ip)
        if data:
            for k, v in data.items():
                if v is not None and not info.get(k):
                    info[k] = v
            if info.get("isp") and info.get("asn"):
                info["_provider"] = name
                break

    return info


# ------------------------------------------------------------------ traceroute
def _decode_out(data: bytes) -> str:
    for enc in (_WIN_ENC, "utf-8", "cp1251", "cp437", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _run_tracert(target: str, max_hops: int) -> Optional[str]:
    try:
        if sys.platform == "win32":
            cmd = ["tracert", "-h", str(max_hops), "-w", "1000", "-d", target]
        else:
            cmd = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if not proc.stdout:
            return None
        return _decode_out(proc.stdout)
    except subprocess.TimeoutExpired:
        log.warning("traceroute timed out")
        return None
    except FileNotFoundError:
        log.warning("traceroute: command not found")
        return None
    except Exception as e:  # noqa: BLE001
        log.warning("traceroute failed: %s", e)
        return None


# Кэш, чтобы не дёргать один и тот же IP дважды
_hop_cache: Dict[str, Dict[str, Any]] = {}


def _enrich_hop(ip: str) -> Dict[str, Any]:
    if ip in _hop_cache:
        return _hop_cache[ip]
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            _hop_cache[ip] = {}
            return {}
    except ValueError:
        _hop_cache[ip] = {}
        return {}

    d = _http_json(f"https://ipwho.is/{ip}?fields=success,connection,country",
                    timeout=4)
    out: Dict[str, Any] = {}
    if d.get("success"):
        conn = d.get("connection") or {}
        out = {"isp": conn.get("isp"), "asn": conn.get("asn"),
               "country": d.get("country")}
    _hop_cache[ip] = out
    return out


def traceroute_with_asn(target: str = "8.8.8.8",
                        max_hops: int = 20) -> List[Dict[str, Any]]:
    """Traceroute with parallel ASN enrichment."""
    out = _run_tracert(target, max_hops)
    if not out:
        return []

    hops: List[Dict[str, Any]] = []
    ip_re = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
    for line in out.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit():
            continue
        m = ip_re.search(line)
        if not m:
            continue
        hop_ip = m.group(1)
        hops.append({"ip": hop_ip})
        if hop_ip == target:
            break

    if not hops:
        return []

    # Параллельное обогащение
    log.info("Enriching %d hops with ASN (parallel)...", len(hops))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(_enrich_hop, h["ip"]): h for h in hops}
        for fut in concurrent.futures.as_completed(futures):
            hop = futures[fut]
            try:
                hop.update(fut.result() or {})
            except Exception:  # noqa: BLE001
                pass

    log.info("traceroute: %d hops to %s", len(hops), target)
    return hops


# ------------------------------------------------------------------ aliases
def lookup() -> Dict[str, Any]:
    return get_isp_info()


def run() -> Dict[str, Any]:
    return get_isp_info()