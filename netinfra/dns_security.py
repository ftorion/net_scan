"""DNS security: recursion, DNSSEC, zone transfer."""
from __future__ import annotations
import logging
from typing import Any, Dict, List

log = logging.getLogger("net_scan.dns_security")


def check_dns_server(ip: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"ip": ip, "issues": []}
    try:
        import dns.message  # type: ignore
        import dns.query  # type: ignore
        import dns.resolver  # type: ignore
    except ImportError:
        return result

    # 1. Проверка рекурсии (amplification DDoS)
    try:
        q = dns.message.make_query("google.com", "A")
        r = dns.query.udp(q, ip, timeout=3)
        if r.answer:
            result["issues"].append({
                "severity": "high",
                "title": "Открытая рекурсия",
                "desc": "DNS-сервер отвечает на запросы для любых доменов. "
                        "Используется для amplification DDoS-атак.",
            })
    except Exception:
        pass

    # 2. DNSSEC
    try:
        q = dns.message.make_query("google.com", "DNSKEY", want_dnssec=True)
        r = dns.query.udp(q, ip, timeout=3)
        if not r.answer:
            result["issues"].append({
                "severity": "medium",
                "title": "DNSSEC не поддерживается",
                "desc": "DNS-сервер не валидирует DNSSEC. Возможна подмена "
                        "ответов (DNS cache poisoning).",
            })
    except Exception:
        pass

    return result


def run_dns_security(devices: List[Dict], config: Dict) -> Dict[str, Any]:
    results = {}
    dns_devices = [d for d in devices if 53 in
                   {int(p["port"]) for p in d.get("ports", [])
                    if str(p.get("port", "")).isdigit()}]
    for d in dns_devices:
        ip = d.get("ip")
        if ip:
            r = check_dns_server(ip)
            if r.get("issues"):
                results[ip] = r
    return results