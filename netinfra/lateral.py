"""Detect potential lateral-movement paths to critical assets."""
from __future__ import annotations
import ipaddress
from typing import Any, Dict, List

PIVOT_PORTS = {22, 23, 135, 139, 445, 3389, 5900, 5985, 5986}


def _subnet_key(ip: str) -> str:
    try:
        addr = ipaddress.IPv4Address(ip)
        return str(ipaddress.IPv4Network(f"{addr}/24", strict=False))
    except (ValueError, TypeError):
        return "?"


def find_paths(devices: List[Dict[str, Any]],
               targets: List[str]) -> List[Dict[str, Any]]:
    critical = set(targets)
    by_subnet: Dict[str, List[Dict]] = {}
    for d in devices:
        by_subnet.setdefault(_subnet_key(d.get("ip", "")), []).append(d)

    paths: List[Dict[str, Any]] = []
    for d in devices:
        ip = d.get("ip")
        if not ip or ip in critical:
            continue
        pivots = sorted(
            int(p["port"]) for p in (d.get("ports") or [])
            if str(p.get("port", "")).isdigit()
            and int(p["port"]) in PIVOT_PORTS
        )
        if not pivots:
            continue
        for tgt in by_subnet.get(_subnet_key(ip), []):
            tip = tgt.get("ip")
            if tip and tip in critical:
                paths.append({
                    "entry": ip,
                    "target": tip,
                    "pivot_ports": pivots,
                    "reason": f"{ip} → {tip} через {pivots}",
                })
    return paths