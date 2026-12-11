"""Topology: gateway as root, categories as groups, ATC/АТС isolated."""
from __future__ import annotations
import ipaddress
import logging
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional

log = logging.getLogger("net_scan.topology")


def _default_gateway() -> Optional[str]:
    # Linux
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    h = parts[2]
                    return ".".join(str(int(h[i:i+2], 16)) for i in (6, 4, 2, 0))
    except (FileNotFoundError, OSError):
        pass
    # Windows / macOS
    try:
        cmd = ["ipconfig"] if sys.platform == "win32" else ["route", "-n", "get", "default"]
        out = subprocess.check_output(cmd, text=True, timeout=3,
                                       encoding="cp866" if sys.platform == "win32" else "utf-8",
                                       errors="replace", stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m and ("gateway" in line.lower() or "шлюз" in line.lower()):
                return m.group(1)
    except Exception:
        pass
    return None


def _device_category(device: Dict[str, Any]) -> str:
    t = (device.get("type") or "").lower()
    if t in ("router", "gateway", "firewall"):
        return "network"
    if t in ("switch", "access_point", "ap"):
        return "network"
    if t in ("pbx", "ip_phone", "voip"):
        return "pbx"
    if t == "server":
        return "server"
    if t in ("printer", "scanner"):
        return "printer"
    if t in ("camera", "nvr"):
        return "camera"
    if t == "nas":
        return "nas"
    if t in ("pc", "workstation", "laptop"):
        return "workstation"
    return "other"


def build_topology_graph(devices: List[Dict[str, Any]],
                         config: Dict[str, Any] = None) -> Dict[str, Any]:
    """Return nodes/edges in a hierarchical structure:
    Gateway → Category groups → Devices.
    АТС (pbx) всегда отдельной группой, чтобы визуально отделить от ПК."""
    gateway_ip = _default_gateway()

    groups: Dict[str, List[Dict]] = {
        "network": [], "server": [], "workstation": [],
        "pbx": [], "printer": [], "camera": [], "nas": [], "other": [],
    }

    for d in devices:
        cat = _device_category(d)
        groups[cat].append(d)

    nodes: List[Dict] = []
    edges: List[Dict] = []

    # Root
    root_id = "__root_gateway__"
    gateway_dev = next(
        (d for d in devices if d.get("ip") == gateway_ip), None
    )
    if gateway_dev:
        nodes.append({
            "id": root_id,
            "label": f"Шлюз\n{gateway_ip}",
            "group": "gateway",
            "level": 0,
            "size": 32,
            "shape": "hexagon",
            "font": {"size": 16, "color": "#ffffff", "bold": True},
        })
    else:
        nodes.append({
            "id": root_id,
            "label": "Сеть",
            "group": "gateway",
            "level": 0,
            "size": 32,
            "shape": "hexagon",
        })

    # Category meta
    CAT_LABELS = {
        "network": "Сетевое оборуд.", "server": "Серверы",
        "workstation": "Рабочие станции", "pbx": "АТС / VoIP",
        "printer": "Принтеры", "camera": "Камеры",
        "nas": "NAS / Хранилища", "other": "Прочее",
    }
    CAT_COLORS = {
        "network": "#7fd1ff", "server": "#4d94ff",
        "workstation": "#7fd17f", "pbx": "#ff4d4d",
        "printer": "#ffd24d", "camera": "#b366ff",
        "nas": "#4dd2d2", "other": "#7a8591",
    }

    for cat, items in groups.items():
        if not items:
            continue
        cat_id = f"__cat_{cat}__"
        color = CAT_COLORS[cat]
        nodes.append({
            "id": cat_id,
            "label": f"{CAT_LABELS[cat]} ({len(items)})",
            "group": cat,
            "level": 1,
            "shape": "box",
            "color": {"background": color, "border": color,
                      "highlight": {"background": color, "border": "#fff"}},
            "font": {"size": 13, "color": "#0f1419", "bold": True},
        })
        edges.append({"from": root_id, "to": cat_id,
                      "color": {"color": color}, "width": 2})

        for d in items:
            ip = d.get("ip")
            if not ip or ip == gateway_ip:
                continue
            risk = d.get("risk") or {}
            score = float(risk.get("score", 0) or 0)
            sev = risk.get("severity", "low")
            label = ip
            if d.get("hostname"):
                label = f"{ip}\n{d['hostname'][:20]}"
            size = max(8, min(24, int(score / 3 + 8)))
            nodes.append({
                "id": ip,
                "label": label,
                "title": _tooltip(d),
                "group": cat,
                "level": 2,
                "size": size,
                "color": {"background": _sev_color(sev), "border": "#333"},
                "font": {"size": 11, "color": "#e6e6e6"},
            })
            edges.append({"from": cat_id, "to": ip,
                          "color": {"color": "#333"}, "width": 1})

    return {
        "nodes": nodes,
        "edges": edges,
        "gateway": gateway_ip,
        "categories": {k: len(v) for k, v in groups.items() if v},
    }


def _sev_color(sev: str) -> str:
    return {"critical": "#ff4d4d", "high": "#ff994d",
            "medium": "#ffd24d", "low": "#7fd17f"}.get(sev, "#7fd17f")


def _tooltip(d: Dict) -> str:
    risk = d.get("risk") or {}
    ports = ", ".join(str(p.get("port")) for p in (d.get("ports") or [])[:8])
    return (f"IP: {d.get('ip','')}\n"
            f"Hostname: {d.get('hostname') or '-'}\n"
            f"Вендор: {d.get('vendor') or '-'}\n"
            f"Тип: {d.get('type') or '-'} ({d.get('type_confidence','?')})\n"
            f"Порты: {ports or '-'}\n"
            f"Риск: {risk.get('score', 0):.0f} ({risk.get('severity','low')})")


def collect_topology(devices: List[Dict], config: Dict = None) -> Dict[str, Any]:
    return build_topology_graph(devices, config or {})


def collect(devices: List[Dict], config: Dict = None) -> Dict[str, Any]:
    return collect_topology(devices, config)