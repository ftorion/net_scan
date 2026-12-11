"""Device type classifier with detailed categories.

Categories: router, switch, firewall, access_point, server, workstation,
            laptop, printer, pbx (АТС), ip_phone, camera, nas, iot, unknown
"""
from __future__ import annotations
from typing import Any, Dict, List

# Ports → hint
PORT_HINTS: Dict[int, str] = {
    9100: "printer", 515: "printer", 631: "printer", 9000: "printer",
    3702: "printer", 8554: "printer",
    5060: "pbx", 5061: "pbx", 5062: "pbx", 5063: "pbx",
    1720: "pbx", 2000: "pbx", 2427: "pbx", 2727: "pbx",
    4569: "pbx", 5038: "pbx", 5160: "pbx",
    554: "camera", 1935: "camera", 8554: "camera",
    161: "network", 162: "network",
    445: "server", 22: "server", 3389: "server",
    3306: "server", 5432: "server", 6379: "server",
    27017: "server", 9200: "server", 1433: "server",
    2049: "nas", 139: "nas",
}

VENDOR_HINTS: Dict[str, str] = {
    # printers
    "hp": "printer", "canon": "printer", "epson": "printer",
    "brother": "printer", "xerox": "printer", "kyocera": "printer",
    "ricoh": "printer", "lexmark": "printer", "konica": "printer",
    # pbx / voip
    "yealink": "pbx", "grandstream": "pbx", "polycom": "pbx",
    "avaya": "pbx", "snom": "pbx", "asterisk": "pbx",
    "digium": "pbx", "sangoma": "pbx", "mitel": "pbx",
    "panasonic": "pbx", "fanvil": "pbx",
    # network
    "cisco": "router", "ubiquiti": "access_point", "mikrotik": "router",
    "tp-link": "router", "d-link": "router", "netgear": "router",
    "asus": "router", "zyxel": "router", "juniper": "router",
    # cameras
    "hikvision": "camera", "dahua": "camera", "axis": "camera",
    "vivotek": "camera", "foscam": "camera",
    # NAS
    "synology": "nas", "qnap": "nas", "western digital": "nas",
    "buffalo": "nas", "drobo": "nas",
    # servers / PC
    "dell": "server", "supermicro": "server", "intel": "workstation",
    "lenovo": "workstation", "apple": "workstation",
}

HOSTNAME_PATTERNS: Dict[str, tuple] = {
    "printer": ("printer", "prn", "hp-", "canon", "epson", "brother",
                "xerox", "mfc-", "dcp-", "laserjet"),
    "pbx":     ("pbx", "ats", "asterisk", "voip", "phone", "yealink",
                "grandstream", "avaya", "cisco-spa", "polycom"),
    "server":  ("srv", "server", "dc-", "dc1", "dc2", "nas", "db-",
                "sql", "web-", "app-", "mail", "git"),
    "camera":  ("cam", "camera", "ipcam", "nvr", "dvr"),
    "router":  ("router", "gw", "gateway", "rt-", "fw-"),
    "switch":  ("switch", "sw-", "sw1", "sw2"),
    "ap":      ("ap-", "wifi", "wireless", "wlan"),
}


def _ports(device: Dict[str, Any]) -> set:
    return {int(p["port"]) for p in (device.get("ports") or [])
            if str(p.get("port", "")).isdigit()}


def classify(device: Dict[str, Any],
             all_devices: List[Dict] = None) -> Dict[str, Any]:
    ip = device.get("ip", "")
    mac = (device.get("mac") or "").lower()
    hostname = (device.get("hostname") or "").lower()
    vendor = (device.get("vendor") or "").lower()
    ports = _ports(device)
    banner_all = " ".join(
        (p.get("banner") or "") for p in (device.get("ports") or [])
    ).lower()

    scores: Dict[str, int] = {}

    # 1. Ports
    for port in ports:
        hint = PORT_HINTS.get(port)
        if hint:
            scores[hint] = scores.get(hint, 0) + 3

    # 2. Vendor
    for v, cat in VENDOR_HINTS.items():
        if v in vendor:
            scores[cat] = scores.get(cat, 0) + 6

    # 3. Hostname
    for cat, patterns in HOSTNAME_PATTERNS.items():
        for pat in patterns:
            if pat in hostname:
                scores[cat] = scores.get(cat, 0) + 5
                break

    # 4. Banners
    if any(w in banner_all for w in ("asterisk", "freepbx", "sip/2.0", "yealink")):
        scores["pbx"] = scores.get("pbx", 0) + 15
    if any(w in banner_all for w in ("printer", "laserjet", "officejet",
                                     "jetdirect", "cups")):
        scores["printer"] = scores.get("printer", 0) + 15
    if any(w in banner_all for w in ("apache", "nginx", "iis", "microsoft-httpapi")):
        scores["server"] = scores.get("server", 0) + 2
    if "openssh" in banner_all and "windows" in banner_all:
        scores["server"] = scores.get("server", 0) + 3

    # 5. Strong АТС signal — несколько VoIP-портов
    pbx_ports = ports & {5060, 5061, 5062, 1720, 2000, 4569, 5038}
    if len(pbx_ports) >= 2:
        scores["pbx"] = scores.get("pbx", 0) + 20
    elif len(pbx_ports) == 1:
        scores["pbx"] = scores.get("pbx", 0) + 5

    # 6. Router/switch heuristics — устройство является шлюзом?
    if all_devices:
        others = [d for d in all_devices
                  if d.get("ip") != ip and d.get("ip")]
        others_ips = {d.get("ip") for d in others}
        if _is_gateway(ip) and len(others_ips) > 5:
            scores["router"] = scores.get("router", 0) + 30

    # 7. MAC OUI
    if mac.startswith(("00:0c:29", "00:50:56", "08:00:27",
                       "00:1c:14", "00:15:5d")):
        scores["server"] = scores.get("server", 0) + 4  # VM

    if not scores:
        return {"type": "unknown", "confidence": "low", "score": 0}

    best, score = max(scores.items(), key=lambda x: x[1])
    confidence = "high" if score >= 15 else "medium" if score >= 6 else "low"

    # merge similar
    if best in ("ip_phone", "phone"):
        best = "pbx"

    return {"type": best, "confidence": confidence, "score": score}


def _is_gateway(ip: str) -> bool:
    try:
        import subprocess
        import re
        if __import__("sys").platform == "win32":
            out = subprocess.check_output(
                ["ipconfig"], text=True, timeout=3,
                encoding="cp866", errors="replace")
            for line in out.splitlines():
                if "default gateway" in line.lower() or "основной шлюз" in line.lower():
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) == ip:
                        return True
    except Exception:
        pass
    return False


def classify_all(devices: List[Dict[str, Any]], config=None) -> List[Dict[str, Any]]:
    for d in devices:
        r = classify(d, devices)
        d["type"] = r["type"]
        d["type_confidence"] = r["confidence"]
    return devices