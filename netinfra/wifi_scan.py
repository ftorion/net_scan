"""Wi-Fi scanner (cross-platform)."""
from __future__ import annotations
import logging
import re
import subprocess
import sys
from typing import Any, Dict, List

log = logging.getLogger("net_scan.wifi_scan")


def _win_scan() -> List[Dict[str, Any]]:
    results = []
    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            text=True, timeout=10, encoding="cp866", errors="replace")
    except Exception:
        return results

    current = {}
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"SSID \d+ : (.*)", line)
        if m:
            if current:
                results.append(current)
            current = {"ssid": m.group(1), "auth": "", "enc": "", "bssid": []}
            continue
        m = re.match(r"Authentication\s*:\s*(.*)", line)
        if m:
            current["auth"] = m.group(1)
        m = re.match(r"Encryption\s*:\s*(.*)", line)
        if m:
            current["enc"] = m.group(1)
        m = re.match(r"BSSID \d+\s*:\s*(.*)", line)
        if m:
            current.setdefault("bssid", []).append(m.group(1))
    if current:
        results.append(current)
    return results


def _linux_scan() -> List[Dict[str, Any]]:
    results = []
    try:
        out = subprocess.check_output(
            ["iw", "dev", "wlan0", "scan"], text=True,
            timeout=10, stderr=subprocess.DEVNULL)
    except Exception:
        try:
            out = subprocess.check_output(
                ["iwlist", "wlan0", "scan"], text=True,
                timeout=10, stderr=subprocess.DEVNULL)
        except Exception:
            return results

    current = {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("BSS "):
            if current:
                results.append(current)
            current = {"bssid": line.split()[1].strip("()"),
                       "ssid": "", "auth": "", "enc": ""}
        elif line.startswith("SSID:"):
            current["ssid"] = line.split(":", 1)[1].strip()
        elif "WEP" in line:
            current["enc"] = "WEP"
        elif "WPA3" in line:
            current["enc"] = "WPA3"
        elif "WPA2" in line:
            current["enc"] = "WPA2"
        elif "WPA" in line:
            current["enc"] = current.get("enc") or "WPA"
        elif "Encryption key:off" in line:
            current["enc"] = "OPEN"
    if current:
        results.append(current)
    return results


def run_wifi_scan(config: Dict) -> Dict[str, Any]:
    if not (config.get("wifi") or {}).get("enabled", True):
        return {}

    nets = _win_scan() if sys.platform == "win32" else _linux_scan()
    issues = []
    for n in nets:
        ssid = n.get("ssid", "")
        enc = (n.get("enc") or "").upper()
        auth = (n.get("auth") or "").upper()

        if "OPEN" in enc or "OPEN" in auth or not enc:
            issues.append({"ssid": ssid, "severity": "critical",
                           "reason": "Открытая сеть (без пароля)"})
        elif "WEP" in enc:
            issues.append({"ssid": ssid, "severity": "critical",
                           "reason": "WEP — взлом за 2 минуты"})
        elif "WPA" in enc and "WPA2" not in enc and "WPA3" not in enc:
            issues.append({"ssid": ssid, "severity": "high",
                           "reason": "WPA (устарел) — уязвим к брутфорсу"})

    return {"networks": nets, "issues": issues}