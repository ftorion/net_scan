"""Threat hunt: hunt for indicators of compromise (IOC)."""
from __future__ import annotations
import logging
from typing import Any, Dict, List

log = logging.getLogger("net_scan.threat_hunt")

# Известные C2 / бэкдор-порты
C2_PORTS = {
    4444: "Metasploit default / reverse shell",
    4445: "Metasploit alt",
    5555: "Android ADB / reverse shell",
    1337: "Leet / backdoor",
    31337: "Back Orifice / elite",
    6667: "IRC botnet C2",
    9001: "Tor default",
    9050: "Tor SOCKS",
    1337: "Elite backdoor",
    12345: "NetBus trojan",
    27374: "SubSeven trojan",
    12346: "NetBus",
}


def run_threat_hunt(devices: List[Dict], recon: Dict) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []

    # 1. C2-порты открыты
    for d in devices:
        ip = d.get("ip", "?")
        ports = {int(p["port"]) for p in d.get("ports", [])
                 if str(p.get("port", "")).isdigit()}
        for p in ports:
            if p in C2_PORTS:
                findings.append({
                    "severity": "critical",
                    "title": f"Открыт C2/backdoor порт {p}",
                    "ip": ip,
                    "why": C2_PORTS[p],
                })

    # 2. DNS AXFR (утечка зоны)
    for ip, info in recon.items():
        if info.get("dns_axfr", {}).get("axfr"):
            findings.append({
                "severity": "high",
                "title": "DNS zone transfer разрешён (AXFR)",
                "ip": ip,
                "why": "Атакующий получает всю карту домена: сервера, "
                       "внутренние адреса.",
            })

    # 3. Null session (SMB)
    for ip, info in recon.items():
        smb = info.get("smb") or {}
        if smb.get("null_session"):
            findings.append({
                "severity": "high",
                "title": "SMB null session разрешён",
                "ip": ip,
                "why": "Анонимный доступ к SMB. Перечисление пользователей "
                       "и шар без пароля.",
            })

    # 4. Открытый LDAP anonymous bind
    for ip, info in recon.items():
        ad = info.get("ad") or {}
        if ad.get("anonymous_bind"):
            findings.append({
                "severity": "high",
                "title": "LDAP anonymous bind разрешён",
                "ip": ip,
                "why": "Любой может читать структуру AD: пользователей, "
                       "группы, OUs.",
            })

    # 5. SNMP community найдена
    for ip, info in recon.items():
        snmp = info.get("snmp") or {}
        if snmp.get("community") in ("public", "private", "cisco", "admin"):
            findings.append({
                "severity": "medium",
                "title": f"SNMP community по умолчанию ({snmp['community']})",
                "ip": ip,
                "why": "Раскрывает конфигурацию устройства. Может "
                       "использоваться для изменения настроек.",
            })

    return {"findings": findings, "count": len(findings)}