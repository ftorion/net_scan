"""SNMP ARP/LLDP crawler. Uses pysnmp if installed, else snmpwalk."""
from __future__ import annotations
import logging
import re
import subprocess
from typing import Any, Dict, List

log = logging.getLogger("net_scan.snmp_crawl")

# OID: ipNetToMediaPhysAddress (ARP-таблица)
ARP_OID = "1.3.6.1.2.1.4.22.1.2"


def _via_pysnmp(target: str, community: str) -> Dict[str, Any]:
    try:
        from pysnmp.hlapi import (  # type: ignore
            CommunityData, ContextData, ObjectIdentity, ObjectType,
            SnmpEngine, UdpTransportTarget, nextCmd,
        )
    except ImportError:
        return {}

    out: Dict[str, Any] = {}
    try:
        for err_ind, err_status, _, varbinds in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((target, 161), timeout=2, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(ARP_OID)),
            lexicographicMode=False,
        ):
            if err_ind or err_status:
                break
            for oid, val in varbinds:
                s_oid = str(oid)
                s_val = str(val)
                m = re.search(r"\.(\d+\.\d+\.\d+\.\d+)$", s_oid)
                if not m:
                    continue
                ip = m.group(1)
                mac_hex = s_val.replace(" ", "").replace("0x", "")
                if len(mac_hex) == 12:
                    mac = ":".join(mac_hex[i:i + 2] for i in range(0, 12, 2)).lower()
                    out[ip] = {"mac": mac, "source": target}
    except Exception as e:  # noqa: BLE001
        log.debug("pysnmp to %s failed: %s", target, e)
    return out


def _via_snmpwalk(target: str, community: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    try:
        res = subprocess.check_output(
            ["snmpwalk", "-v", "2c", "-c", community, "-On", target, ARP_OID],
            text=True, timeout=10, stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return {}
    except Exception as e:  # noqa: BLE001
        log.debug("snmpwalk to %s failed: %s", target, e)
        return {}

    for line in res.splitlines():
        m = re.search(r"\.(\d+\.\d+\.\d+\.\d+)\s+->\s+(?:Hex-STRING|STRING):\s+([\dA-Fa-f ]+)", line)
        if not m:
            continue
        ip = m.group(1)
        mac_hex = m.group(3).replace(" ", "")
        if len(mac_hex) == 12:
            mac = ":".join(mac_hex[i:i + 2] for i in range(0, 12, 2)).lower()
            out[ip] = {"mac": mac, "source": target}
    return out


def snmp_crawl(targets: List[str], communities: List[str]) -> Dict[str, Any]:
    """Returns {ip: {mac, source}} — соседи по ARP-таблицам."""
    result: Dict[str, Any] = {}
    for target in targets or []:
        for comm in communities or ["public"]:
            d = _via_pysnmp(target, comm)
            if not d:
                d = _via_snmpwalk(target, comm)
            result.update(d)
    log.info("SNMP neighbors collected: %d", len(result))
    return result


def crawl(targets: List[str], communities: List[str]) -> Dict[str, Any]:
    return snmp_crawl(targets, communities)


def run(targets: List[str], communities: List[str]) -> Dict[str, Any]:
    return snmp_crawl(targets, communities)