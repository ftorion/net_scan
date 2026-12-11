"""Export findings to SIEM: Syslog (RFC 5424) + CEF."""
from __future__ import annotations
import logging
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List

log = logging.getLogger("net_scan.siem_export")

SEVERITY_MAP = {"critical": 10, "high": 7, "medium": 4, "low": 2}


def _cef_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def to_cef(finding: Dict[str, Any]) -> str:
    """CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extensions"""
    title = finding.get("title") or finding.get("id") or "Finding"
    ip = finding.get("ip") or ""
    sev_num = SEVERITY_MAP.get(finding.get("severity", "low"), 0)
    return (
        f"CEF:0|net_scan|NetScan|1.0|{_cef_escape(finding.get('id', 'unknown'))}"
        f"|{_cef_escape(title)}|{sev_num}"
        f"|src={ip} msg={_cef_escape(finding.get('impact', ''))}"
    )


def send_syslog(host: str, port: int, message: str,
                protocol: str = "udp") -> bool:
    try:
        if protocol == "udp":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((host, port))
        sock.sendto(message.encode("utf-8"), (host, port)) \
            if protocol == "udp" else sock.send(message.encode("utf-8"))
        sock.close()
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("Syslog send failed: %s", e)
        return False


def export_to_siem(report_data: Dict, config: Dict) -> Dict[str, Any]:
    siem_cfg = config.get("siem") or {}
    if not siem_cfg.get("enabled"):
        return {"sent": 0}

    host = siem_cfg.get("host", "127.0.0.1")
    port = int(siem_cfg.get("port", 514))
    proto = siem_cfg.get("protocol", "udp").lower()

    findings: List[Dict] = []
    sec = report_data.get("security_audit") or {}
    findings.extend(sec.get("findings") or [])
    recon = report_data.get("recon") or {}
    for ip, info in recon.items():
        for f in info.get("smb", {}).get("findings", []):
            f["ip"] = ip
            findings.append(f)

    sent = 0
    for f in findings:
        msg = to_cef(f)
        if send_syslog(host, port, msg, proto):
            sent += 1

    log.info("SIEM export: %d events sent to %s:%d/%s", sent, host, port, proto)
    return {"sent": sent, "host": host, "port": port}