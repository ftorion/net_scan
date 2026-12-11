"""IoT / SCADA / industrial protocol detection."""
from __future__ import annotations
import logging
from typing import Any, Dict, List

log = logging.getLogger("net_scan.iot_scada")

SCADA_PORTS = {
    502: ("Modbus", "critical", "Промышленный протокол. Полный контроль над ПЛК."),
    102: ("Siemens S7", "critical", "Управление Siemens SIMATIC. Остановка производства."),
    47808: ("BACnet", "high", "Кондиционеры/вентиляция. Управление климатом."),
    20000: ("DNP3", "critical", "Энергетика, водоканалы. Управление подстанциями."),
    4840: ("OPC UA", "high", "Промышленная автоматизация."),
    2404: ("IEC 60870-5-104", "critical", "Энергосистемы."),
    1911: ("Fox", "high", "Tridium Niagara (умный дом)."),
    554: ("RTSP", "medium", "Потоковое видео. Часто без пароля."),
    37777: ("Dahua", "high", "IP-камера Dahua. Default: admin/admin."),
    8000: ("Hikvision", "high", "IP-камера Hikvision. Default: admin/12345."),
    49152: ("UPnP", "medium", "Может раскрывать внутренние сервисы наружу."),
    1900: ("UPnP SSDP", "medium", "UPnP discovery."),
    5353: ("mDNS", "low", "Multicast DNS."),
}

IOT_VENDORS = ["hikvision", "dahua", "axis", "vivotek", "foscam",
               "tridium", "siemens", "schneider", "rockwell", "moxa",
               "advantech", "wago", "phoenix contact", "omron"]


def run_iot_scada(devices: List[Dict]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for d in devices:
        ip = d.get("ip", "?")
        hostname = (d.get("hostname") or "").lower()
        vendor = (d.get("vendor") or "").lower()
        ports = {int(p["port"]) for p in d.get("ports", [])
                 if str(p.get("port", "")).isdigit()}

        for port in ports:
            if port in SCADA_PORTS:
                name, sev, desc = SCADA_PORTS[port]
                findings.append({
                    "ip": ip, "port": port, "protocol": name,
                    "severity": sev, "desc": desc, "vendor": vendor,
                })

        # IoT-вендоры
        for v in IOT_VENDORS:
            if v in vendor or v in hostname:
                findings.append({
                    "ip": ip, "port": 0, "protocol": f"IoT device ({v})",
                    "severity": "medium",
                    "desc": "IoT-устройство. Часто имеет дефолтные пароли и "
                            "уязвимости.",
                    "vendor": vendor,
                })
                break

    return {"findings": findings, "count": len(findings)}