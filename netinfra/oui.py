import logging
from pathlib import Path

log = logging.getLogger(__name__)

_BUILTIN = {
    "00:00:0C": "Cisco", "00:1B:54": "Cisco", "00:1A:A1": "Cisco",
    "00:0C:29": "VMware", "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "00:1A:2B": "HP", "3C:D9:2B": "HP", "00:25:B3": "HP",
    "F4:F5:D8": "TP-Link", "50:C7:BF": "TP-Link",
    "00:1E:58": "D-Link", "00:24:B2": "Netgear", "20:4E:7F": "Netgear",
    "00:1D:AA": "MikroTik", "4C:5E:0C": "MikroTik",
    "24:A4:3C": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
    "B0:BE:76": "ASUS", "2C:56:DC": "ASUS",
}


def vendor_from_mac(mac: str, oui_file: str = "") -> str:
    if not mac:
        return ""
    prefix = mac.upper()[:8].replace("-", ":")
    if oui_file and Path(oui_file).exists():
        try:
            with open(oui_file, encoding="utf-8") as f:
                for line in f:
                    if line.startswith(prefix):
                        return line.split("\t", 1)[-1].strip()
        except Exception as e:
            log.debug(f"OUI: {e}")
    return _BUILTIN.get(prefix, "")