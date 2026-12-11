"""Passive DHCP sniffer - collects clients from the wire."""
from __future__ import annotations
import logging
import time
from typing import Any, Dict, List

log = logging.getLogger("net_scan.passive")


def passive_discover(timeout: int = 30) -> List[Dict[str, Any]]:
    """Listen to DHCP traffic for `timeout` seconds. Needs scapy + admin."""
    try:
        from scapy.all import DHCP, Ether, sniff  # type: ignore
    except ImportError:
        log.warning("scapy not installed - DHCP sniff skipped")
        return []

    seen: Dict[str, Dict[str, Any]] = {}

    def _cb(pkt) -> None:
        try:
            if not pkt.haslayer(DHCP):
                return
            mac = pkt[Ether].src
            opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple)}
            hostname = opts.get(12)
            if isinstance(hostname, bytes):
                hostname = hostname.decode(errors="replace")
            vendor_cls = opts.get(60)
            if isinstance(vendor_cls, bytes):
                vendor_cls = vendor_cls.decode(errors="replace")
            seen[mac] = {
                "mac": mac,
                "hostname": hostname,
                "requested_ip": opts.get(50),
                "vendor_class": vendor_cls,
                "ts": time.time(),
            }
        except Exception:  # noqa: BLE001
            return

    try:
        log.info("DHCP sniffing for %d seconds...", timeout)
        sniff(filter="udp and (port 67 or port 68)",
              prn=_cb, timeout=timeout, store=False)
    except Exception as e:  # noqa: BLE001
        log.warning("DHCP sniff failed (need admin/Npcap?): %s", e)
        return []

    log.info("DHCP clients captured: %d", len(seen))
    return list(seen.values())


def run(timeout: int = 30) -> List[Dict[str, Any]]:
    return passive_discover(timeout)