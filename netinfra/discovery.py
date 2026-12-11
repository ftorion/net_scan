"""
Device discovery module.

Strategy (first one that finds devices wins):
  1. Nmap `-sn` ping scan   - needs nmap.exe + python-nmap
  2. Scapy ARP sweep        - needs Npcap + admin on Windows
  3. TCP-ping sweep         - works everywhere, slower, less reliable

Returns: List[Dict[str, Any]] with keys: ip, mac, vendor, hostname, alive, ports
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

log = logging.getLogger("netinfra.discovery")


# ------------------------------------------------------------------ helpers
def _has_nmap() -> Optional[str]:
    """Returns nmap path if available, else None."""
    try:
        import nmap  # noqa: F401
    except ImportError:
        return None
    for path in ("nmap", "nmap.exe"):
        try:
            subprocess.check_output(
                [path, "--version"],
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            return path
        except Exception:
            continue
    return None


def _empty_device(ip: str, mac: str = "") -> Dict[str, Any]:
    return {
        "ip": ip,
        "mac": mac,
        "vendor": "",
        "hostname": "",
        "alive": True,
        "ports": [],
    }


# ------------------------------------------------------------------ 1. Nmap
def _discover_nmap(subnet: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    try:
        import nmap  # type: ignore
    except ImportError:
        return []
    try:
        log.info("nmap ping-scan on %s", subnet)
        nm = nmap.PortScanner()
        nm.scan(hosts=subnet, arguments="-sn")
        devices: List[Dict[str, Any]] = []
        for host in nm.all_hosts():
            info = nm[host]
            addrs = info.get("addresses") or {}
            mac = addrs.get("mac", "")
            vendor_map = info.get("vendor") or {}
            devices.append({
                "ip": host,
                "mac": mac,
                "vendor": vendor_map.get(mac, "") if mac else "",
                "hostname": info.hostname() or "",
                "alive": info.state() == "up",
                "ports": [],
            })
        log.info("nmap found %d device(s) on %s", len(devices), subnet)
        return devices
    except Exception as e:  # noqa: BLE001
        log.warning("nmap discovery failed: %s", e)
        return []


# ------------------------------------------------------------------ 2. Scapy
def _discover_scapy(subnet: str, timeout: int = 3) -> List[Dict[str, Any]]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError:
        log.debug("scapy not installed - skipping ARP sweep")
        return []
    try:
        log.info("scapy ARP sweep on %s (timeout %ds)", subnet, timeout)
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
            timeout=timeout,
            verbose=0,
        )
        devices: List[Dict[str, Any]] = []
        for _sent, recv in ans:
            devices.append(_empty_device(recv.psrc, recv.hwsrc))
        log.info("scapy found %d device(s) on %s", len(devices), subnet)
        return devices
    except PermissionError as e:
        log.warning(
            "scapy needs admin/Npcap on Windows (%s). "
            "Install Npcap from https://npcap.com and run as administrator.",
            e,
        )
        return []
    except OSError as e:
        log.warning(
            "scapy failed: %s. On Windows install Npcap; on Linux run as root.",
            e,
        )
        return []
    except Exception as e:  # noqa: BLE001
        log.warning("scapy discovery failed: %s", e)
        return []


# ------------------------------------------------------------------ 3. TCP ping
_PROBE_PORTS = (80, 443, 22, 445, 135, 3389)


def _tcp_probe(ip: str, port: int, timeout: float) -> bool:
    """Return True if TCP connect to (ip, port) succeeded or was refused."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            return True
        except ConnectionRefusedError:
            # Port closed but host is up
            return True
        except (socket.timeout, OSError):
            return False
        finally:
            s.close()
    except OSError:
        return False


def _probe_host(ip: str, timeout: float = 0.4) -> bool:
    for port in _PROBE_PORTS:
        if _tcp_probe(ip, port, timeout):
            return True
    return False


def _discover_sockets(subnet: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return []
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 512:
        log.warning("subnet too large for TCP sweep (%d hosts), "
                    "limiting to first 512", len(hosts))
        hosts = hosts[:512]
    workers = max(1, int(config.get("max_workers", 100)))
    log.info("TCP-ping sweep on %s (%d hosts, %d workers)",
             subnet, len(hosts), workers)

    devices: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_probe_host, ip): ip for ip in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                if fut.result():
                    devices.append(_empty_device(ip))
            except Exception:  # noqa: BLE001
                continue
    log.info("TCP-ping found %d device(s) on %s", len(devices), subnet)
    return devices


# ------------------------------------------------------------------ public API
def discover(subnet: str,
             config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """
    Discover devices on subnet.

    Tries, in order:
      1. Nmap      (if installed and use_nmap != False)
      2. Scapy ARP (if Npcap/admin available)
      3. TCP-ping sweep (works everywhere)

    Returns a (possibly empty) list of device dicts.
    """
    config = config or {}
    log.info("Discovery on %s", subnet)

    # 1. Nmap
    if config.get("use_nmap", True):
        nmap_path = _has_nmap()
        if nmap_path:
            devices = _discover_nmap(subnet, config)
            if devices:
                return devices
            log.info("nmap found 0 devices, falling back to scapy")
        else:
            log.debug("nmap not available - skipping")

    # 2. Scapy
    arp_timeout = int(config.get("arp_timeout", 3))
    devices = _discover_scapy(subnet, arp_timeout)
    if devices:
        return devices
    log.info("scapy found 0 devices, falling back to TCP-ping sweep")

    # 3. TCP-ping
    return _discover_sockets(subnet, config)


# backwards-compatible alias (CLI tries both names)
discover_subnet = discover


# Optional: for ARP-only mode
def discover_arp_only(subnet: str,
                      config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    config = config or {}
    return _discover_scapy(subnet, int(config.get("arp_timeout", 3)))