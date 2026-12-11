"""
Automatic subnet detection.

Sources (priority order):
  1. psutil.net_if_addrs() - physical interfaces with netmasks
  2. socket probe (UDP connect to 8.8.8.8) - fallback if psutil missing
  3. default gateway via /proc/net/route, route(8), or ipconfig

Filters:
  - loopback, link-local, multicast, reserved
  - virtual interfaces (docker, veth, virbr, tun, tap, vmnet, wg, ...)
  - networks larger than /20 are truncated to /24
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import subprocess
from typing import Dict, List, Optional, Tuple

log = logging.getLogger("net_scan.autodetect")

VIRTUAL_PREFIXES = (
    "docker", "veth", "br-", "virbr", "tun", "tap",
    "vboxnet", "vmnet", "utun", "awdl", "llw", "zt", "wg",
    "ham", "tailscale", "nf", "cni", "flannel", "kube",
)


def _is_virtual_iface(name: str) -> bool:
    n = (name or "").lower()
    return any(n == p or n.startswith(p) for p in VIRTUAL_PREFIXES)


def _addr_to_net(ip: str, netmask: str = "") -> Optional[str]:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if (addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_unspecified or addr.is_reserved):
        return None
    try:
        network = ipaddress.IPv4Network(
            f"{ip}/{netmask or '255.255.255.0'}", strict=False
        )
    except ValueError:
        network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    if network.prefixlen < 20:
        network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    return str(network)


def _default_gateway() -> Optional[str]:
    # Linux
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    hex_ip = parts[2]
                    return ".".join(
                        str(int(hex_ip[i:i + 2], 16)) for i in (6, 4, 2, 0)
                    )
    except (FileNotFoundError, PermissionError, OSError):
        pass
    # macOS / BSD
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", "default"],
            stderr=subprocess.DEVNULL, text=True, timeout=3,
        )
        for line in out.splitlines():
            if "gateway:" in line:
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    # Windows
    try:
        out = subprocess.check_output(
            ["ipconfig"], stderr=subprocess.DEVNULL, text=True,
            timeout=5, encoding="cp866", errors="replace",
        )
        for line in out.splitlines():
            low = line.lower()
            if "default gateway" in low or "\u043e\u0441\u043d\u043e\u0432\u043d\u043e\u0439 \u0448\u043b\u044e\u0437" in low:
                parts = line.split(":", 1)
                if len(parts) == 2:
                    gw = parts[1].strip().split()[0]
                    try:
                        ipaddress.IPv4Address(gw)
                        return gw
                    except ValueError:
                        continue
    except Exception:
        pass
    return None


def _from_psutil() -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        import psutil  # type: ignore
    except ImportError:
        return out
    try:
        stats = psutil.net_if_stats()
        for iface, addrs in psutil.net_if_addrs().items():
            if _is_virtual_iface(iface):
                continue
            st = stats.get(iface)
            if st is not None and not st.isup:
                continue
            for a in addrs:
                if a.family == socket.AF_INET:
                    net = _addr_to_net(a.address, a.netmask or "")
                    if net:
                        out.setdefault(net, f"iface {iface}")
    except Exception as e:  # noqa: BLE001
        log.debug("psutil failed: %s", e)
    return out


def _from_socket() -> Dict[str, str]:
    out: Dict[str, str] = {}
    for target in ("8.8.8.8", "1.1.1.1", "192.168.1.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            try:
                s.connect((target, 80))
                ip = s.getsockname()[0]
            finally:
                s.close()
            net = _addr_to_net(ip, "")
            if net:
                out.setdefault(net, "socket probe")
        except OSError:
            continue
    return out


def detect_with_sources() -> List[Tuple[str, str]]:
    """Returns list of (cidr, source) pairs."""
    result: Dict[str, str] = {}
    result.update(_from_psutil())
    if not result:
        result.update(_from_socket())
    gw = _default_gateway()
    if gw:
        net = _addr_to_net(gw, "")
        if net:
            result.setdefault(net, f"gateway {gw}")
    return sorted(result.items())


def autodetect_subnets(include_gateway: bool = True) -> List[str]:
    """Returns sorted list of unique subnets (CIDR)."""
    subnets = {net for net, _src in detect_with_sources()}
    if not include_gateway:
        gw = _default_gateway()
        if gw:
            gw_net = _addr_to_net(gw, "")
            if gw_net:
                subnets.discard(gw_net)
    return sorted(subnets)


def describe_subnets(subnets: List[str]) -> str:
    if not subnets:
        return "(not found)"
    return ", ".join(subnets)