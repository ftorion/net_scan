"""Detailed infrastructure discovery: ISP, traceroute, gateways,
tunnels (VPN), DNS, DHCP, SNMP, shadow IT."""
from __future__ import annotations
import importlib
import ipaddress
import logging
import re
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional

log = logging.getLogger("net_scan.infra_discovery")


def _mod(name: str):
    for full in (f"{__package__}.{name}", f"netinfra.{name}", name):
        try:
            return importlib.import_module(full)
        except Exception:  # noqa: BLE001
            continue
    return None


# ------------------------------------------------------------------ DNS
def _dns_enum(domain: str, words: List[str], servers: List[str]) -> List[Dict]:
    out: List[Dict] = []
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        for w in words:
            fqdn = f"{w}.{domain}"
            try:
                out.append({"name": fqdn,
                            "ip": socket.gethostbyname(fqdn),
                            "type": "A"})
            except OSError:
                continue
        return out

    res = dns.resolver.Resolver()
    if servers:
        res.nameservers = servers
    for w in words:
        if w.startswith("_"):
            try:
                for r in res.resolve(f"{w}.{domain}", "SRV", lifetime=3):
                    out.append({"name": w, "target": str(r.target),
                                "port": r.port, "type": "SRV"})
            except Exception:  # noqa: BLE001
                pass
            continue
        try:
            for r in res.resolve(f"{w}.{domain}", "A", lifetime=3):
                out.append({"name": f"{w}.{domain}", "ip": str(r), "type": "A"})
        except Exception:  # noqa: BLE001
            continue
    return out


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return None


def _dns_reverse(devices: List[Dict]) -> List[Dict]:
    out: List[Dict] = []
    for d in devices:
        ip = d.get("ip")
        if not ip or d.get("hostname"):
            continue
        h = _reverse_dns(ip)
        if h:
            out.append({"ip": ip, "hostname": h})
    return out


# ------------------------------------------------------------------ gateway
def _detect_gateway() -> Optional[str]:
    # Linux
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    h = parts[2]
                    return ".".join(str(int(h[i:i + 2], 16))
                                    for i in (6, 4, 2, 0))
    except (FileNotFoundError, OSError):
        pass
    # Windows
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["ipconfig"], text=True, timeout=3,
                encoding="cp866", errors="replace",
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                low = line.lower()
                if "default gateway" in low or "основной шлюз" in low:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        return m.group(1)
        except Exception:  # noqa: BLE001
            pass
    # macOS / BSD
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", "default"],
            text=True, timeout=3, stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            if "gateway:" in line:
                return line.split(":", 1)[1].strip()
    except Exception:  # noqa: BLE001
        pass
    return None


def _analyze_gateway(devices: List[Dict]) -> Dict[str, Any]:
    gw_ip = _detect_gateway()
    if not gw_ip:
        return {}
    dev = next((d for d in devices if d.get("ip") == gw_ip), None)
    info: Dict[str, Any] = {
        "ip": gw_ip,
        "mac": (dev or {}).get("mac"),
        "vendor": (dev or {}).get("vendor"),
        "hostname": (dev or {}).get("hostname") or _reverse_dns(gw_ip),
        "os": (dev or {}).get("os"),
        "ports": [(p.get("port"), p.get("service"))
                  for p in (dev or {}).get("ports", [])[:10]],
    }
    # TTL по ICMP — попытка определить ОС шлюза
    try:
        if sys.platform == "win32":
            out = subprocess.check_output(
                ["ping", "-n", "1", "-w", "500", gw_ip],
                text=True, timeout=3,
                encoding="cp866", errors="replace",
                stderr=subprocess.DEVNULL,
            )
        else:
            out = subprocess.check_output(
                ["ping", "-c", "1", "-W", "1", gw_ip],
                text=True, timeout=3, stderr=subprocess.DEVNULL,
            )
        m = re.search(r"TTL[=\s]+(\d+)", out, re.IGNORECASE)
        if m:
            ttl = int(m.group(1))
            info["ttl"] = ttl
            if ttl <= 64:
                info["ttl_os_hint"] = "Linux/Unix"
            elif ttl <= 128:
                info["ttl_os_hint"] = "Windows"
            else:
                info["ttl_os_hint"] = "Сетевое оборудование"
    except Exception:  # noqa: BLE001
        pass
    return info


# ------------------------------------------------------------------ tunnels
def _analyze_tunnels() -> List[Dict[str, Any]]:
    tunnels: List[Dict[str, Any]] = []
    try:
        import psutil  # type: ignore
    except ImportError:
        return tunnels

    try:
        for iface, addrs in psutil.net_if_addrs().items():
            low = iface.lower()
            if not any(p in low for p in
                       ("tun", "tap", "wg", "ppp", "vpn", "utun",
                        "wireguard", "nordlynx", "wintun", "tailscale")):
                continue
            ips = [a.address for a in addrs if a.family == socket.AF_INET]
            macs = [a.address for a in addrs if a.family == psutil.AF_LINK]
            tunnels.append({
                "interface": iface,
                "ips": ips,
                "macs": macs,
                "type": _tunnel_type(low),
            })
    except Exception as e:  # noqa: BLE001
        log.debug("tunnels failed: %s", e)
    return tunnels


def _tunnel_type(name: str) -> str:
    if "wireguard" in name or name.startswith("wg") or "nordlynx" in name:
        return "WireGuard"
    if "tailscale" in name:
        return "Tailscale"
    if name.startswith("tun"):
        return "OpenVPN / tun"
    if name.startswith("tap"):
        return "OpenVPN / tap"
    if name.startswith("ppp"):
        return "PPP (L2TP/PPTP)"
    if "wintun" in name:
        return "WireGuard (Windows)"
    return "VPN / tunnel"


# ------------------------------------------------------------------ shadow
def _shadow_it(devices, cidrs, macs):
    allow_mac = {m.lower() for m in macs}
    nets = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    out = []
    for d in devices:
        try:
            addr = ipaddress.ip_address(d.get("ip", ""))
        except ValueError:
            addr = None
        if (addr and any(addr in n for n in nets)) or \
           (d.get("mac", "").lower() in allow_mac):
            continue
        out.append(d)
    return out


# ------------------------------------------------------------------ run
def run_discovery(devices: List[Dict], config: Dict) -> Dict[str, Any]:
    cfg = config.get("discovery") or {}
    result: Dict[str, Any] = {
        "isp": {}, "traceroute": [], "dns": [],
        "dhcp": [], "shadow_it": [], "snmp": {},
        "gateway": {}, "tunnels": [],
    }

    # ISP + traceroute
    if cfg.get("isp_lookup", True):
        m = _mod("isp")
        if m:
            fn = getattr(m, "get_isp_info", None) or getattr(m, "lookup", None)
            if fn:
                try:
                    result["isp"] = fn() or {}
                except Exception as e:  # noqa: BLE001
                    log.debug("isp: %s", e)
            tr = getattr(m, "traceroute_with_asn", None)
            if tr:
                try:
                    result["traceroute"] = tr(
                        cfg.get("traceroute_target", "8.8.8.8")) or []
                except Exception as e:  # noqa: BLE001
                    log.debug("traceroute: %s", e)

    # Gateway
    result["gateway"] = _analyze_gateway(devices)

    # Tunnels
    result["tunnels"] = _analyze_tunnels()

    # SNMP
    if config.get("use_snmp"):
        m = _mod("snmp_crawl")
        if m:
            fn = getattr(m, "snmp_crawl", None) or getattr(m, "crawl", None)
            if fn:
                try:
                    result["snmp"] = fn(
                        config.get("snmp_targets", []),
                        config.get("snmp_communities", ["public"]),
                    ) or {}
                except Exception as e:  # noqa: BLE001
                    log.debug("snmp: %s", e)

    # DNS: reverse + forward
    if cfg.get("dns_enum", True):
        result["dns_reverse"] = _dns_reverse(devices)
        domains = set()
        for d in devices:
            h = d.get("hostname") or ""
            if "." in h:
                domains.add(h.split(".", 1)[1])
        for dom in domains:
            result["dns"].extend(_dns_enum(
                dom, cfg.get("dns_wordlist", []),
                cfg.get("dns_servers", [])))

    # DHCP passive
    if cfg.get("dhcp_sniff"):
        m = _mod("passive")
        if m:
            fn = getattr(m, "passive_discover", None) or getattr(m, "run", None)
            if fn:
                try:
                    result["dhcp"] = fn(
                        int(cfg.get("dhcp_sniff_timeout", 30))) or []
                except Exception as e:  # noqa: BLE001
                    log.debug("dhcp: %s", e)

    # Shadow IT
    sit = config.get("shadow_it") or {}
    result["shadow_it"] = _shadow_it(
        devices, sit.get("allowlist_cidrs", []),
        sit.get("allowlist_macs", []))
    return result