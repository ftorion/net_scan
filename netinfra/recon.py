"""
Deep internal reconnaissance.
Gathers: Nmap scripts, web tech, SMB shares, SNMP, AD, DNS.
"""
from __future__ import annotations
import logging
import re
import socket
import ssl
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

log = logging.getLogger("net_scan.recon")


# ------------------------------------------------------------------ 1. Nmap NSE
# Ограниченный набор безопасных скриптов (не нагружают сеть)
NSE_SCRIPTS = ",".join([
    "banner",
    "http-title",
    "http-headers",
    "http-server-header",
    "smb-os-discovery",
    "smb-enum-shares",
    "ssh-hostkey",
    "ssl-cert",
    "mysql-info",
    "ms-sql-info",
    "snmp-info",
    "upnp-info",
    "ntp-info",
    "rdp-enum-encryption",
])


def nmap_scripts(ip: str, ports: List[int]) -> Dict[str, Any]:
    try:
        import nmap  # type: ignore
    except ImportError:
        return {}
    if not ports:
        return {}
    port_arg = ",".join(str(p) for p in sorted(set(ports))[:50])
    try:
        nm = nmap.PortScanner()
        nm.scan(
            hosts=ip,
            arguments=f"-sV -Pn -T4 -p {port_arg} --script={NSE_SCRIPTS}",
        )
        if ip not in nm.all_hosts():
            return {}
        info = nm[ip]
        result: Dict[str, Any] = {"os_match": info.get("osmatch", [])[:3]}
        services = []
        for proto in info.all_protocols():
            for port in info[proto].keys():
                svc = info[proto][port]
                entry = {
                    "port": port,
                    "proto": proto,
                    "name": svc.get("name"),
                    "product": svc.get("product"),
                    "version": svc.get("version"),
                    "extra": svc.get("extrainfo"),
                    "scripts": svc.get("script") or {},
                }
                services.append(entry)
        result["services"] = services
        return result
    except Exception as e:  # noqa: BLE001
        log.debug("nmap scripts for %s failed: %s", ip, e)
        return {}


# ------------------------------------------------------------------ 2. Web recon
_WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888, 9000, 8880)


def web_recon(ip: str, ports: List[int]) -> List[Dict[str, Any]]:
    found = []
    for port in ports:
        if port not in _WEB_PORTS:
            continue
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{ip}:{port}/"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                url, headers={"User-Agent": "Mozilla/5.0 (compatible; recon)"}
            )
            with urllib.request.urlopen(req, timeout=4, context=ctx) as r:
                body = r.read(4096).decode("utf-8", errors="ignore")
                headers = {k: v for k, v in r.headers.items()
                           if k.lower() in ("server", "x-powered-by",
                                            "x-generator", "set-cookie",
                                            "x-aspnet-version",
                                            "x-frame-options",
                                            "content-security-policy",
                                            "strict-transport-security")}
                title = ""
                m = re.search(r"<title[^>]*>(.*?)</title>", body,
                              re.IGNORECASE | re.DOTALL)
                if m:
                    title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
                # Признаки CMS
                cms = []
                low = body.lower()
                if "wp-content" in low or "wp-includes" in low:
                    cms.append("WordPress")
                if "joomla" in low:
                    cms.append("Joomla")
                if "drupal" in low:
                    cms.append("Drupal")
                if "_next/static" in low:
                    cms.append("Next.js")
                if "react" in low and "data-reactroot" in low:
                    cms.append("React")
                if "csrf" in low and "django" in low:
                    cms.append("Django")
                found.append({
                    "port": port,
                    "url": url,
                    "status": r.status,
                    "title": title,
                    "server": headers.get("Server", ""),
                    "powered_by": headers.get("X-Powered-By", ""),
                    "cms": cms,
                    "headers": headers,
                })
        except Exception:  # noqa: BLE001
            continue
    return found


# ------------------------------------------------------------------ 3. SMB recon
def smb_recon(ip: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    # Попытка 1: impacket (даёт максимум)
    try:
        from impacket.smbconnection import SMBConnection  # type: ignore
        conn = SMBConnection(ip, ip, timeout=4)
        result["os"] = conn.getServerOS()
        result["domain"] = conn.getServerDomain()
        result["name"] = conn.getServerName()
        try:
            shares = conn.listShares()
            share_list = []
            for s in shares:
                name = s["shi1_netname"][:-1] if s["shi1_netname"].endswith("\x00") else s["shi1_netname"]
                share_list.append(name)
            result["shares"] = share_list
        except Exception:
            result["shares"] = []
        # Null session
        try:
            conn.login("", "")
            result["null_session"] = True
            try:
                conn.logoff()
            except Exception:
                pass
        except Exception:
            result["null_session"] = False
    except ImportError:
        pass
    except Exception:
        pass

    # Попытка 2: nmap (если impacket отсутствует или не дал данных)
    if not result.get("os"):
        try:
            import nmap  # type: ignore
            nm = nmap.PortScanner()
            nm.scan(hosts=ip, arguments="-p 445 -Pn --script=smb-os-discovery,smb-enum-shares,smb-enum-users")
            if ip in nm.all_hosts():
                for proto in nm[ip].all_protocols():
                    for port in nm[ip][proto]:
                        s = nm[ip][proto][port].get("script") or {}
                        if "smb-os-discovery" in s:
                            out = s["smb-os-discovery"]
                            result["os"] = out
                        if "smb-enum-shares" in s:
                            result["shares_raw"] = s["smb-enum-shares"]
                        if "smb-enum-users" in s:
                            result["users_raw"] = s["smb-enum-users"]
        except Exception:  # noqa: BLE001
            pass

    return result


# ------------------------------------------------------------------ 4. SNMP
SNMP_COMMUNITIES = ["public", "private", "cisco", "admin", "manager"]


def snmp_recon(ip: str) -> Dict[str, Any]:
    # Попытка 1: pysnmp
    try:
        from pysnmp.hlapi import (  # type: ignore
            CommunityData, ContextData, ObjectIdentity, ObjectType,
            SnmpEngine, UdpTransportTarget, getCmd,
        )
        for comm in SNMP_COMMUNITIES:
            try:
                iterator = getCmd(
                    SnmpEngine(),
                    CommunityData(comm, mpModel=1),
                    UdpTransportTarget((ip, 161), timeout=1, retries=0),
                    ContextData(),
                    ObjectType(ObjectIdentity("SNMPv2-MIB", "sysDescr", 0)),
                    ObjectType(ObjectIdentity("SNMPv2-MIB", "sysName", 0)),
                    ObjectType(ObjectIdentity("SNMPv2-MIB", "sysContact", 0)),
                )
                err_ind, err_status, _, var_binds = next(iterator)
                if not err_ind and not err_status:
                    return {
                        "community": comm,
                        "sysDescr": str(var_binds[0][1]),
                        "sysName": str(var_binds[1][1]),
                        "sysContact": str(var_binds[2][1]),
                    }
            except Exception:  # noqa: BLE001
                continue
    except ImportError:
        pass

    # Попытка 2: snmpwalk (Windows/Linux)
    for comm in SNMP_COMMUNITIES:
        try:
            out = subprocess.check_output(
                ["snmpwalk", "-v", "2c", "-c", comm, "-t", "2",
                 ip, "1.3.6.1.2.1.1"],
                timeout=4, text=True, stderr=subprocess.DEVNULL,
            )
            if out:
                return {"community": comm, "raw": out[:500]}
        except Exception:  # noqa: BLE001
            continue
    return {}


# ------------------------------------------------------------------ 5. AD (LDAP)
def ad_recon(ip: str) -> Dict[str, Any]:
    try:
        from ldap3 import Server, Connection  # type: ignore
        server = Server(ip, connect_timeout=3, get_info="NO_INFO")
        conn = Connection(server, auto_bind=True)
        result: Dict[str, Any] = {"anonymous_bind": True}
        try:
            conn.search("", "(objectClass=*)",
                        attributes=["defaultNamingContext", "rootDomainNamingContext",
                                    "dnsHostName", "serverName"],
                        search_scope="BASE")
            if conn.entries:
                e = conn.entries[0]
                for attr in ("defaultNamingContext", "rootDomainNamingContext",
                             "dnsHostName", "serverName"):
                    try:
                        val = e[attr].value
                        if val:
                            result[attr] = str(val)
                    except Exception:
                        pass
        except Exception:
            pass
        try:
            conn.unbind()
        except Exception:
            pass
        return result
    except ImportError:
        pass
    except Exception:
        pass
    return {}


# ------------------------------------------------------------------ 6. DNS zone transfer
def dns_axfr(domain: str, ns_ip: str) -> Dict[str, Any]:
    try:
        import dns.query  # type: ignore
        import dns.zone  # type: ignore
        z = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=5))
        names = [str(n) for n in z.nodes.keys()]
        return {"domain": domain, "axfr": True, "records_count": len(names),
                "sample": names[:40]}
    except ImportError:
        return {}
    except Exception:
        return {}


# ------------------------------------------------------------------ 7. MAIN
def run_recon(devices: List[Dict], config: Dict) -> Dict[str, Any]:
    cfg = config.get("recon") or {}
    if not cfg.get("enabled", True):
        return {}

    max_devs = int(cfg.get("max_devices", 50))
    # Только устройства с открытыми портами
    candidates = [d for d in devices if d.get("ports")][:max_devs]
    log.info("Recon: scanning %d devices (of %d)", len(candidates), len(devices))

    results: Dict[str, Any] = {}

    def _scan(d: Dict) -> tuple:
        ip = d.get("ip")
        if not ip:
            return ip, {}
        ports = [int(p["port"]) for p in d.get("ports", [])
                 if str(p.get("port", "")).isdigit()]
        try:
            info = {
                "web": web_recon(ip, ports),
                "smb": smb_recon(ip) if 445 in ports else {},
                "snmp": snmp_recon(ip) if 161 in ports else {},
                "ad": ad_recon(ip) if (389 in ports or 88 in ports or 636 in ports) else {},
                "nmap": nmap_scripts(ip, ports) if cfg.get("nmap_scripts", True) else {},
            }
            info = {k: v for k, v in info.items() if v}
            return ip, info
        except Exception as e:  # noqa: BLE001
            log.debug("recon(%s): %s", ip, e)
            return ip, {}

    # Параллельно, но аккуратно — 4 устройства одновременно
    with ThreadPoolExecutor(max_workers=4) as pool:
        for ip, info in pool.map(_scan, candidates):
            if info:
                results[ip] = info

    # DNS zone transfers (если найден DNS-сервер и домен)
    dns_devices = [d for d in devices if 53 in
                   {int(p["port"]) for p in d.get("ports", [])
                    if str(p.get("port", "")).isdigit()}]
    domains = set()
    for d in devices:
        h = d.get("hostname") or ""
        if "." in h:
            domains.add(h.split(".", 1)[1])
    for dnssrv in dns_devices[:3]:
        for dom in list(domains)[:3]:
            ax = dns_axfr(dom, dnssrv.get("ip", ""))
            if ax.get("axfr"):
                results.setdefault(dnssrv.get("ip"), {})["dns_axfr"] = ax
                log.warning("AXFR zone transfer SUCCESS: %s → %s", dnssrv.get("ip"), dom)

    log.info("Recon complete: %d devices with data", len(results))
    return results