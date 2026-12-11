import logging
import os
import shutil
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

log = logging.getLogger(__name__)

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds",
    993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb",
}


def _nmap_available(nmap_path: str) -> bool:
    if shutil.which(nmap_path):
        return True
    for p in (r"C:\Program Files (x86)\Nmap\nmap.exe",
              r"C:\Program Files\Nmap\nmap.exe",
              "/usr/bin/nmap", "/usr/local/bin/nmap"):
        if os.path.exists(p):
            return True
    return False


def _banner(ip: str, port: int, timeout: float = 1.0) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                return s.recv(256).decode("utf-8", errors="replace").strip()
            except (socket.timeout, ConnectionError):
                if port in (80, 8080):
                    try:
                        s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                        return s.recv(256).decode("utf-8", errors="replace").strip()
                    except Exception:
                        return ""
                return ""
    except Exception:
        return ""


def _scan_one_socket(ip: str, ports, timeout: float = 1.0) -> dict:
    services = []
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                pass
            banner = _banner(ip, port, timeout=min(timeout, 0.5))
            services.append({
                "port": port, "protocol": "tcp",
                "name": COMMON_PORTS.get(port, "unknown"),
                "product": banner[:60], "version": "",
            })
        except Exception:
            continue
    return {"ip": ip, "hostname": "", "os": "", "services": services}


def _scan_socket(devices, max_workers: int = 30) -> dict:
    log.info(f"Сервис-скан (встроенный, без nmap) {len(devices)} хостов")
    results = {}
    total = len(devices)
    ports = list(COMMON_PORTS.keys())
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_scan_one_socket, d["ip"], ports): d["ip"]
                   for d in devices}
        for i, fut in enumerate(as_completed(futures), 1):
            ip = futures[fut]
            try:
                results[ip] = fut.result()
            except Exception:
                results[ip] = {"ip": ip, "hostname": "", "os": "", "services": []}
            if i % 10 == 0 or i == total:
                log.info(f"  скан: {i}/{total}")
    return results


def scan_host(ip: str, nmap_args: str, nmap_path: str) -> dict:
    try:
        import nmap
    except ImportError:
        return {"ip": ip, "hostname": "", "os": "", "services": []}
    nm = nmap.PortScanner(nmap_search_path=(nmap_path,))
    try:
        nm.scan(hosts=ip, arguments=nmap_args)
    except Exception as e:
        log.debug(f"nmap {ip}: {e}")
        return {"ip": ip, "hostname": "", "os": "", "services": []}
    services, hostname, os_guess = [], "", ""
    if ip in nm.all_hosts():
        hostname = nm[ip].hostname() or ""
        for proto in nm[ip].all_protocols():
            for port, info in nm[ip][proto].items():
                if info.get("state") == "open":
                    services.append({
                        "port": port, "protocol": proto,
                        "name": info.get("name", ""),
                        "product": info.get("product", ""),
                        "version": info.get("version", ""),
                    })
        for osm in nm[ip].get("osmatch", [])[:1]:
            os_guess = f"{osm.get('name','')} ({osm.get('accuracy','')}%)"
    return {"ip": ip, "hostname": hostname, "os": os_guess, "services": services}


def _scan_nmap(devices, nmap_args, nmap_path, max_workers) -> dict:
    log.info(f"Сервис-скан (nmap) {len(devices)} хостов")
    results = {}
    total = len(devices)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(scan_host, d["ip"], nmap_args, nmap_path): d["ip"]
                   for d in devices}
        for i, fut in enumerate(as_completed(futures), 1):
            ip = futures[fut]
            try:
                results[ip] = fut.result()
            except Exception:
                results[ip] = {"ip": ip, "hostname": "", "os": "", "services": []}
            if i % 5 == 0 or i == total:
                log.info(f"  скан: {i}/{total}")
    return results


def scan_all(devices, nmap_args: str, nmap_path: str, max_workers: int = 10):
    if not devices:
        return {}
    if _nmap_available(nmap_path):
        return _scan_nmap(devices, nmap_args, nmap_path, max_workers)
    log.warning("nmap не найден — встроенный сканер портов (без версий ОС)")
    return _scan_socket(devices, max_workers=max_workers)