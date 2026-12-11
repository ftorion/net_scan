import logging
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

log = logging.getLogger(__name__)


def _decode(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", errors="replace")


def _run(cmd, timeout: float) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return _decode(r.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def _reverse_dns(ip: str, timeout: float = 2.0) -> str:
    text = _run(["nslookup", ip], timeout)
    for line in text.splitlines():
        m = re.search(r"(?:Name|name|Имя)\s*[:=]\s*(\S+)", line)
        if m:
            name = m.group(1).rstrip(".")
            if "in-addr.arpa" in name or name == ip:
                continue
            return name
    return ""


def resolve_name(ip: str) -> dict:
    name = _reverse_dns(ip)
    if name:
        return {"name": name, "source": "dns"}
    return {"name": "", "source": ""}


def resolve_all(ips, max_workers: int = 40, total_timeout: float = 20.0) -> dict:
    results = {}
    done = 0
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(resolve_name, ip): ip for ip in ips}
        try:
            for fut in as_completed(futures, timeout=total_timeout):
                ip = futures[fut]
                try:
                    results[ip] = fut.result()
                except Exception:
                    results[ip] = {"name": "", "source": ""}
                done += 1
                if done % 20 == 0:
                    log.info(f"  резолв: {done}/{len(ips)}")
        except Exception:
            log.warning(f"  резолв не уложился в {total_timeout}s")
    for ip in ips:
        results.setdefault(ip, {"name": "", "source": ""})
    return results