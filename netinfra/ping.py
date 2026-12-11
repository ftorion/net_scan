import logging
import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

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


def _ping_cmd(ip: str, count: int):
    if platform.system() == "Windows":
        return ["ping", "-n", str(count), "-w", "1000", ip]
    return ["ping", "-c", str(count), "-W", "1", ip]


def ping_host(ip: str, count: int = 3) -> dict:
    try:
        r = subprocess.run(_ping_cmd(ip, count),
                           capture_output=True, timeout=count + 5)
    except Exception:
        return {"alive": False, "avg_latency_ms": None,
                "loss_pct": 100.0, "jitter_ms": None}

    text = _decode(r.stdout)
    alive = r.returncode == 0
    latencies = []
    for m in re.finditer(r"[Tt]ime[=<]\s*([\d.]+)\s*(?:ms|мс)", text):
        try:
            latencies.append(float(m.group(1)))
        except ValueError:
            pass

    if latencies:
        avg = sum(latencies) / len(latencies)
        jitter = (max(latencies) - min(latencies)) if len(latencies) > 1 else 0.0
    else:
        avg, jitter = None, None
    loss = 100.0 * (count - len(latencies)) / count
    return {"alive": alive, "avg_latency_ms": avg,
            "loss_pct": loss, "jitter_ms": jitter}


def ping_all(ips, count: int = 3, max_workers: int = 30) -> dict:
    results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(ping_host, ip, count): ip for ip in ips}
        for fut in futures:
            ip = futures[fut]
            try:
                results[ip] = fut.result()
            except Exception:
                results[ip] = {"alive": False, "avg_latency_ms": None,
                               "loss_pct": 100.0, "jitter_ms": None}
    return results