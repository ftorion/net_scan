"""Web security audit: headers, sensitive files, methods, tech."""
from __future__ import annotations
import logging
import re
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

log = logging.getLogger("net_scan.web_audit")

SENSITIVE_PATHS = [
    "/.git/config", "/.git/HEAD", "/.env", "/config.php", "/wp-config.php",
    "/backup.sql", "/backup.zip", "/dump.sql", "/phpinfo.php", "/admin/",
    "/manager/html", "/.htaccess", "/server-status", "/.DS_Store",
    "/api/swagger.json", "/swagger-ui.html", "/actuator/env",
]
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Frame-Options": "Clickjacking",
    "X-Content-Type-Options": "MIME-sniffing",
    "Referrer-Policy": "Referrer",
    "Permissions-Policy": "Permissions",
}


def _check_path(base_url: str, path: str) -> Dict[str, Any] | None:
    url = base_url.rstrip("/") + path
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent": "net_scan/1.0"})
        with urllib.request.urlopen(req, timeout=3, context=ctx) as r:
            if r.status == 200:
                body = r.read(2048).decode("utf-8", errors="ignore")
                # Проверяем, что это не кастомная 404
                if "not found" in body.lower() or "404" in body[:100]:
                    return None
                return {"path": path, "url": url, "status": 200,
                        "preview": body[:100]}
    except Exception:
        pass
    return None


def audit_url(url: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "url": url, "missing_headers": [], "sensitive_files": [],
        "methods": [], "server": "", "powered_by": "", "issues": [],
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent": "net_scan/1.0"})
        with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            result["server"] = headers.get("server", "")
            result["powered_by"] = headers.get("x-powered-by", "")

            # 1. Заголовки безопасности
            for h, name in SECURITY_HEADERS.items():
                if h.lower() not in headers:
                    result["missing_headers"].append(h)

            # 2. Directory listing
            body = r.read(4096).decode("utf-8", errors="ignore")
            if "<title>Index of /" in body:
                result["issues"].append("Directory listing включён")
                result["sensitive_files"].append(
                    {"path": "/", "url": url, "status": 200,
                     "preview": "Directory listing"})

    except Exception as e:  # noqa: BLE001
        log.debug("web_audit %s: %s", url, e)
        return result

    # 3. Sensitive files (параллельно)
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(_check_path, url, p) for p in SENSITIVE_PATHS]
        for f in futures:
            res = f.result()
            if res:
                result["sensitive_files"].append(res)

    # 4. Опасные HTTP-методы
    try:
        req = urllib.request.Request(
            url, method="OPTIONS",
            headers={"User-Agent": "net_scan/1.0"})
        with urllib.request.urlopen(req, timeout=3, context=ctx) as r:
            allow = r.headers.get("Allow", "")
            if allow:
                dangerous = [m for m in ("PUT", "DELETE", "TRACE")
                             if m in allow]
                if dangerous:
                    result["methods"] = dangerous
    except Exception:
        pass

    return result


def run_web_audit(devices: List[Dict], config: Dict) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    web_ports = {80, 443, 8080, 8443, 8000, 8888, 9000, 8880}

    for d in devices:
        ip = d.get("ip")
        ports = {int(p["port"]) for p in d.get("ports", [])
                 if str(p.get("port", "")).isdigit()}
        targets = []
        for p in ports & web_ports:
            scheme = "https" if p in (443, 8443) else "http"
            targets.append(f"{scheme}://{ip}:{p}/")

        for url in targets[:3]:
            r = audit_url(url)
            if r.get("missing_headers") or r.get("sensitive_files") or r.get("methods"):
                results[url] = r

    return results