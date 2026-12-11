import logging
import socket
import ssl
from datetime import datetime, timezone

log = logging.getLogger(__name__)


def check_cert(ip: str, port: int = 443, timeout: float = 3.0) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"error": "no certificate"}
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter")
                exp_days = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    exp = exp.replace(tzinfo=timezone.utc)
                    exp_days = (exp - datetime.now(timezone.utc)).days
                self_signed = subject.get("commonName") == issuer.get("commonName")
                return {
                    "subject": subject.get("commonName", ""),
                    "issuer": issuer.get("organizationName", ""),
                    "expires_in_days": exp_days,
                    "self_signed": self_signed,
                }
    except Exception as e:
        return {"error": str(e)}


def check_tls_for_hosts(devices, scans) -> dict:
    results = {}
    for d in devices:
        ip = d["ip"]
        services = (scans.get(ip) or {}).get("services") or []
        for s in services:
            if s.get("port") == 443:
                tls = check_cert(ip, 443)
                if tls and "error" not in tls:
                    results[ip] = tls
                break
    return results