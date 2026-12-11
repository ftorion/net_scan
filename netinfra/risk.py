"""
Расширенный скоринг риска.

Каждый фактор — отдельный объект RiskFactor с рекомендацией по устранению.
Итоговый score нормирован 0..100, severity: low/medium/high/critical.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


# ------------------------------------------------------------------ данные
DANGEROUS_PORTS: Dict[int, tuple] = {
    21:   ("FTP",            20, "FTP передаёт данные в открытом виде"),
    23:   ("Telnet",         35, "Telnet — открытый текст, риск перехвата"),
    25:   ("SMTP",           10, "SMTP — возможен открытый релей"),
    69:   ("TFTP",           25, "TFTP без аутентификации"),
    111:  ("RPCBind",        15, "RPCBind раскрывает внутренние сервисы"),
    135:  ("MSRPC",          15, "MSRPC — частый вектор атак"),
    139:  ("NetBIOS",        20, "NetBIOS устарел и уязвим"),
    445:  ("SMB",            30, "SMB — цель EternalBlue/WannaCry"),
    512:  ("rexec",          25, "rexec — устаревший небезопасный протокол"),
    513:  ("rlogin",         25, "rlogin — устаревший"),
    514:  ("rsh",            25, "rsh — устаревший"),
    1433: ("MSSQL",          15, "MSSQL — ограничить доступ"),
    1521: ("Oracle",         15, "Oracle DB — не должен быть доступен извне"),
    3306: ("MySQL",          15, "MySQL — ограничить доступ"),
    3389: ("RDP",            30, "RDP — частая цель брутфорса"),
    5432: ("PostgreSQL",     15, "PostgreSQL — ограничить доступ"),
    5900: ("VNC",            30, "VNC часто без аутентификации"),
    5985: ("WinRM HTTP",     20, "WinRM без TLS"),
    6379: ("Redis",          25, "Redis без аутентификации"),
    9200: ("Elasticsearch",  20, "Elasticsearch без аутентификации"),
    11211:("Memcached",      20, "Memcached — amplification-атаки"),
    27017:("MongoDB",        25, "MongoDB без аутентификации"),
}


@dataclass
class RiskFactor:
    id: str
    weight: float
    message: str
    remediation: str
    cve: Optional[str] = None


@dataclass
class RiskAssessment:
    score: float = 0.0
    severity: str = "low"
    factors: List[RiskFactor] = field(default_factory=list)
    attack_surface: float = 0.0
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": round(self.score, 2),
            "severity": self.severity,
            "attack_surface": round(self.attack_surface, 2),
            "factors": [f.__dict__ for f in self.factors],
            "recommendations": self.recommendations,
        }


# ------------------------------------------------------------------ helpers
def _severity(score: float) -> str:
    if score >= 75: return "critical"
    if score >= 50: return "high"
    if score >= 25: return "medium"
    return "low"


def _cve_weight(sev: str) -> float:
    return {"CRITICAL": 35.0, "HIGH": 22.0, "MEDIUM": 10.0,
            "LOW": 4.0, "NONE": 0.0}.get((sev or "").upper(), 5.0)


def _in_cidr(ip: str, cidrs: List[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def _criticality(ip: str, table: Dict[str, float]) -> float:
    """Возвращает максимальный подходящий коэффициент критичности."""
    best = 0.0
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 0.0
    for key, mult in table.items():
        try:
            if "/" in key:
                if addr in ipaddress.ip_network(key, strict=False):
                    best = max(best, float(mult))
            else:
                if str(addr) == key:
                    best = max(best, float(mult))
        except (ValueError, TypeError):
            continue
    return best


# ------------------------------------------------------------------ основной API
def assess(
    device: Dict[str, Any],
    *,
    cve_provider: Optional[Callable[[Dict], List[Dict]]] = None,
    epss_provider: Optional[Callable[[str], Optional[float]]] = None,
    kev_provider: Optional[Callable[[str], bool]] = None,
    tls_checker: Optional[Callable[[str, int], Optional[Dict]]] = None,
    critical_assets: Optional[Dict[str, float]] = None,
    external_cidrs: Optional[List[str]] = None,
    use_epss: bool = True,
    use_kev: bool = True,
) -> RiskAssessment:
    """device: {"ip","hostname","ports":[{port,proto,service,banner}],"vendor","os",...}"""
    critical_assets = critical_assets or {}
    external_cidrs = external_cidrs or []

    ip = device.get("ip", "")
    host = device.get("hostname") or ip
    ports = device.get("ports") or []
    factors: List[RiskFactor] = []
    recommendations: List[str] = []

    # 1. Опасные порты
    for p in ports:
        try:
            port = int(p.get("port"))
        except (TypeError, ValueError):
            continue
        if port in DANGEROUS_PORTS:
            name, w, msg = DANGEROUS_PORTS[port]
            factors.append(RiskFactor(
                id=f"port_{port}",
                weight=float(w),
                message=f"Открыт {name} ({port}) — {msg}",
                remediation=f"Закрыть порт {port} или ограничить доступ по ACL/VPN",
            ))

    # 2. CVE
    if cve_provider:
        for p in ports:
            try:
                vulns = cve_provider(p) or []
            except Exception:
                vulns = []
            for v in vulns:
                cve_id = v.get("id") or v.get("cve") or ""
                sev = v.get("severity", "MEDIUM")
                w = _cve_weight(sev)
                if use_kev and kev_provider and cve_id and kev_provider(cve_id):
                    w += 20.0
                if use_epss and epss_provider and cve_id:
                    try:
                        epss = epss_provider(cve_id)
                        if epss:
                            w *= (1.0 + float(epss))
                    except Exception:
                        pass
                factors.append(RiskFactor(
                    id=f"cve_{cve_id}",
                    weight=w,
                    message=f"{cve_id} ({sev}) в сервисе {p.get('service','?')}:{p.get('port')}",
                    remediation=f"Обновить {p.get('service','ПО')} или применить патч",
                    cve=cve_id,
                ))

    # 3. TLS
    if tls_checker:
        for p in ports:
            port = p.get("port")
            svc = (p.get("service") or "").lower()
            if port and ("https" in svc or port in (443, 8443, 993, 995, 465)):
                try:
                    info = tls_checker(ip, int(port))
                except Exception:
                    info = None
                if info:
                    if info.get("self_signed"):
                        factors.append(RiskFactor("tls_self_signed", 15,
                            f"Самоподписанный сертификат на {port}",
                            "Установить сертификат от доверенного УЦ"))
                    days = info.get("days_to_expiry")
                    if isinstance(days, int) and days < 30:
                        factors.append(RiskFactor("tls_expiring", 10,
                            f"Сертификат истекает через {days} дн. ({port})",
                            "Продлить сертификат"))
                    if info.get("protocol") in ("TLSv1.0", "TLSv1.1", "SSLv3"):
                        factors.append(RiskFactor("tls_old", 20,
                            f"Устаревший {info['protocol']} на {port}",
                            "Включить TLS 1.2+"))

    # 4. Критичность + экспозиция — множители, не отдельные факторы
    base = sum(f.weight for f in factors)
    crit = _criticality(ip, critical_assets)
    if crit > 0:
        base *= (1.0 + crit)
        recommendations.append(f"{host}: критичный актив (коэф. {crit:.2f})")
    if _in_cidr(ip, external_cidrs):
        base += 30.0
        recommendations.append(f"{host}: доступен из интернета (+30 к риску)")

    # 5. Attack surface — ширина поверхности
    n_open = len(ports)
    attack_surface = min(100.0, n_open * 4.0 + sum(f.weight for f in factors) * 0.5)

    # 6. Нормализация
    score = max(0.0, min(100.0, base))
    sev = _severity(score)

    # 7. Рекомендации (уникальные, приоритезированные)
    seen = set()
    for f in sorted(factors, key=lambda x: -x.weight):
        if f.remediation and f.remediation not in seen:
            recommendations.append(f.remediation)
            seen.add(f.remediation)

    return RiskAssessment(
        score=score,
        severity=sev,
        factors=factors,
        attack_surface=attack_surface,
        recommendations=recommendations,
    )


def network_summary(assessments: List[RiskAssessment]) -> Dict[str, Any]:
    """Агрегированные метрики по всей сети."""
    if not assessments:
        return {"count": 0, "avg": 0, "max": 0, "by_severity": {}}
    scores = [a.score for a in assessments]
    by_sev: Dict[str, int] = {}
    for a in assessments:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    return {
        "count": len(assessments),
        "avg": round(sum(scores) / len(scores), 2),
        "max": round(max(scores), 2),
        "by_severity": by_sev,
    }