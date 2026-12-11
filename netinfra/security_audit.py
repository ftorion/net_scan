"""
Deep security audit for non-expert admins.

Every finding has:
  - title         — что не так (коротко)
  - what_bad      — что именно обнаружено
  - why_bad       — почему это опасно (для человека, не для безопасника)
  - impact        — что может случиться если атакуют
  - how_fix       — пошагово что делать
  - severity      — critical / high / medium / low
  - category      — network / patches / encryption / access / isolation / data
  - affected      — список IP
  - refs          — ссылки на CVE / инструкции
"""
from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# ------------------------------------------------------------------ модели
@dataclass
class Finding:
    id: str
    title: str
    what_bad: str
    why_bad: str
    impact: str
    how_fix: List[str]
    severity: str          # critical / high / medium / low
    category: str
    affected: List[str] = field(default_factory=list)
    refs: List[str] = field(default_factory=list)
    cve: Optional[str] = None
    fix_time: str = "—"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "title": self.title,
            "what_bad": self.what_bad, "why_bad": self.why_bad,
            "impact": self.impact, "how_fix": self.how_fix,
            "severity": self.severity, "category": self.category,
            "affected": self.affected, "refs": self.refs,
            "cve": self.cve, "fix_time": self.fix_time,
        }


# ------------------------------------------------------------------ категории
CATEGORIES = {
    "network":    "Сетевая безопасность",
    "patches":    "Обновления и патчи",
    "encryption": "Шифрование и сертификаты",
    "access":     "Управление доступом",
    "isolation":  "Изоляция критичных систем",
    "data":       "Защита данных",
}

CATEGORY_WEIGHTS = {
    "network": 1.2,
    "patches": 1.5,
    "encryption": 1.0,
    "access": 1.3,
    "isolation": 1.5,
    "data": 1.4,
}


# ------------------------------------------------------------------ утилиты
def _ports(d: Dict) -> set:
    return {int(p["port"]) for p in (d.get("ports") or [])
            if str(p.get("port", "")).isdigit()}


def _svc(d: Dict, port: int) -> Dict:
    for p in d.get("ports") or []:
        try:
            if int(p.get("port", 0)) == port:
                return p
        except (TypeError, ValueError):
            continue
    return {}


def _add_ip(f: Finding, ip: str) -> None:
    if ip and ip not in f.affected:
        f.affected.append(ip)


# ------------------------------------------------------------------ проверки
def _check_network(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []

    # ---- Telnet ----
    f = Finding(
        id="telnet_open", category="network", severity="critical",
        title="Telnet открыт (порт 23)",
        what_bad="Telnet-сервис отвечает на запросы",
        why_bad="Telnet передаёт логин и пароль в открытом виде — "
                "их может прочитать любой, кто находится в той же сети. "
                "Это как кричать пароль через комнату.",
        impact="Атакующий подсмотрит пароль администратора и получит "
               "полный доступ к оборудованию.",
        how_fix=[
            "1. Найдите устройства с открытым портом 23 (список ниже).",
            "2. Зайдите в настройки каждого: обычно это роутер, свитч или старый принтер.",
            "3. Отключите Telnet, включите SSH (порт 22).",
            "4. Если Telnet — встроенный в оборудование (например, старый свитч), "
            "закройте к нему доступ по сети: пусть настраивают только через "
            "консольный кабель.",
            "5. Проверьте, что порт 23 закрыт: `nmap -p 23 <IP>`.",
        ],
        fix_time="1–2 часа",
        refs=["https://ru.wikipedia.org/wiki/Telnet"],
    )
    for d in devices:
        if 23 in _ports(d):
            _add_ip(f, d.get("ip"))
    if f.affected:
        findings.append(f)

    # ---- FTP ----
    f = Finding(
        id="ftp_open", category="network", severity="high",
        title="FTP открыт (порт 21)",
        what_bad="FTP-сервер принимает подключения",
        why_bad="FTP, как и Telnet, передаёт пароли в открытом виде. "
                "Кроме того, FTP часто настроен на анонимный доступ — "
                "тогда файлы может скачать кто угодно.",
        impact="Утечка файлов (документы, бэкапы, конфиги) или "
               "загрузка вредоносного файла на сервер.",
        how_fix=[
            "1. Определите устройства с портом 21.",
            "2. Замените FTP на SFTP (порт 22) или FTPS (порт 990).",
            "3. Если FTP нужен — настройте доступ только с конкретных IP.",
            "4. Отключите анонимный вход (anonymous).",
        ],
        fix_time="2–4 часа",
    )
    for d in devices:
        if 21 in _ports(d):
            _add_ip(f, d.get("ip"))
    if f.affected:
        findings.append(f)

    # ---- SMB (445/139) ----
    f = Finding(
        id="smb_exposed", category="network", severity="critical",
        title="SMB открыт (445/139)",
        what_bad="Протокол общей папки Windows отвечает по сети",
        why_bad="Именно через SMB распространялись вирусы WannaCry и "
                "NotPetya. Если Windows-компьютер не обновлён, "
                "атакующий вводит одну команду — и шифрует все файлы "
                "в компании.",
        impact="Полное шифрование файлов вымогателем за минуты. "
               "Потеря данных, простой бизнеса.",
        how_fix=[
            "1. Отключите SMBv1 на всех Windows-машинах "
            "(Панель управления → Программы и компоненты → "
            "Включение компонентов Windows → SMB 1.0 отключить).",
            "2. Убедитесь, что SMB недоступен из интернета.",
            "3. Ограничьте SMB только внутри локальной сети через "
            "настройки брандмауэра.",
            "4. Установите патч MS17-010 на все Windows-машины.",
            "5. Настройте антивирус + резервные копии на отдельный сервер.",
        ],
        fix_time="2–4 часа",
        refs=["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0144"],
    )
    for d in devices:
        if 445 in _ports(d) or 139 in _ports(d):
            _add_ip(f, d.get("ip"))
    if f.affected:
        findings.append(f)

    # ---- RDP ----
    f = Finding(
        id="rdp_open", category="access", severity="critical",
        title="RDP открыт (3389)",
        what_bad="Удалённый рабочий стол Windows доступен по сети",
        why_bad="RDP — самая частая цель брутфорса. "
                "Атакующий подбирает пароль (часто это admin/admin) "
                "и получает полный контроль над компьютером.",
        impact="Захват рабочей станции → кража данных компании → "
               "установка программ-вымогателей.",
        how_fix=[
            "1. Закройте RDP для всех, кроме доверенных IP.",
            "2. Включите двухфакторную аутентификацию (2FA) для RDP.",
            "3. Установите сложные пароли (12+ символов).",
            "4. Ограничьте количество попыток входа (Account Lockout Policy).",
            "5. Используйте VPN для удалённого доступа, а не прямой RDP.",
            "6. Включите Network Level Authentication (NLA).",
        ],
        fix_time="1–3 часа",
    )
    for d in devices:
        if 3389 in _ports(d):
            _add_ip(f, d.get("ip"))
    if f.affected:
        findings.append(f)

    # ---- VNC ----
    f = Finding(
        id="vnc_open", category="access", severity="high",
        title="VNC открыт (5900)",
        what_bad="Сервер удалённого экрана отвечает по сети",
        why_bad="VNC часто запускают без пароля или с паролем 'password'. "
                "Если кто-то получит доступ — увидит и будет "
                "управлять вашим рабочим столом.",
        impact="Полный захват рабочей станции, кража данных, "
               "просмотр экрана в реальном времени.",
        how_fix=[
            "1. Установите VNC-пароль (8+ символов).",
            "2. Ограничьте доступ по IP (только локальная сеть).",
            "3. Идеально — закройте VNC и используйте RDP или SSH-туннель.",
            "4. Включите шифрование (VeNCrypt).",
        ],
        fix_time="1 час",
    )
    for d in devices:
        if 5900 in _ports(d):
            _add_ip(f, d.get("ip"))
    if f.affected:
        findings.append(f)

    return findings


def _check_patches(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []
    cve_devices: Dict[str, List[str]] = defaultdict(list)
    for d in devices:
        ip = d.get("ip", "?")
        for factor in (d.get("risk") or {}).get("factors", []) or []:
            if factor.get("cve"):
                cve_devices[factor["cve"]].append(ip)

    if not cve_devices:
        return findings

    # Группировка по severity CVE
    all_cves = list(cve_devices.keys())
    critical_cves = [c for c in all_cves
                     if any(ip for ip in cve_devices[c])]

    f = Finding(
        id="cve_unpatched", category="patches",
        severity="critical" if len(all_cves) >= 5 else "high",
        title=f"Обнаружено устаревшее ПО с известными уязвимостями "
              f"({len(all_cves)} CVE)",
        what_bad=("На устройствах установлены версии программ, "
                  "для которых опубликованы публичные эксплойты"),
        why_bad="Эксплойт — это готовая программа, которая использует "
                "уязвимость. Атакующему не нужно быть экспертом — "
                "он скачивает эксплойт и запускает. "
                "Чем старше ПО, тем больше таких программ.",
        impact="Полное использование всех дыр, которые нашли "
               "исследователи за время с момента релиза старой версии. "
               "Захват серверов, утечка данных.",
        how_fix=[
            "1. Откройте Excel-отчёт (лист Ports) — там видно, какое ПО "
            "и какой версии работает на каждом устройстве.",
            "2. Составьте таблицу: устройство → программа → версия → "
            "последняя версия.",
            "3. Обновите самое критичное в первую очередь: "
            "веб-серверы (Apache/Nginx/IIS), SSH (OpenSSH), "
            "базы данных (MySQL/PostgreSQL/MSSQL), "
            "сервисы Windows.",
            "4. Заведите привычку: раз в месяц проверяйте обновления "
            "и устанавливайте их.",
            "5. Включите автоматические обновления там, где возможно.",
        ],
        fix_time="1–3 дня",
        affected=sorted({ip for ips in cve_devices.values() for ip in ips}),
    )
    findings.append(f)

    return findings


def _check_encryption(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []

    # ---- Plaintext protocols ----
    pt_map = {21: "FTP", 23: "Telnet", 80: "HTTP",
              110: "POP3", 143: "IMAP", 513: "rlogin"}
    pt_found: Dict[str, List[str]] = defaultdict(list)
    for d in devices:
        ports = _ports(d)
        for p, name in pt_map.items():
            if p in ports:
                pt_found[name].append(d.get("ip", "?"))

    if pt_found:
        f = Finding(
            id="plaintext_protocols", category="encryption", severity="high",
            title="Протоколы без шифрования",
            what_bad=f"Найдены сервисы, передающие данные открытым "
                     f"текстом: {', '.join(sorted(pt_found.keys()))}",
            why_bad="Данные, отправленные по таким протоколам, "
                    "может прочитать любой в той же сети. "
                    "Логины, пароли, содержимое писем, файлы — всё видно "
                    "как на ладони.",
            impact="Перехват учётных данных администратора → "
                   "полный захват инфраструктуры.",
            how_fix=[
                "1. FTP → SFTP (порт 22) или FTPS.",
                "2. Telnet → SSH (порт 22).",
                "3. HTTP → HTTPS (сертификат Let's Encrypt бесплатно).",
                "4. POP3 → POP3S (995). IMAP → IMAPS (993).",
                "5. Проверьте, что старые порты закрыты после настройки.",
            ],
            fix_time="1–2 дня",
        )
        for ips in pt_found.values():
            for ip in ips:
                _add_ip(f, ip)
        findings.append(f)

    # ---- Weak TLS ----
    weak: List[str] = []
    for d in devices:
        tls = d.get("tls") or {}
        if tls.get("protocol") in ("TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"):
            weak.append(d.get("ip", "?"))
    if weak:
        findings.append(Finding(
            id="weak_tls", category="encryption", severity="high",
            title=f"Устаревшие версии TLS ({len(weak)} устройств)",
            what_bad="Устройства используют TLS 1.0 / 1.1 / SSLv3 — "
                     "версии, которые уже взломаны.",
            why_bad="TLS 1.0 и 1.1 содержат известные уязвимости "
                    "(BEAST, POODLE). HTTPS с ними = 'HTTPS на бумаге, "
                    "но на самом деле трафик можно расшифровать'.",
            impact="Расшифровка HTTPS-трафика, перехват сессий, "
                   "кража cookie и паролей.",
            how_fix=[
                "1. Определите устройства с TLS 1.0/1.1 (см. отчёт).",
                "2. Зайдите в настройки веб-сервера (Apache/Nginx/IIS) "
                "и оставьте только TLS 1.2 и TLS 1.3.",
                "3. Для Windows-серверов: используйте IISCrypto — "
                "утилита настраивает TLS в один клик.",
                "4. Проверьте: `nmap --script ssl-enum-ciphers -p 443 <IP>`.",
            ],
            fix_time="2–4 часа",
            affected=weak,
        ))

    # ---- Self-signed ----
    ss: List[str] = []
    for d in devices:
        tls = d.get("tls") or {}
        if tls.get("self_signed"):
            ss.append(d.get("ip", "?"))
    if ss:
        findings.append(Finding(
            id="self_signed_cert", category="encryption", severity="medium",
            title=f"Самоподписанные сертификаты ({len(ss)} устройств)",
            what_bad="Сертификаты подписаны самим устройством, а не "
                     "доверенным удостоверяющим центром.",
            why_bad="Браузеры показывают предупреждение 'Сайт небезопасен'. "
                    "Пользователи привыкают нажимать 'Продолжить' — и это "
                    "открывает дорогу MITM-атакам (перехват через "
                    "поддельный сертификат).",
            impact="Пользователи перестают замечать реальные "
                   "предупреждения безопасности.",
            how_fix=[
                "1. Получите бесплатный сертификат Let's Encrypt "
                "(certbot) для всех публичных сервисов.",
                "2. Для внутренних сервисов — можно использовать "
                "корпоративный CA (Active Directory Certificate Services).",
                "3. Установите корневой сертификат CA на все компьютеры "
                "компании через GPO.",
            ],
            fix_time="1 день",
            affected=ss,
            refs=["https://letsencrypt.org/ru/getting-started/"],
        ))

    # ---- Expiring certs ----
    expiring: List[str] = []
    for d in devices:
        tls = d.get("tls") or {}
        days = tls.get("days_to_expiry")
        if isinstance(days, int) and 0 <= days < 30:
            expiring.append(d.get("ip", "?"))
    if expiring:
        findings.append(Finding(
            id="tls_expiring", category="encryption", severity="medium",
            title=f"Сертификаты скоро истекут ({len(expiring)})",
            what_bad="Срок действия сертификата менее 30 дней.",
            why_bad="После истечения браузеры будут блокировать доступ "
                    "к сервису с ошибкой 'Сертификат недействителен'. "
                    "Пользователи не смогут работать.",
            impact="Простой сервиса, паника пользователей, "
                   "обход проверки сертификата со стороны админа.",
            how_fix=[
                "1. Настройте автоматическое продление "
                "(certbot renew --cron).",
                "2. Установите напоминание за 14 дней до истечения.",
                "3. Для внутренних сертификатов — используйте "
                "автоматическую ротацию в AD CS.",
            ],
            fix_time="1 час",
            affected=expiring,
        ))

    return findings


def _check_access(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []

    # ---- Anonymous / default services ----
    anon: List[str] = []
    for d in devices:
        for p in d.get("ports") or []:
            banner = (p.get("banner") or "").lower()
            service = (p.get("service") or "").lower()
            if ("anonymous" in banner or "public" in banner) and \
               ("ftp" in service or "smb" in service or "nfs" in service):
                anon.append(d.get("ip", "?"))

    if anon:
        findings.append(Finding(
            id="anonymous_access", category="access", severity="critical",
            title="Анонимный доступ к файлам",
            what_bad="Обнаружены сервисы с анонимным доступом",
            why_bad="Любой человек в сети может прочитать, изменить "
                    "или удалить файлы без пароля.",
            impact="Утечка конфиденциальных документов, "
                   "повреждение данных.",
            how_fix=[
                "1. Отключите анонимный доступ в настройках FTP/SMB/NFS.",
                "2. Требуйте аутентификацию для всех подключений.",
                "3. Настройте права: только нужные пользователи "
                "имеют доступ к нужным папкам.",
            ],
            fix_time="2 часа",
            affected=anon,
        ))

    # ---- Exposed admin ----
    admin_ports = {8080: "HTTP-админка", 8443: "HTTPS-админка",
                   9090: "Веб-админка", 5038: "Asterisk AMI",
                   2000: "Cisco SCCP"}
    exposed: Dict[str, List[str]] = defaultdict(list)
    for d in devices:
        for p in _ports(d):
            if p in admin_ports:
                exposed[admin_ports[p]].append(d.get("ip", "?"))
    if exposed:
        f = Finding(
            id="exposed_admin", category="access", severity="high",
            title="Админ-панели открыты в общей сети",
            what_bad=f"Панели управления доступны: "
                     f"{', '.join(sorted(exposed.keys()))}",
            why_bad="Админ-панели — самые ценные цели. Они управляют "
                    "устройством или сервисом целиком. Если пароль "
                    "простой (admin/admin) — это взлом за 5 минут.",
            impact="Полный контроль над устройством, изменение настроек, "
                   "установка бэкдора.",
            how_fix=[
                "1. Смените пароли по умолчанию на сложные (16+ символов).",
                "2. Ограничьте доступ к панелям по IP-адресу "
                "(разрешён только офис).",
                "3. Для удалённого доступа используйте VPN.",
                "4. Включите двухфакторную аутентификацию, если есть.",
                "5. Не используйте HTTP для панелей — только HTTPS.",
            ],
            fix_time="2–4 часа",
        )
        for ips in exposed.values():
            for ip in ips:
                _add_ip(f, ip)
        findings.append(f)

    return findings


def _check_isolation(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []

    # ---- АТС в общей сети ----
    pbx_devices = [d for d in devices
                   if (d.get("type") or "").lower() == "pbx"]
    if pbx_devices:
        ips = [d.get("ip", "?") for d in pbx_devices]
        findings.append(Finding(
            id="pbx_not_isolated", category="isolation", severity="critical",
            title=f"АТС находится в одной сети с рабочими станциями "
                  f"({len(pbx_devices)} устройств)",
            what_bad="IP-телефония и компьютеры в одном сегменте сети",
            why_bad="АТС и IP-телефоны — это отдельные устройства с "
                    "часто слабой защитой. Если их не отделить — "
                    "атака на телефонию сразу даст доступ к "
                    "компьютерам, и наоборот.",
            impact=(
                "Toll fraud: атакующий звонит через вашу АТС на "
                "платные номера — счёт может быть 100 000 ₽/сутки.\n"
                "Прослушивание разговоров.\n"
                "Через АТС получить доступ к ПК и серверам."
            ),
            how_fix=[
                "1. Выделите АТС и IP-телефоны в отдельный VLAN "
                "(например, VLAN 20 'VoIP').",
                "2. Настройте правила: VoIP-VLAN может общаться только "
                "с АТС, интернет-провайдером SIP и шлюзом.",
                "3. Запретите доступ из VoIP-VLAN к ПК и серверам.",
                "4. Закройте административные порты АТС "
                "(5038/AMI, 2000/SCCP) от всех, кроме админа.",
                "5. Включите SIP TLS (5061) — трафик телефонии будет "
                "зашифрован.",
                "6. Настройте лимит на исходящие звонки "
                "(защита от toll fraud).",
                "7. Включите fail2ban для SIP-портов — он банит "
                "IP с подозрительной активностью.",
            ],
            fix_time="1–2 дня",
            affected=ips,
        ))

    # ---- Критичные активы в общей сети ----
    critical = [d for d in devices
                if (d.get("risk") or {}).get("severity") == "critical"]
    if len(critical) >= 3:
        findings.append(Finding(
            id="critical_assets_exposed", category="isolation",
            severity="high",
            title=f"{len(critical)} устройств с критичным риском в общей сети",
            what_bad="Несколько устройств имеют оценку 'критично'.",
            why_bad="Каждое такое устройство — входная дверь для "
                    "атакующего. Если скомпрометируют хотя бы одно, "
                    "злоумышленник закрепится в сети и будет "
                    "двигаться к остальным.",
            impact="Цепная реакция: взлом одного устройства → "
                   "захват всей сети → утечка данных.",
            how_fix=[
                "1. Определите самое важное: где хранятся данные клиентов, "
                "финансы, пароли.",
                "2. Вынесите эти сервисы в отдельный VLAN или подсеть.",
                "3. Между VLAN поставьте firewall с политикой "
                "'deny all, allow only needed'.",
                "4. Регулярно проверяйте: те же проверки через месяц.",
            ],
            fix_time="3–5 дней",
            affected=[d.get("ip", "?") for d in critical[:20]],
        ))

    return findings


def _check_data(devices: List[Dict]) -> List[Finding]:
    findings: List[Finding] = []

    db_ports = {
        1433: "Microsoft SQL Server",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        9200: "Elasticsearch",
        27017: "MongoDB",
        11211: "Memcached",
    }
    exposed: Dict[str, List[str]] = defaultdict(list)
    for d in devices:
        for p in _ports(d):
            if p in db_ports:
                exposed[db_ports[p]].append(d.get("ip", "?"))

    if exposed:
        f = Finding(
            id="databases_exposed", category="data", severity="critical",
            title="Базы данных доступны по сети",
            what_bad=f"Обнаружены базы данных с открытыми портами: "
                     f"{', '.join(sorted(exposed.keys()))}",
            why_bad="Базы данных должны быть доступны только приложению, "
                    "которое ими пользуется. Если порт открыт в общую "
                    "сеть — данные может забрать любой.",
            impact="Кража всей базы данных (клиенты, заказы, пароли). "
                   "Штрафы по 152-ФЗ.",
            how_fix=[
                "1. Для каждой БД: узнайте, какое приложение её использует.",
                "2. Разрешите подключения только с IP этого приложения.",
                "3. Установите сложный пароль для БД (не 'root' и не '12345').",
                "4. Обновите БД до последней версии.",
                "5. Включите шифрование подключений (SSL).",
                "6. Настройте резервные копии на отдельный сервер.",
                "7. Включите аудит запросов — увидите, если кто-то "
                "выгружает данные.",
            ],
            fix_time="1–2 дня",
        )
        for ips in exposed.values():
            for ip in ips:
                _add_ip(f, ip)
        findings.append(f)

    # ---- Слишком много открытых портов на одном устройстве ----
    for d in devices:
        ports = d.get("ports") or []
        if len(ports) > 30:
            findings.append(Finding(
                id=f"many_ports_{d.get('ip')}", category="data",
                severity="medium",
                title=f"Слишком много открытых портов на {d.get('ip')}",
                what_bad=f"На устройстве открыто {len(ports)} портов",
                why_bad="Каждый открытый порт — потенциальная точка входа. "
                        "Если их десятки, админ не сможет за всеми следить, "
                        "и старые сервисы забываются.",
                impact="Забытый сервис = забытая уязвимость = взлом.",
                how_fix=[
                    "1. Просмотрите список портов (см. таблицу Порты).",
                    "2. Для каждого задайте вопрос: 'Кому нужен этот порт?'",
                    "3. Закройте всё, что не используется.",
                    "4. Оставьте только: SSH (22), нужные приложения, "
                    "и то, что действительно работает.",
                ],
                fix_time="2–4 часа",
                affected=[d.get("ip", "?")],
            ))

    return findings


# ------------------------------------------------------------------ скоринг
SEVERITY_PENALTY = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
}


def _category_score(findings: List[Finding], category: str) -> int:
    """0 (ужасно) – 100 (отлично)."""
    penalty = 0
    for f in findings:
        if f.category != category:
            continue
        penalty += SEVERITY_PENALTY[f.severity]
        # Штраф за количество затронутых устройств
        if f.affected:
            penalty += min(15, len(f.affected))
    return max(0, 100 - penalty)


def _total_score(cat_scores: Dict[str, int]) -> int:
    total = 0.0
    weight_sum = 0.0
    for cat, score in cat_scores.items():
        w = CATEGORY_WEIGHTS.get(cat, 1.0)
        total += score * w
        weight_sum += w
    return int(round(total / weight_sum)) if weight_sum else 0


def _grade(score: int) -> str:
    if score >= 85: return "A"
    if score >= 70: return "B"
    if score >= 55: return "C"
    if score >= 40: return "D"
    if score >= 25: return "E"
    return "F"


def _status(score: int) -> Dict[str, str]:
    if score >= 85:
        return {"icon": "🟢", "label": "Хорошо",
                "color": "#7fd17f",
                "message": "Сеть в порядке. Продолжайте следить."}
    if score >= 70:
        return {"icon": "🟢", "label": "Нормально",
                "color": "#9ad17f",
                "message": "Есть мелкие проблемы, но критичного нет."}
    if score >= 55:
        return {"icon": "🟡", "label": "Требует внимания",
                "color": "#ffd24d",
                "message": "Есть дыры, которые нужно закрыть в течение месяца."}
    if score >= 40:
        return {"icon": "🟠", "label": "Плохо",
                "color": "#ff994d",
                "message": "Серьёзные проблемы. Закройте их как можно скорее."}
    if score >= 25:
        return {"icon": "🔴", "label": "Очень плохо",
                "color": "#ff6b4d",
                "message": "Много критичных уязвимостей. Срочно нужна работа."}
    return {"icon": "🚨", "label": "КАТАСТРОФА",
            "color": "#ff4d4d",
            "message": "Сеть фактически открыта. Действовать нужно сегодня."}


# ------------------------------------------------------------------ what-if
def _what_if(findings: List[Finding]) -> List[str]:
    """Понятные сценарии атаки на основе найденных проблем."""
    scenarios: List[str] = []
    ids = {f.id for f in findings}

    if "smb_exposed" in ids:
        scenarios.append(
            "📛 ВИРУС-ВЫМОГАТЕЛЬ. Злоумышленник присылает сотруднику "
            "письмо с вложением. Сотрудник открывает — и через 10 минут "
            "все файлы на компьютерах компании зашифрованы. "
            "Требуют выкуп в биткоинах. Восстановить можно только "
            "из бэкапа — если он есть."
        )
    if "rdp_open" in ids:
        scenarios.append(
            "🔓 ВЗЛОМ ЧЕРЕЗ RDP. Атакующий перебирает пароли к RDP "
            "(часто подходит admin/admin). Заходит на рабочий стол — "
            "и делает что угодно: крадёт данные, ставит вирусы, "
            "пересылает вашу почту себе."
        )
    if "telnet_open" in ids or "plaintext_protocols" in ids:
        scenarios.append(
            "👁 ПЕРЕХВАТ ПАРОЛЕЙ. Атакующий подключается к Wi-Fi "
            "(или втыкает ноутбук в сетевой порт) и запускает "
            "сниффер. Через 5 минут у него все пароли от Telnet/FTP/HTTP."
        )
    if "databases_exposed" in ids:
        scenarios.append(
            "💾 КРАЖА БАЗЫ ДАННЫХ. Атакующий подключается к MySQL/"
            "PostgreSQL/MongoDB и выгружает всю базу: клиенты, заказы, "
            "персональные данные. Это нарушение 152-ФЗ — штраф до "
            "18 млн ₽ и уголовная ответственность руководителя."
        )
    if "pbx_not_isolated" in ids:
        scenarios.append(
            "📞 TOLL FRAUD НА АТС. Атакующий взламывает SIP-аккаунт "
            "и звонит через вашу АТС на платные международные номера "
            "(Куба, Сомали и т.п.). За сутки — счёт на 500 000 ₽ "
            "от телефонного оператора. Оспорить сложно."
        )
    if "cve_unpatched" in ids:
        scenarios.append(
            "🐛 ИСПОЛЬЗОВАНИЕ CVE. Исследователи опубликовали уязвимость — "
            "а через день появился скрипт для её эксплуатации. Ваши "
            "серверы не обновлены — скрипт работает и даёт доступ."
        )
    if not scenarios:
        scenarios.append(
            "✅ Критичных сценариев атаки не обнаружено. Но помните: "
            "безопасность — это не разовое действие, а процесс. "
            "Повторяйте проверки раз в месяц."
        )
    return scenarios


# ------------------------------------------------------------------ главный API
def run_security_audit(devices: List[Dict],
                       compliance: Dict = None,
                       attack_surface: Dict = None,
                       risk_devices: Dict = None) -> Dict[str, Any]:
    findings: List[Finding] = []
    findings.extend(_check_network(devices))
    findings.extend(_check_patches(devices))
    findings.extend(_check_encryption(devices))
    findings.extend(_check_access(devices))
    findings.extend(_check_isolation(devices))
    findings.extend(_check_data(devices))

    # Compliance-провалы → отдельные findings
    if compliance:
        comp_fails = [r for r in (compliance.get("results") or [])
                      if r.get("status") == "fail"]
        if comp_fails:
            by_check: Dict[str, List[str]] = defaultdict(list)
            for r in comp_fails:
                by_check[r.get("id", "?")].append(r.get("ip", "?"))
            findings.append(Finding(
                id="compliance_fail", category="access",
                severity="high" if len(comp_fails) >= 5 else "medium",
                title=f"Провалено {len(comp_fails)} проверок безопасности",
                what_bad="Устройства не соответствуют базовым требованиям "
                         "безопасности",
                why_bad="CIS-стандарты (отраслевые требования) "
                        "сформированы из опыта десятков взломов. "
                        "Если вы не проходите — вы повторяете чужие ошибки.",
                impact="Известные проблемы, которые атакующие точно проверят.",
                how_fix=[f"• {k}: {len(v)} устройств — {', '.join(v[:5])}"
                         for k, v in by_check.items()],
                fix_time="1–3 дня",
            ))

    # Скоринг
    cat_scores = {c: _category_score(findings, c) for c in CATEGORIES}
    total = _total_score(cat_scores)
    status = _status(total)

    # Сортировка findings: critical → high → medium → low
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f.severity], -len(f.affected)))

    # Топ-3 действия
    top_actions = _top_actions(findings)

    # Что-если
    what_if = _what_if(findings)

    # Счётчики
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] += 1

    return {
        "findings": [f.to_dict() for f in findings],
        "categories": cat_scores,
        "category_labels": CATEGORIES,
        "score": {
            "total": total,
            "grade": _grade(total),
            "status": status,
        },
        "counts": counts,
        "top_actions": top_actions,
        "what_if": what_if,
    }


def _top_actions(findings: List[Finding]) -> List[Dict[str, str]]:
    """3 самых важных действия прямо сейчас."""
    actions: List[Dict[str, str]] = []
    for f in findings:
        if f.severity not in ("critical", "high"):
            continue
        actions.append({
            "title": f.title,
            "why": f.impact,
            "steps": f.how_fix[:5],
            "time": f.fix_time,
            "affected": len(f.affected),
        })
        if len(actions) >= 3:
            break
    if not actions:
        actions.append({
            "title": "Ничего критичного — можно спокойно работать",
            "why": "Все важные проверки пройдены.",
            "steps": ["Продолжайте регулярные проверки (раз в месяц)",
                      "Следите за обновлениями",
                      "Настройте уведомления при новых CVE"],
            "time": "—",
            "affected": 0,
        })
    return actions