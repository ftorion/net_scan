"""Report: HTML + Excel with tabbed UI (Excel-style) and infra dashboard."""
from __future__ import annotations
import html as _html
import ipaddress
import json
import logging
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

log = logging.getLogger("net_scan.report")

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter
except ImportError:
    Workbook = None  # type: ignore


# ------------------------------------------------------------------ helpers
def _e(v) -> str:
    return _html.escape(str(v if v is not None else ""))


def _no(msg="Нет данных") -> str:
    return f'<p class="empty">— {_e(msg)}</p>'


def _sev(sev: str) -> str:
    return f"sev-{(sev or 'low').lower()}"


def _status(score: int) -> Dict[str, str]:
    if score >= 85:
        return {"icon": "🟢", "label": "Хорошо", "color": "#7fd17f",
                "message": "Сеть в порядке. Продолжайте следить."}
    if score >= 70:
        return {"icon": "🟢", "label": "Нормально", "color": "#9ad17f",
                "message": "Есть мелкие проблемы, но критичного нет."}
    if score >= 55:
        return {"icon": "🟡", "label": "Требует внимания", "color": "#ffd24d",
                "message": "Есть дыры, которые нужно закрыть в течение месяца."}
    if score >= 40:
        return {"icon": "🟠", "label": "Плохо", "color": "#ff994d",
                "message": "Серьёзные проблемы. Закройте их как можно скорее."}
    if score >= 25:
        return {"icon": "🔴", "label": "Очень плохо", "color": "#ff6b4d",
                "message": "Много критичных уязвимостей. Срочно нужна работа."}
    return {"icon": "🚨", "label": "КАТАСТРОФА", "color": "#ff4d4d",
            "message": "Сеть фактически открыта. Действовать нужно сегодня."}


# ==================================================================
# ТАБ 1: ОБЗОР (Executive Summary + Graph)
# ==================================================================
def _exec(report_data: Dict) -> str:
    devices = report_data.get("devices") or []
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for d in devices:
        sev[(d.get("risk") or {}).get("severity", "low")] += 1

    sec = report_data.get("security_audit") or {}
    score = sec.get("score") or {}
    grade = score.get("grade", "—")
    sc = score.get("total", 0)
    status = score.get("status") or {}
    color = status.get("color", "#7a8591")

    parts = [
        '<h2>Executive Summary</h2>',
        f'''
        <div style="background:#1a1f24;border:1px solid #262b30;
                    border-radius:8px;padding:1.2rem;margin:1rem 0;
                    display:flex;gap:2rem;flex-wrap:wrap;align-items:center">
          <div style="flex:1;min-width:250px">
            <div style="font-size:1.1rem;margin-bottom:.5rem">
              Всего устройств: <b>{len(devices)}</b>
            </div>
            <div style="display:flex;gap:1rem;flex-wrap:wrap">
              <span class="{_sev("critical")}">Critical: {sev["critical"]}</span>
              <span class="{_sev("high")}">High: {sev["high"]}</span>
              <span class="{_sev("medium")}">Medium: {sev["medium"]}</span>
              <span class="{_sev("low")}">Low: {sev["low"]}</span>
            </div>
          </div>
          <div style="text-align:center;padding:1rem;
                      background:#0f1419;border-radius:8px;
                      border:1px solid {color};min-width:200px">
            <div style="font-size:2rem;line-height:1">{status.get("icon","?")}</div>
            <div style="font-size:1.3rem;font-weight:700;color:{color};
                        margin:.3rem 0">{sc:.0f}/100</div>
            <div style="color:{color};font-weight:700">Класс {grade}</div>
          </div>
        </div>
        '''
    ]

    top = []
    for d in devices:
        r = d.get("risk") or {}
        top.append((d.get("ip", "?"), float(r.get("score", 0) or 0),
                    d.get("hostname") or "—"))
    top.sort(key=lambda x: -x[1])
    if top:
        parts.append("<h3>Топ-5 по риску</h3>")
        parts.append("<table><thead><tr><th>IP</th><th>Hostname</th>"
                     "<th>Риск</th></tr></thead><tbody>")
        for ip, s, host in top[:5]:
            parts.append(f"<tr><td><code>{_e(ip)}</code></td>"
                         f"<td>{_e(host)}</td><td>{s:.1f}</td></tr>")
        parts.append("</tbody></table>")

    return "\n".join(parts)


def _graph_html(report_data: Dict) -> str:
    topo = report_data.get("topology") or {}
    nodes = topo.get("nodes") or []
    edges = topo.get("edges") or []
    if not nodes:
        return ("<h2>Топология сети</h2>" + _no("Не удалось построить") + "")

    payload = json.dumps({"nodes": nodes, "edges": edges},
                          ensure_ascii=False, default=str)
    return f"""
<h2>Топология сети</h2>
<p class="hint">
  Иерархия: шлюз → категории → устройства.
  АТС/VoIP выделены <span style="color:#ff4d4d">красным</span> отдельно от ПК.
</p>
<div id="graph" style="height:600px;background:#0f1419;
            border:1px solid #262b30;border-radius:8px"></div>
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<script>
  const data = {payload};
  const nodes = new vis.DataSet(data.nodes);
  const edges = new vis.DataSet(data.edges);
  const container = document.getElementById('graph');
  const options = {{
    layout: {{
      hierarchical: {{
        enabled: true, direction: 'UD', sortMethod: 'directed',
        levelSeparation: 160, nodeSpacing: 120, treeSpacing: 150,
      }}
    }},
    physics: {{ enabled: false }},
    nodes: {{ borderWidth: 2, font: {{ face: 'Arial' }} }},
    edges: {{ smooth: {{ type: 'cubicBezier' }},
             arrows: {{ to: {{ enabled: false }} }} }},
    interaction: {{ hover: true, tooltipDelay: 80,
                    navigationButtons: true, keyboard: true }},
  }};
  new vis.Network(container, {{nodes, edges}}, options);
</script>"""


# ==================================================================
# ТАБ 2: ИНФРАСТРУКТУРА (детальный дашборд + сетевые данные)
# ==================================================================
def _infra_dashboard(report_data: Dict) -> str:
    devices = report_data.get("devices") or []
    disc = report_data.get("discovery") or {}

    subnets = defaultdict(list)
    roles = defaultdict(list)
    os_dist = defaultdict(int)
    vendors = defaultdict(int)

    for d in devices:
        ip = d.get("ip")
        if ip:
            try:
                parts = ip.split(".")
                if len(parts) == 4:
                    net = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                    subnets[net].append(d)
            except Exception:
                pass

        os_name = d.get("os") or "Неизвестно"
        os_dist[os_name] += 1

        vendor = d.get("vendor") or "Неизвестно"
        vendors[vendor] += 1

        ports = {int(p["port"]) for p in d.get("ports", [])
                 if str(p.get("port", "")).isdigit()}
        if {80, 443, 8080} & ports: roles["Веб-серверы"].append(ip)
        if {3306, 5432, 1433, 27017} & ports: roles["Базы данных"].append(ip)
        if {25, 110, 143, 587, 465} & ports: roles["Почтовые серверы"].append(ip)
        if {53} & ports: roles["DNS-серверы"].append(ip)
        if {445, 139} & ports: roles["Файловые (SMB)"].append(ip)
        if {22} & ports: roles["SSH-доступ"].append(ip)
        if {3389} & ports: roles["RDP-доступ"].append(ip)
        if {5060, 5061} & ports: roles["VoIP / АТС"].append(ip)

    gw = disc.get("gateway") or {}
    isp = disc.get("isp") or {}
    tunnels = disc.get("tunnels") or []

    parts = ['<h2>🌐 Детальный анализ инфраструктуры</h2>']
    parts.append('<div class="stats-grid" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr))">')

    # Gateway
    gw_val = gw.get("ip", "—")
    gw_sub = gw.get("vendor") or gw.get("mac") or "—"
    parts.append(f'''
    <div class="card" style="border-left:4px solid #7fd1ff">
        <div class="num" style="font-size:1.3rem">{_e(gw_val)}</div>
        <div class="lbl">Шлюз по умолчанию</div>
        <div style="font-size:.8rem;color:#7a8591;margin-top:.3rem">{_e(gw_sub)}</div>
    </div>''')

    # ISP
    isp_val = isp.get("isp", "—")
    asn = isp.get("asn")
    asn_str = f"AS{asn}" if asn else "ASN неизвестен"
    isp_sub = f"{asn_str} · {isp.get('public_ip', '')}"
    parts.append(f'''
    <div class="card" style="border-left:4px solid #ffd24d">
        <div class="num" style="font-size:1.1rem">{_e(isp_val)}</div>
        <div class="lbl">Провайдер (ISP)</div>
        <div style="font-size:.8rem;color:#7a8591;margin-top:.3rem">{_e(isp_sub)}</div>
    </div>''')

    # Subnets
    parts.append(f'''
    <div class="card" style="border-left:4px solid #7fd17f">
        <div class="num">{len(subnets)}</div>
        <div class="lbl">Подсетей (/24)</div>
    </div>''')

    # Tunnels
    parts.append(f'''
    <div class="card" style="border-left:4px solid #ff994d">
        <div class="num">{len(tunnels)}</div>
        <div class="lbl">Туннелей / VPN</div>
    </div>''')

    parts.append('</div>')

    # Subnets
    parts.append('<h3>🗺 Сетевые сегменты</h3>')
    parts.append('<table><thead><tr>'
                 '<th>Подсеть</th><th>Устройств</th><th>IP-адреса</th>'
                 '</tr></thead><tbody>')
    for net, devs in sorted(subnets.items()):
        ips = sorted([d.get("ip") for d in devs])
        ips_str = ", ".join(ips[:10])
        if len(ips) > 10:
            ips_str += f" <span class='hint'>и ещё {len(ips)-10}</span>"
        parts.append(f'<tr><td><code>{_e(net)}</code></td>'
                     f'<td><b>{len(devs)}</b></td>'
                     f'<td><code>{_e(ips_str)}</code></td></tr>')
    parts.append('</tbody></table>')

    # Roles
    parts.append('<h3>🖥 Роли устройств (по открытым портам)</h3>')
    parts.append('<div style="display:grid;'
                 'grid-template-columns:repeat(auto-fit,minmax(260px,1fr));'
                 'gap:1rem;margin:1rem 0">')
    for role, ips in sorted(roles.items()):
        if not ips:
            continue
        ips_sorted = sorted(ips)
        parts.append(f'''
        <div style="background:#1a1f24;border:1px solid #262b30;
                    border-radius:8px;padding:1rem">
            <div style="color:#7fd1ff;font-weight:700;margin-bottom:.5rem">
                {_e(role)} ({len(ips)})
            </div>
            <div style="font-size:.85rem;color:#e6e6e6;
                        font-family:monospace;word-break:break-all">
                {_e(", ".join(ips_sorted[:20]))}
                {"<span class='hint'>...</span>" if len(ips_sorted) > 20 else ""}
            </div>
        </div>''')
    parts.append('</div>')

    # Tunnels
    if tunnels:
        parts.append(f'<h3>🔒 Туннели / VPN ({len(tunnels)})</h3>')
        parts.append('<table><thead><tr>'
                     '<th>Интерфейс</th><th>Тип</th><th>IP</th>'
                     '</tr></thead><tbody>')
        for t in tunnels:
            parts.append(f'<tr>'
                         f'<td><code>{_e(t.get("interface"))}</code></td>'
                         f'<td>{_e(t.get("type"))}</td>'
                         f'<td>{_e(", ".join(t.get("ips") or []))}</td>'
                         f'</tr>')
        parts.append('</tbody></table>')

    # OS distribution
    parts.append('<h3>💻 Операционные системы</h3>')
    total_os = sum(os_dist.values()) or 1
    parts.append('<div style="max-width:600px">')
    for o, cnt in sorted(os_dist.items(), key=lambda x: -x[1])[:10]:
        pct = int(cnt / total_os * 100)
        parts.append(f'''
        <div style="display:flex;align-items:center;margin:.3rem 0">
            <div style="width:160px;font-size:.9rem;
                        overflow:hidden;text-overflow:ellipsis;
                        white-space:nowrap">{_e(o)}</div>
            <div style="flex:1;background:#262b30;height:16px;
                        border-radius:8px;overflow:hidden;margin:0 .5rem">
                <div style="background:#7fd17f;height:100%;width:{pct}%"></div>
            </div>
            <div style="width:40px;text-align:right;font-size:.85rem">{cnt}</div>
        </div>''')
    parts.append('</div>')

    # Vendors
    parts.append('<h3>🏭 Топ вендоров</h3>')
    total_v = sum(vendors.values()) or 1
    parts.append('<div style="max-width:600px">')
    for v, cnt in sorted(vendors.items(), key=lambda x: -x[1])[:10]:
        pct = int(cnt / total_v * 100)
        parts.append(f'''
        <div style="display:flex;align-items:center;margin:.3rem 0">
            <div style="width:160px;font-size:.9rem;
                        overflow:hidden;text-overflow:ellipsis;
                        white-space:nowrap">{_e(v)}</div>
            <div style="flex:1;background:#262b30;height:16px;
                        border-radius:8px;overflow:hidden;margin:0 .5rem">
                <div style="background:#7fd1ff;height:100%;width:{pct}%"></div>
            </div>
            <div style="width:40px;text-align:right;font-size:.85rem">{cnt}</div>
        </div>''')
    parts.append('</div>')

    return "\n".join(parts)


def _infra(report_data: Dict) -> str:
    d = report_data.get("discovery") or {}
    parts = ['<h3>📡 Сетевые данные и разведка</h3>']

    gw = d.get("gateway") or {}
    if gw.get("ip"):
        parts.append("<h4>Шлюз по умолчанию</h4><dl>")
        parts.append(f"<dt>IP</dt><dd><code>{_e(gw['ip'])}</code></dd>")
        for label, key in [("MAC", "mac"), ("Вендор", "vendor"),
                           ("Hostname", "hostname"), ("ОС", "os"),
                           ("TTL", "ttl"), ("ОС (по TTL)", "ttl_os_hint")]:
            if gw.get(key):
                parts.append(f"<dt>{label}</dt><dd>{_e(gw[key])}</dd>")
        parts.append("</dl>")

    isp = d.get("isp") or {}
    if isp:
        parts.append("<h4>Провайдер / внешний IP</h4><dl>")
        fields = [("Публичный IP", "public_ip"), ("Провайдер (ISP)", "isp"),
                  ("Организация", "org"), ("ASN", "asn"),
                  ("AS имя", "asname"), ("Страна", "country"),
                  ("Регион", "region"), ("Город", "city"),
                  ("Timezone", "timezone"), ("Reverse DNS", "reverse_dns"),
                  ("Мобильный", "mobile"), ("Proxy/VPN", "proxy"),
                  ("Хостинг", "hosting")]
        for label, key in fields:
            if isp.get(key) is not None:
                v = isp[key]
                if isinstance(v, bool):
                    v = "да" if v else "нет"
                parts.append(f"<dt>{label}</dt><dd>{_e(v)}</dd>")
        parts.append("</dl>")

    tr = d.get("traceroute") or []
    if tr:
        parts.append(f"<h4>Маршрут до внешнего узла ({len(tr)} хопов)</h4>")
        parts.append("<table><thead><tr>"
                     "<th>#</th><th>IP</th><th>ISP</th>"
                     "<th>ASN</th><th>Страна</th></tr></thead><tbody>")
        for i, h in enumerate(tr, 1):
            parts.append(f"<tr><td>{i}</td>"
                         f"<td><code>{_e(h.get('ip') or '?')}</code></td>"
                         f"<td>{_e(h.get('isp') or '—')}</td>"
                         f"<td>{_e(h.get('asn') or '—')}</td>"
                         f"<td>{_e(h.get('country') or '—')}</td></tr>")
        parts.append("</tbody></table>")

    dns_rev = d.get("dns_reverse") or []
    if dns_rev:
        parts.append(f"<h4>Обратный DNS ({len(dns_rev)})</h4><ul>")
        for r in dns_rev[:40]:
            parts.append(f"<li><code>{_e(r.get('ip'))}</code> → "
                         f"{_e(r.get('hostname'))}</li>")
        parts.append("</ul>")

    dns = d.get("dns") or []
    if dns:
        parts.append(f"<h4>Прямой DNS ({len(dns)})</h4><ul>")
        for r in dns[:40]:
            if r.get("ip"):
                parts.append(f"<li><code>{_e(r.get('name'))}</code> → "
                             f"{_e(r.get('ip'))}</li>")
        parts.append("</ul>")

    dhcp = d.get("dhcp") or []
    if dhcp:
        parts.append(f"<h4>DHCP-клиенты ({len(dhcp)})</h4>")
        parts.append("<table><thead><tr>"
                     "<th>MAC</th><th>Hostname</th>"
                     "<th>Запрошенный IP</th></tr></thead><tbody>")
        for c in dhcp[:40]:
            parts.append(f"<tr><td><code>{_e(c.get('mac'))}</code></td>"
                         f"<td>{_e(c.get('hostname') or '—')}</td>"
                         f"<td>{_e(c.get('requested_ip') or '—')}</td></tr>")
        parts.append("</tbody></table>")

    if len(parts) == 1:
        parts.append(_no("Разведка не дала результатов"))
    return "\n".join(parts)


# ==================================================================
# ТАБ 3: УСТРОЙСТВА
# ==================================================================
def _devices_table(devices: List) -> str:
    if not devices:
        return _no()
    rows = []
    for d in sorted(devices,
                    key=lambda x: -float((x.get("risk") or {}).get("score", 0) or 0)):
        r = d.get("risk") or {}
        alive = d.get("alive")
        alive_s = "—" if alive is None else ("да" if alive else "нет")
        cat = d.get("type") or "—"
        conf = d.get("type_confidence") or ""
        conf_badge = f' <span class="badge">{_e(conf)}</span>' if conf else ""
        rows.append(
            "<tr>"
            f"<td><code>{_e(d.get('ip',''))}</code></td>"
            f"<td>{_e(d.get('hostname') or '—')}</td>"
            f"<td>{_e(d.get('vendor') or '—')}</td>"
            f"<td>{_e(cat)}{conf_badge}</td>"
            f"<td>{_e(d.get('os') or '—')}</td>"
            f"<td>{_e(alive_s)}</td>"
            f"<td>{len(d.get('ports') or [])}</td>"
            f"<td>{float(r.get('score',0) or 0):.1f}</td>"
            f"<td><span class='{_sev(r.get('severity','low'))}'>"
            f"{_e(r.get('severity','low'))}</span></td>"
            "</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>IP</th><th>Hostname</th><th>Вендор</th>"
        "<th>Тип</th><th>ОС</th><th>Активен</th><th>Портов</th>"
        "<th>Риск</th><th>Severity</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


def _ports_analysis(report_data: Dict) -> str:
    devices = report_data.get("devices") or []
    dangerous = {21, 23, 69, 135, 139, 445, 512, 513, 514,
                 1433, 3306, 3389, 5432, 5900, 5985, 6379,
                 9200, 11211, 27017, 5060, 5061, 1720, 2000, 4569, 5038}
    rows = []
    total = 0
    for d in devices:
        ip = d.get("ip", "?")
        hostname = d.get("hostname") or "—"
        dtype = d.get("type") or "unknown"
        ports = sorted((d.get("ports") or []),
                       key=lambda p: int(p.get("port", 0)))
        if not ports:
            continue
        for p in ports:
            total += 1
            pn = int(p.get("port", 0))
            risky = pn in dangerous
            row_cls = ' class="risky-row"' if risky else ""
            rows.append(
                f"<tr{row_cls}>"
                f"<td><code>{_e(ip)}</code></td>"
                f"<td>{_e(hostname)}</td>"
                f"<td>{_e(dtype)}</td>"
                f"<td><b>{pn}</b>/{(p.get('proto') or 'tcp')}</td>"
                f"<td>{_e(p.get('service') or '?')}</td>"
                f"<td>{_e(p.get('version') or '')}</td>"
                f"<td>{_e((p.get('banner') or '')[:80])}</td>"
                f"</tr>"
            )
    if not rows:
        return "<h2>Анализ портов</h2>" + _no("Открытых портов не обнаружено")
    return f"""
<h2>Анализ портов ({total} открытых)</h2>
<p class="hint">Красным — потенциально опасные порты.</p>
<table>
  <thead><tr>
    <th>IP</th><th>Hostname</th><th>Тип</th>
    <th>Порт</th><th>Сервис</th><th>Версия</th><th>Баннер</th>
  </tr></thead>
  <tbody>{''.join(rows)}</tbody>
</table>"""


def _device_details(devices: List) -> str:
    if not devices:
        return "<h2>Детали по устройствам</h2>" + _no()
    blocks = []
    for d in sorted(devices,
                    key=lambda x: -float((x.get("risk") or {}).get("score", 0) or 0)):
        risk = d.get("risk") or {}
        ports = d.get("ports") or []
        if ports:
            ports_html = (
                "<table><thead><tr>"
                "<th>Порт</th><th>Прото</th><th>Сервис</th>"
                "<th>Версия</th><th>Баннер</th></tr></thead><tbody>"
                + "".join(
                    f"<tr><td><b>{p.get('port')}</b></td>"
                    f"<td>{_e(p.get('proto') or 'tcp')}</td>"
                    f"<td>{_e(p.get('service') or '?')}</td>"
                    f"<td>{_e(p.get('version') or '')}</td>"
                    f"<td>{_e((p.get('banner') or '')[:120])}</td></tr>"
                    for p in ports)
                + "</tbody></table>"
            )
        else:
            ports_html = _no("Портов не обнаружено")

        factors = risk.get("factors") or []
        if factors:
            factors_html = "<ul>" + "".join(
                f"<li><b>{_e(f.get('id'))}</b> "
                f"(+{f.get('weight')}) — {_e(f.get('message'))}"
                + (f' <span class="badge">{_e(f.get("cve"))}</span>'
                   if f.get("cve") else "")
                + "</li>" for f in factors) + "</ul>"
        else:
            factors_html = _no("Факторов риска нет")

        recos = risk.get("recommendations") or []
        recos_html = ("<ul>" + "".join(f"<li>{_e(r)}</li>" for r in recos)
                      + "</ul>" if recos else _no())

        alive = d.get("alive")
        alive_s = "—" if alive is None else ("да" if alive else "нет")
        sev = risk.get("severity", "low")
        sc = float(risk.get("score", 0) or 0)
        cat = d.get("type") or "unknown"
        blocks.append(f"""
<details>
  <summary><code>{_e(d.get('ip','?'))}</code>
    · {_e(d.get('hostname') or d.get('vendor') or '')}
    · <b>{_e(cat)}</b>
    · <span class="{_sev(sev)}">{_e(sev)} {sc:.1f}</span></summary>
  <dl>
    <dt>IP</dt><dd>{_e(d.get('ip',''))}</dd>
    <dt>MAC</dt><dd>{_e(d.get('mac') or '—')}</dd>
    <dt>Hostname</dt><dd>{_e(d.get('hostname') or '—')}</dd>
    <dt>Вендор</dt><dd>{_e(d.get('vendor') or '—')}</dd>
    <dt>Тип</dt><dd>{_e(cat)} ({_e(d.get('type_confidence') or '—')})</dd>
    <dt>ОС</dt><dd>{_e(d.get('os') or '—')}</dd>
    <dt>Активен</dt><dd>{_e(alive_s)}</dd>
    <dt>Score</dt><dd>{sc:.1f}</dd>
    <dt>Открытых портов</dt><dd>{len(ports)}</dd>
  </dl>
  <h4>Порты и сервисы ({len(ports)})</h4>{ports_html}
  <h4>Факторы риска</h4>{factors_html}
  <h4>Рекомендации</h4>{recos_html}
</details>""")
    return (f"<h2>Детали по устройствам ({len(devices)})</h2>"
            + "\n".join(blocks))


# ==================================================================
# ТАБ 4: БЕЗОПАСНОСТЬ
# ==================================================================
def _security(report_data: Dict) -> str:
    sec = report_data.get("security_audit") or {}
    if not sec:
        return "<h2>🔐 Исследование безопасности</h2>" + _no("Модуль не загружен")

    score = sec.get("score") or {}
    status = score.get("status") or {}
    counts = sec.get("counts") or {}
    findings = sec.get("findings") or []
    categories = sec.get("categories") or {}
    cat_labels = sec.get("category_labels") or {}
    top_actions = sec.get("top_actions") or []
    what_if = sec.get("what_if") or []

    total = score.get("total", 0)
    grade = score.get("grade", "—")
    color = status.get("color", "#7a8591")

    parts = ['<h2>🔐 Исследование безопасности</h2>']
    parts.append(f'''
    <div style="background:#1a1f24;border:2px solid {color};
                border-radius:12px;padding:1.5rem;margin:1rem 0;
                display:flex;gap:1.5rem;align-items:center;
                flex-wrap:wrap">
      <div style="font-size:4rem;line-height:1">{status.get("icon","?")}</div>
      <div style="flex:1;min-width:250px">
        <div style="font-size:1.5rem;font-weight:700;color:{color}">
          {status.get("label","?")} — {total}/100 (класс {grade})
        </div>
        <div style="color:#7a8591;margin-top:.4rem">
          {status.get("message","")}
        </div>
      </div>
      <div style="display:flex;gap:.8rem;flex-wrap:wrap">
        <div style="text-align:center">
          <div style="font-size:1.8rem;color:#ff4d4d;font-weight:700">
            {counts.get("critical",0)}
          </div>
          <div style="font-size:.75rem;color:#7a8591">КРИТИЧНО</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:1.8rem;color:#ff994d;font-weight:700">
            {counts.get("high",0)}
          </div>
          <div style="font-size:.75rem;color:#7a8591">ВАЖНО</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:1.8rem;color:#ffd24d;font-weight:700">
            {counts.get("medium",0)}
          </div>
          <div style="font-size:.75rem;color:#7a8591">СРЕДНЕ</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:1.8rem;color:#7fd17f;font-weight:700">
            {counts.get("low",0)}
          </div>
          <div style="font-size:.75rem;color:#7a8591">НИЗКО</div>
        </div>
      </div>
    </div>
    ''')

    parts.append("<h3>Оценка по категориям</h3><div class='stats-grid'>")
    for cat_key, cat_score in sorted(categories.items(), key=lambda x: x[1]):
        cat_status = _status(cat_score)
        parts.append(
            f'<div class="card" style="border-left:4px solid {cat_status["color"]}">'
            f'<div class="num" style="color:{cat_status["color"]}">'
            f'{cat_status["icon"]} {cat_score}</div>'
            f'<div class="lbl">{_e(cat_labels.get(cat_key, cat_key))}</div>'
            f'</div>')
    parts.append("</div>")

    if top_actions:
        parts.append("<h3>🚨 Что делать в первую очередь</h3>")
        for i, a in enumerate(top_actions, 1):
            affected = a.get("affected", 0)
            parts.append(f'''
            <div style="background:#2a1212;border:1px solid #ff4d4d;
                        border-left:4px solid #ff4d4d;border-radius:8px;
                        padding:1rem;margin:.6rem 0">
              <div style="font-size:1.05rem;font-weight:700;color:#ff4d4d;
                          margin-bottom:.4rem">
                {i}. {_e(a["title"])}
                {f' <span class="badge">{affected} устройств</span>' if affected else ''}
              </div>
              <div style="color:#7a8591;font-size:.9rem;margin-bottom:.6rem">
                <b>Почему:</b> {_e(a["why"])}
              </div>
              <div style="font-size:.9rem;margin-bottom:.4rem">
                <b>Что делать:</b>
              </div>
              <ol style="margin:.3rem 0 .4rem 1.4rem;font-size:.9rem">
                {"".join(f"<li>{_e(s)}</li>" for s in a["steps"])}
              </ol>
              <div style="color:#7a8591;font-size:.85rem">
                ⏱ Примерное время: {_e(a["time"])}
              </div>
            </div>
            ''')

    if what_if:
        parts.append("<h3>⚠️ Что может случиться, если атакуют</h3>")
        for scenario in what_if:
            parts.append(
                f'<div style="background:#1a1f24;border-left:3px solid #ff994d;'
                f'padding:.7rem 1rem;margin:.4rem 0;border-radius:4px;'
                f'font-size:.9rem">{_e(scenario)}</div>')

    if findings:
        parts.append(f"<h3>Все найденные проблемы ({len(findings)})</h3>")
        parts.append("<p class='hint'>Разверните, чтобы увидеть "
                     "«что это», «почему плохо» и «как исправить».</p>")
        for f in findings:
            sev = f.get("severity", "low")
            sev_color = {"critical": "#ff4d4d", "high": "#ff994d",
                         "medium": "#ffd24d", "low": "#7fd17f"}.get(sev, "#7a8591")
            affected = f.get("affected") or []
            refs = f.get("refs") or []
            steps_html = "".join(
                f"<li>{_e(s)}</li>" for s in (f.get("how_fix") or []))
            affected_html = ""
            if affected:
                affected_html = (
                    f"<div style='margin-top:.5rem'>"
                    f"<b>Затронуто устройств ({len(affected)}):</b> "
                    f"<code>{_e(', '.join(affected[:15]))}</code>"
                    + (f" <span class='hint'>и ещё {len(affected)-15}</span>"
                       if len(affected) > 15 else "")
                    + "</div>")
            refs_html = ""
            if refs:
                refs_html = ("<div style='margin-top:.4rem'><b>Полезное:</b> "
                             + " · ".join(
                                 f"<a href='{_e(r)}' target='_blank' "
                                 f"style='color:#7fd1ff'>{_e(r)}</a>"
                                 for r in refs) + "</div>")
            cve_html = ""
            if f.get("cve"):
                cve_html = (f"<div style='margin-top:.3rem'>"
                            f"<b>CVE:</b> <code>{_e(f['cve'])}</code></div>")
            parts.append(f'''
            <details style="border-left:4px solid {sev_color}">
              <summary>
                <span style="color:{sev_color};font-weight:700;
                             text-transform:uppercase;font-size:.8rem">
                  [{_e(sev)}]
                </span>
                <b>{_e(f["title"])}</b>
              </summary>
              <div style="padding:.6rem 0">
                <div style="margin-bottom:.6rem">
                  <div style="color:#ff994d;font-weight:700;
                              font-size:.85rem;margin-bottom:.2rem">
                    🔍 ЧТО ОБНАРУЖЕНО
                  </div>
                  <div style="font-size:.9rem">{_e(f["what_bad"])}</div>
                </div>
                <div style="margin-bottom:.6rem">
                  <div style="color:#ff4d4d;font-weight:700;
                              font-size:.85rem;margin-bottom:.2rem">
                    ⚠️ ПОЧЕМУ ЭТО ОПАСНО
                  </div>
                  <div style="font-size:.9rem">{_e(f["why_bad"])}</div>
                </div>
                <div style="margin-bottom:.6rem">
                  <div style="color:#ffd24d;font-weight:700;
                              font-size:.85rem;margin-bottom:.2rem">
                    💥 ЧТО МОЖЕТ СЛУЧИТЬСЯ
                  </div>
                  <div style="font-size:.9rem">{_e(f["impact"])}</div>
                </div>
                <div style="margin-bottom:.6rem">
                  <div style="color:#7fd17f;font-weight:700;
                              font-size:.85rem;margin-bottom:.2rem">
                    ✅ КАК ИСПРАВИТЬ (пошагово)
                  </div>
                  <ol style="margin:.3rem 0 0 1.4rem;font-size:.9rem">
                    {steps_html}
                  </ol>
                  <div style="color:#7a8591;font-size:.85rem;margin-top:.4rem">
                    ⏱ Примерное время: {_e(f.get("fix_time","—"))}
                  </div>
                </div>
                {affected_html}
                {cve_html}
                {refs_html}
              </div>
            </details>
            ''')

    parts.append("<h3>💡 Базовые правила для всех сотрудников</h3>")
    parts.append('''
    <div style="background:#1a1f24;border-radius:8px;padding:1rem;
                font-size:.9rem;line-height:1.8">
      <div>🔑 <b>Пароли:</b> минимум 12 символов, разные для каждого сервиса. Менеджер паролей (Bitwarden, KeePass).</div>
      <div>📧 <b>Почта:</b> не открывайте вложения от неизвестных. Проверяйте адрес отправителя.</div>
      <div>🔄 <b>Обновления:</b> устанавливайте автоматически. Особенно Windows и браузер.</div>
      <div>💾 <b>Бэкапы:</b> 3-2-1 правило — 3 копии, 2 разных носителя, 1 вне офиса.</div>
      <div>🚪 <b>Уход:</b> блокируйте компьютер Win+L, когда отходите.</div>
      <div>📱 <b>2FA:</b> включите двухфакторную аутентификацию везде, где можно.</div>
      <div>🌐 <b>Wi-Fi:</b> отдельная сеть для гостей, не пускайте их в рабочую.</div>
    </div>
    ''')
    return "\n".join(parts)


def _attack(report_data: Dict) -> str:
    atk = report_data.get("attack_surface") or {}
    tech = atk.get("unique_techniques") or []
    by_tac = atk.get("by_tactic") or {}
    pbx = atk.get("pbx_techniques") or []
    if not tech and not by_tac:
        return "<h2>MITRE ATT&CK</h2>" + _no("Техники не определены")
    parts = ["<h2>MITRE ATT&CK</h2>",
             f"<p>Уникальных техник: <b>{len(tech)}</b>, "
             f"score: <b>{float(atk.get('score', 0) or 0):.1f}</b></p>"]
    if by_tac:
        parts.append("<h3>По тактикам</h3><table><thead><tr>"
                     "<th>Тактика</th><th>Количество</th>"
                     "</tr></thead><tbody>")
        for t, c in sorted(by_tac.items(), key=lambda x: -x[1]):
            parts.append(f"<tr><td>{_e(t)}</td><td>{c}</td></tr>")
        parts.append("</tbody></table>")
    if pbx:
        parts.append('<h3 style="color:#ff4d4d">'
                     'Техники через АТС</h3><ul>')
        for t in pbx:
            parts.append(f"<li><code>{_e(t)}</code></li>")
        parts.append("</ul>")
    if tech:
        parts.append("<h3>Все техники</h3><ul>")
        for t in tech[:100]:
            parts.append(f"<li><code>{_e(t)}</code></li>")
        parts.append("</ul>")
    return "\n".join(parts)


def _lateral(report_data: Dict) -> str:
    lat = report_data.get("lateral") or []
    if not lat:
        return "<h2>Латеральное перемещение</h2>" + _no("Путей не обнаружено")
    rows = "".join(
        f"<tr><td><code>{_e(p.get('entry'))}</code></td>"
        f"<td><code>{_e(p.get('target'))}</code></td>"
        f"<td>{_e(', '.join(map(str, p.get('pivot_ports') or [])))}</td></tr>"
        for p in lat)
    return ("<h2>Латеральное перемещение</h2>"
            "<table><thead><tr><th>Откуда</th><th>Куда</th>"
            "<th>Порты-пивоты</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>")


# ==================================================================
# ТАБ 5: COMPLIANCE
# ==================================================================
def _compliance(report_data: Dict) -> str:
    comp = report_data.get("compliance") or {}
    results = comp.get("results") or []
    if not results:
        return "<h2>Compliance</h2>" + _no("Проверки не выполнялись")
    fails = [r for r in results if r.get("status") == "fail"]
    passes = [r for r in results if r.get("status") == "pass"]
    summary = comp.get("summary") or {}
    parts = [f"<h2>Compliance</h2>",
             f"<p>pass: <b>{summary.get('pass',0)}</b> · "
             f"<span class='sev-critical'>fail: {summary.get('fail',0)}</span> · "
             f"n/a: <b>{summary.get('na',0)}</b></p>"]
    if fails:
        parts.append("<h3>Нарушения</h3>")
        parts.append("<table><thead><tr>"
                     "<th>IP</th><th>Проверка</th><th>Сообщение</th>"
                     "</tr></thead><tbody>")
        for r in fails:
            parts.append(
                f"<tr><td><code>{_e(r.get('ip'))}</code></td>"
                f"<td>{_e(r.get('id'))}</td>"
                f"<td>{_e(r.get('message') or '')}</td></tr>")
        parts.append("</tbody></table>")
    if passes:
        parts.append(f"<p class='hint'>"
                     f"Успешно пройдено: {len(passes)}</p>")
    return "\n".join(parts)


# ==================================================================
# HTML TEMPLATE WITH TABS
# ==================================================================
_HTML = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>net_scan — {{ generated_at }}</title>
<style>
 :root{
   --bg:#0f1419;--panel:#1a1f24;--border:#262b30;--text:#e6e6e6;
   --muted:#7a8591;--accent:#7fd1ff;
   --critical:#ff4d4d;--high:#ff994d;--medium:#ffd24d;--low:#7fd17f;
 }
 *{box-sizing:border-box}
 body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
      margin:0;background:var(--bg);color:var(--text);font-size:14px;
      line-height:1.5}
 main{max-width:1400px;margin:0 auto;padding:1.5rem}
 h1{color:var(--accent);font-size:1.5rem;margin:0 0 .3rem}
 h2{color:var(--accent);font-size:1.15rem;margin:1.5rem 0 .8rem;
    border-bottom:1px solid var(--border);padding-bottom:.3rem}
 h3{color:var(--accent);font-size:1rem;margin:1rem 0 .4rem}
 h4{color:var(--accent);font-size:.9rem;margin:.8rem 0 .3rem}
 .meta,.hint{color:var(--muted);font-size:.85rem}
 .hint{font-style:italic}
 table{width:100%;border-collapse:collapse;font-size:.85rem;
       margin-bottom:1rem}
 th,td{padding:.4rem .55rem;border-bottom:1px solid var(--border);
       text-align:left;vertical-align:top}
 th{background:var(--panel);color:var(--accent);position:sticky;top:0}
 tr:hover{background:#161b20}
 tr.risky-row{background:#2a1212}
 tr.risky-row:hover{background:#3a1818}
 code{font-family:ui-monospace,Consolas,monospace;font-size:.85rem}
 .sev-critical{color:var(--critical);font-weight:700}
 .sev-high{color:var(--high);font-weight:700}
 .sev-medium{color:var(--medium)}
 .sev-low{color:var(--low)}
 .badge{display:inline-block;padding:.05rem .45rem;border-radius:10px;
        background:var(--border);color:var(--muted);font-size:.72rem}
 details{background:var(--panel);border:1px solid var(--border);
         border-radius:8px;padding:.6rem 1rem;margin:.4rem 0}
 details summary{cursor:pointer;color:var(--accent);padding:.3rem 0}
 details dl{display:grid;grid-template-columns:180px 1fr;
            gap:.2rem .8rem;margin:.6rem 0}
 details dt{color:var(--muted)}
 details dd{margin:0;word-break:break-word}
 .empty{color:var(--muted);font-style:italic;margin:.6rem 0}
 .stats-grid{display:grid;
             grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
             gap:.7rem;margin:.6rem 0}
 .card{background:var(--panel);border:1px solid var(--border);
       border-radius:8px;padding:.7rem .9rem}
 .card .num{font-size:1.8rem;font-weight:700}
 .card .lbl{color:var(--muted);font-size:.78rem;
            text-transform:uppercase;letter-spacing:.05em}

/* --- Табы --- */
.tabs {
  display: flex;
  gap: 0.2rem;
  border-bottom: 2px solid var(--border);
  margin-bottom: 1.5rem;
  position: sticky;
  top: 0;
  background: var(--bg);
  padding-top: 1rem;
  z-index: 10;
  flex-wrap: wrap;
}
.tab-btn {
  background: transparent;
  border: none;
  color: var(--muted);
  padding: 0.8rem 1.2rem;
  font-size: 1rem;
  cursor: pointer;
  border-bottom: 3px solid transparent;
  font-weight: 600;
  transition: 0.2s;
}
.tab-btn:hover { color: var(--text); }
.tab-btn.active {
  color: var(--accent);
  border-bottom-color: var(--accent);
}
.tab-content { display: none; }
.tab-content.active { display: block; }
</style></head><body><main>
<h1>net_scan — отчёт об инфраструктуре</h1>
<div class="meta">
  Сгенерировано: {{ generated_at }} ·
  Подсети: {{ subnets|join(', ') }} ·
  Профиль: {{ profile }}
</div>

<div class="tabs">
  <button class="tab-btn active" onclick="showTab('overview', event)">📊 Обзор</button>
  <button class="tab-btn" onclick="showTab('infra', event)">🌐 Инфраструктура</button>
  <button class="tab-btn" onclick="showTab('devices', event)">💻 Устройства</button>
  <button class="tab-btn" onclick="showTab('security', event)">🔐 Безопасность</button>
  <button class="tab-btn" onclick="showTab('compliance', event)">✅ Compliance</button>
</div>

<div id="tab-overview" class="tab-content active">
  {{ exec|safe }}
  {{ graph|safe }}
</div>

<div id="tab-infra" class="tab-content">
  {{ infra_dashboard|safe }}
  <hr style="border-color:#262b30;margin:2rem 0">
  {{ infra|safe }}
</div>

<div id="tab-devices" class="tab-content">
  <h2>Устройства ({{ devices_count }})</h2>
  {{ devices_table|safe }}
  {{ ports|safe }}
  {{ details|safe }}
</div>

<div id="tab-security" class="tab-content">
  {{ security|safe }}
  <hr style="border-color:#262b30;margin:2rem 0">
  {{ attack|safe }}
  <hr style="border-color:#262b30;margin:2rem 0">
  {{ lateral|safe }}
</div>

<div id="tab-compliance" class="tab-content">
  {{ compliance|safe }}
</div>

<script>
function showTab(id, ev) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  if (ev && ev.target) {
    ev.target.classList.add('active');
  } else {
    // fallback, если вызвано программно
    const btn = document.querySelector(`.tab-btn[onclick*="'${id}'"]`);
    if (btn) btn.classList.add('active');
  }
  window.scrollTo({top: 0, behavior: 'smooth'});
}
</script>
</main></body></html>"""


# ==================================================================
# BUILD
# ==================================================================
def build_report(report_data: Dict, out_dir: str) -> Dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    html_path = out / "report.html"
    xlsx_path = out / "report.xlsx"

    try:
        from jinja2 import Environment, BaseLoader, select_autoescape
        env = Environment(loader=BaseLoader(),
                          autoescape=select_autoescape(["html"]))
        tpl = env.from_string(_HTML)
        devices = report_data.get("devices") or []
        html = tpl.render(
            generated_at=report_data.get("generated_at", ""),
            subnets=report_data.get("subnets") or [],
            profile=report_data.get("profile", ""),
            devices_count=len(devices),
            exec=_exec(report_data),
            graph=_graph_html(report_data),
            infra_dashboard=_infra_dashboard(report_data),
            infra=_infra(report_data),
            devices_table=_devices_table(devices),
            ports=_ports_analysis(report_data),
            details=_device_details(devices),
            security=_security(report_data),
            attack=_attack(report_data),
            lateral=_lateral(report_data),
            compliance=_compliance(report_data),
        )
        html_path.write_text(html, encoding="utf-8")
        log.info("HTML: %s", html_path)
    except Exception as e:  # noqa: BLE001
        log.error("HTML failed: %s", e)

    try:
        _write_excel(report_data, xlsx_path)
        log.info("Excel: %s", xlsx_path)
    except Exception as e:  # noqa: BLE001
        log.error("Excel failed: %s", e)

    return {"html": str(html_path), "xlsx": str(xlsx_path)}


# ==================================================================
# EXCEL
# ==================================================================
def _write_excel(report_data: Dict, path: Path) -> None:
    if Workbook is None:
        log.warning("openpyxl not installed — Excel skipped")
        return
    wb = Workbook()
    devices = report_data.get("devices") or []

    ws = wb.active
    ws.title = "Devices"
    hdr = ["IP", "MAC", "Hostname", "Вендор", "Тип", "Уверенность",
           "ОС", "Активен", "Портов", "Score", "Severity"]
    for c, h in enumerate(hdr, 1):
        cell = ws.cell(1, c, h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3A5F")
    for r, d in enumerate(devices, 2):
        risk = d.get("risk") or {}
        alive = d.get("alive")
        ws.cell(r, 1, d.get("ip", ""))
        ws.cell(r, 2, d.get("mac", ""))
        ws.cell(r, 3, d.get("hostname", ""))
        ws.cell(r, 4, d.get("vendor", ""))
        ws.cell(r, 5, d.get("type", ""))
        ws.cell(r, 6, d.get("type_confidence", ""))
        ws.cell(r, 7, d.get("os", ""))
        ws.cell(r, 8, "да" if alive else ("нет" if alive is False else "—"))
        ws.cell(r, 9, len(d.get("ports") or []))
        ws.cell(r, 10, float(risk.get("score", 0) or 0))
        ws.cell(r, 11, risk.get("severity", "low"))
    for c in ws.columns:
        ws.column_dimensions[get_column_letter(c[0].column)].width = 16

    ws = wb.create_sheet("Ports")
    hdr = ["IP", "Порт", "Прото", "Сервис", "Версия", "Баннер"]
    for c, h in enumerate(hdr, 1):
        cell = ws.cell(1, c, h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3A5F")
    r = 2
    for d in devices:
        for p in d.get("ports") or []:
            ws.cell(r, 1, d.get("ip", ""))
            ws.cell(r, 2, p.get("port"))
            ws.cell(r, 3, p.get("proto", "tcp"))
            ws.cell(r, 4, p.get("service", ""))
            ws.cell(r, 5, p.get("version", ""))
            ws.cell(r, 6, (p.get("banner") or "")[:200])
            r += 1

    sec = report_data.get("security_audit") or {}
    if sec:
        ws = wb.create_sheet("Security")
        score = sec.get("score") or {}
        ws.cell(1, 1, "Оценка")
        ws.cell(1, 2, f"{score.get('total', 0):.0f}/100 "
                     f"({score.get('grade', '?')})")
        r = 3
        for f in sec.get("findings") or []:
            ws.cell(r, 1, f.get("severity", ""))
            ws.cell(r, 2, f.get("title", ""))
            ws.cell(r, 3, f.get("what_bad", ""))
            ws.cell(r, 4, f.get("impact", ""))
            ws.cell(r, 5, f.get("fix_time", ""))
            r += 1

    comp = report_data.get("compliance") or {}
    if comp.get("results"):
        ws = wb.create_sheet("Compliance")
        hdr = ["IP", "Проверка", "Статус", "Сообщение"]
        for c, h in enumerate(hdr, 1):
            cell = ws.cell(1, c, h)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F3A5F")
        for r, item in enumerate(comp["results"], 2):
            ws.cell(r, 1, item.get("ip", ""))
            ws.cell(r, 2, item.get("id", ""))
            ws.cell(r, 3, item.get("status", ""))
            ws.cell(r, 4, item.get("message", ""))

    disc = report_data.get("discovery") or {}
    if disc:
        ws = wb.create_sheet("Infrastructure")
        r = 1
        gw = disc.get("gateway") or {}
        if gw:
            ws.cell(r, 1, "Шлюз")
            ws.cell(r, 2, gw.get("ip", ""))
            ws.cell(r, 3, gw.get("vendor", ""))
            r += 1
        isp = disc.get("isp") or {}
        for k in ("public_ip", "isp", "asn", "country", "city"):
            if isp.get(k):
                ws.cell(r, 1, k)
                ws.cell(r, 2, str(isp[k]))
                r += 1
        for t in disc.get("tunnels") or []:
            ws.cell(r, 1, "tunnel")
            ws.cell(r, 2, t.get("interface", ""))
            ws.cell(r, 3, t.get("type", ""))
            ws.cell(r, 4, ", ".join(t.get("ips") or []))
            r += 1

    wb.save(str(path))