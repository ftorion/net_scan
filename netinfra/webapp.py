"""Flask dashboard: run detail view + /stats trends + /api/devices."""
from __future__ import annotations
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict

log = logging.getLogger("net_scan.webapp")

try:
    from flask import Flask, jsonify, render_template_string, request, send_file
except ImportError:
    Flask = None  # type: ignore


INDEX_TPL = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>net_scan — {{ generated_at }}</title>
<style>
 body{font-family:system-ui,sans-serif;margin:1.5rem;background:#0f1419;color:#e6e6e6;font-size:14px}
 h1,h2{color:#7fd1ff}
 a{color:#7fd1ff}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem;margin:1rem 0}
 .card{background:#1a1f24;border:1px solid #262b30;border-radius:8px;padding:.9rem 1rem}
 .card .num{font-size:1.8rem;font-weight:700}
 .card .lbl{color:#7a8591;font-size:.8rem;text-transform:uppercase}
 .card-critical .num{color:#ff4d4d}.card-high .num{color:#ff994d}
 .card-medium .num{color:#ffd24d}.card-low .num{color:#7fd17f}
 table{width:100%;border-collapse:collapse;margin:.8rem 0}
 th,td{padding:.45rem .6rem;border-bottom:1px solid #262b30;text-align:left}
 th{background:#1a1f24;color:#7fd1ff}
 tr:hover{background:#161b20}
 code{font-family:ui-monospace,Consolas,monospace}
 .sev-critical{color:#ff4d4d;font-weight:700}
 .sev-high{color:#ff994d;font-weight:700}
 .sev-medium{color:#ffd24d}
 .sev-low{color:#7fd17f}
 .filters{display:flex;gap:.6rem;flex-wrap:wrap;margin:1rem 0}
 .filters input,.filters select{padding:.4rem .6rem;border-radius:6px;
   border:1px solid #333;background:#1a1f24;color:#e6e6e6}
</style></head><body>

<h1>net_scan — {{ generated_at }}</h1>
<p><a href="/stats">→ История и статистика</a></p>

<div class="cards">
  <div class="card"><div class="num" id="c-total">0</div><div class="lbl">Устройств</div></div>
  <div class="card card-critical"><div class="num" id="c-critical">0</div><div class="lbl">Critical</div></div>
  <div class="card card-high"><div class="num" id="c-high">0</div><div class="lbl">High</div></div>
  <div class="card card-medium"><div class="num" id="c-medium">0</div><div class="lbl">Medium</div></div>
  <div class="card card-low"><div class="num" id="c-low">0</div><div class="lbl">Low</div></div>
</div>

<div class="filters">
  <input id="f-ip" placeholder="IP / hostname" style="min-width:200px">
  <select id="f-sev"><option value="">Все риски</option>
    <option>critical</option><option>high</option><option>medium</option><option>low</option>
  </select>
  <select id="f-type"><option value="">Все типы</option></select>
  <select id="f-vendor"><option value="">Все вендоры</option></select>
</div>

<table id="tbl"><thead><tr>
  <th>IP</th><th>Hostname</th><th>MAC</th><th>Вендор</th>
  <th>Тип</th><th>ОС</th><th>Портов</th><th>Риск</th><th>Severity</th>
</tr></thead><tbody></tbody></table>

<script>
const DATA = {{ devices|tojson }};
const tbody = document.querySelector('#tbl tbody');

function fill(id, values){
  const s = document.getElementById(id);
  [...new Set(values.filter(Boolean))].sort().forEach(v => {
    const o = document.createElement('option'); o.value = v; o.textContent = v;
    s.appendChild(o);
  });
}
fill('f-type', DATA.map(d => d.type));
fill('f-vendor', DATA.map(d => d.vendor));

function counts(){
  const c = {total: DATA.length, critical: 0, high: 0, medium: 0, low: 0};
  DATA.forEach(d => { const s=(d.risk||{}).severity||'low'; c[s]++; });
  document.getElementById('c-total').textContent = c.total;
  document.getElementById('c-critical').textContent = c.critical;
  document.getElementById('c-high').textContent = c.high;
  document.getElementById('c-medium').textContent = c.medium;
  document.getElementById('c-low').textContent = c.low;
}
counts();

function apply(){
  const ip = document.getElementById('f-ip').value.toLowerCase();
  const sev = document.getElementById('f-sev').value;
  const type = document.getElementById('f-type').value;
  const vendor = document.getElementById('f-vendor').value;
  const rows = DATA.filter(d => {
    if (ip && !((d.ip||'').includes(ip) || (d.hostname||'').toLowerCase().includes(ip))) return false;
    if (sev && (d.risk||{}).severity !== sev) return false;
    if (type && d.type !== type) return false;
    if (vendor && d.vendor !== vendor) return false;
    return true;
  });
  tbody.innerHTML = rows.map(d => {
    const r = d.risk || {};
    return `<tr>
      <td><code>${d.ip||''}</code></td>
      <td>${d.hostname||''}</td>
      <td>${d.mac||''}</td>
      <td>${d.vendor||''}</td>
      <td>${d.type||''}</td>
      <td>${d.os||''}</td>
      <td>${(d.ports||[]).length}</td>
      <td>${(r.score||0).toFixed(1)}</td>
      <td><span class="sev-${r.severity||'low'}">${r.severity||'low'}</span></td>
    </tr>`;
  }).join('');
}
['f-ip','f-sev','f-type','f-vendor'].forEach(id =>
  document.getElementById(id).addEventListener('input', apply));
apply();
</script></body></html>"""


STATS_TPL = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>net_scan — статистика</title>
<style>
 body{font-family:system-ui,sans-serif;margin:1.5rem;background:#0f1419;color:#e6e6e6}
 h1{color:#7fd1ff}
 a{color:#7fd1ff}
 table{width:100%;border-collapse:collapse;margin:1rem 0}
 th,td{padding:.45rem .6rem;border-bottom:1px solid #262b30;text-align:left}
 th{background:#1a1f24;color:#7fd1ff}
 canvas{background:#1a1f24;border:1px solid #262b30;border-radius:8px;padding:.8rem;margin:.8rem 0}
</style></head><body>
<h1>Статистика по запускам</h1>
<p><a href="/">← Назад</a></p>
<canvas id="chart" width="900" height="320"></canvas>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script>
const ctx = document.getElementById('chart');
new Chart(ctx, {
  type: 'line',
  data: {
    labels: {{ dates|tojson }},
    datasets: [
      {label:'Устройств', data:{{ devices|tojson }}, borderColor:'#7fd1ff', fill:false, tension:.2},
      {label:'Средний риск', data:{{ risk_avg|tojson }}, borderColor:'#ff994d', fill:false, tension:.2},
      {label:'Critical', data:{{ critical|tojson }}, borderColor:'#ff4d4d', fill:false, tension:.2},
      {label:'CVE', data:{{ cves|tojson }}, borderColor:'#ffd24d', fill:false, tension:.2},
    ]
  },
  options:{ scales:{ x:{ ticks:{color:'#e6e6e6'} }, y:{ ticks:{color:'#e6e6e6'} } },
            plugins:{ legend:{ labels:{color:'#e6e6e6'} } } }
});
</script>
<table><thead><tr>
<th>Дата</th><th>Устройств</th><th>Ср.риск</th><th>Макс.риск</th>
<th>Critical</th><th>High</th><th>Medium</th><th>Low</th>
<th>CVE</th><th>Lateral</th>
</tr></thead><tbody>
{% for r in rows %}
<tr><td>{{ r.date }}</td><td>{{ r.devices }}</td><td>{{ r.avg_risk }}</td>
<td>{{ r.max_risk }}</td><td>{{ r.critical }}</td><td>{{ r.high }}</td>
<td>{{ r.medium }}</td><td>{{ r.low }}</td><td>{{ r.cves }}</td>
<td>{{ r.lateral }}</td></tr>
{% endfor %}
</tbody></table>
</body></html>"""


def _run_webapp(report_data: Dict[str, Any], port: int = 8080,
                config: Dict[str, Any] = None):
    if Flask is None:
        log.error("Flask not installed: pip install flask")
        return
    config = config or {}
    history_dir = ((config.get("stats") or {}).get("history_dir")) or "history"
    app = Flask(__name__)

    @app.route("/")
    def index():
        return render_template_string(
            INDEX_TPL,
            devices=report_data.get("devices", []),
            generated_at=report_data.get("generated_at", ""),
        )

    @app.route("/stats")
    def stats_page():
        from .stats import load_history
        try:
            rows = load_history(history_dir)
        except Exception:  # noqa: BLE001
            rows = []
        return render_template_string(
            STATS_TPL,
            rows=rows,
            dates=[r["date"] for r in rows],
            devices=[r["devices"] for r in rows],
            risk_avg=[r["avg_risk"] for r in rows],
            critical=[r["critical"] for r in rows],
            cves=[r["cves"] for r in rows],
        )

    @app.route("/api/devices")
    def api_devices():
        return jsonify(report_data.get("devices", []))

    @app.route("/api/stats")
    def api_stats():
        from .stats import load_history
        return jsonify(load_history(history_dir))

    app.run(host="0.0.0.0", port=port, debug=False)


def run_webapp(report_data, port=8080, config=None):
    return _run_webapp(report_data, port, config)


def run(report_data, port=8080, config=None):
    return _run_webapp(report_data, port, config)