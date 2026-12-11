"""
net_scan CLI - orchestrator.
"""
from __future__ import annotations
import argparse
import importlib
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore

log = logging.getLogger("net_scan")
_errs: List[str] = []


def _try(name):
    for full in (f"{__package__}.{name}", f"netinfra.{name}", name):
        try:
            return importlib.import_module(full)
        except Exception as e:  # noqa: BLE001
            _errs.append(f"{full}: {e}")
    return None


# Импорт адаптера для совместимости с разными сигнатурами функций
adapter = _try("_adapter")

# Основные модули
discovery      = _try("discovery")
scan           = _try("scan")
classifier     = _try("classifier")
oui            = _try("oui")
names          = _try("names")
ping           = _try("ping")
tls_check      = _try("tls_check")
cve_mod        = _try("cve")
epss_mod       = _try("epss")
kev_mod        = _try("kev")
risk_mod       = _try("risk")
report_mod     = _try("report")
notify_mod     = _try("notify")
export_mod     = _try("export")
topo_mod       = _try("topology")
graph_mod      = _try("graph")
history_mod    = _try("history")
webapp_mod     = _try("webapp")
autodetect     = _try("autodetect")
attack_mod     = _try("attack_surface")
compl_mod      = _try("compliance")
infra_mod      = _try("infra_discovery")
lateral_mod    = _try("lateral")
stats_mod      = _try("stats")

# Новые модули
recon_mod      = _try("recon")
sec_audit_mod  = _try("security_audit")
web_audit_mod  = _try("web_audit")
wifi_mod       = _try("wifi_scan")
dns_sec_mod    = _try("dns_security")
iot_mod        = _try("iot_scada")
threat_mod     = _try("threat_hunt")
siem_mod       = _try("siem_export")


smart_call = getattr(adapter, "smart_call", None) if adapter else None


PROFILES = {
    "fast":    {"nmap_args": "-T4 -F",      "max_workers": 200},
    "full":    {"nmap_args": "-T4 -sV -O",  "max_workers": 100},
    "stealth": {"nmap_args": "-T2 -sS -Pn", "max_workers": 30},
}

VIRTUAL = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap",
           "vboxnet", "vmnet", "utun", "awdl", "llw", "zt", "wg",
           "vpn", "ppp", "wintun", "wireguard", "nordlynx")


def _inline_autodetect() -> List[str]:
    import ipaddress, socket
    nets = set()
    try:
        import psutil
        st = psutil.net_if_stats()
        for iface, addrs in psutil.net_if_addrs().items():
            if any(iface.lower().startswith(p) for p in VIRTUAL):
                continue
            s = st.get(iface)
            if s is not None and not s.isup:
                continue
            for a in addrs:
                if a.family != socket.AF_INET or not a.netmask:
                    continue
                try:
                    addr = ipaddress.IPv4Address(a.address)
                    if addr.is_loopback or addr.is_link_local or addr.is_reserved:
                        continue
                    net = ipaddress.IPv4Network(f"{a.address}/{a.netmask}", strict=False)
                    if net.prefixlen < 20:
                        net = ipaddress.IPv4Network(f"{a.address}/24", strict=False)
                    if net.prefixlen >= 31:
                        continue
                    nets.add(str(net))
                except Exception:
                    pass
    except ImportError:
        pass
    return sorted(nets)


def _log_modules():
    mods = [
        ("discovery", discovery), ("scan", scan), ("classifier", classifier),
        ("oui", oui), ("names", names), ("ping", ping), ("tls_check", tls_check),
        ("cve", cve_mod), ("epss", epss_mod), ("kev", kev_mod),
        ("risk", risk_mod), ("report", report_mod), ("notify", notify_mod),
        ("export", export_mod), ("topology", topo_mod), ("graph", graph_mod),
        ("history", history_mod), ("webapp", webapp_mod),
        ("autodetect", autodetect), ("attack_surface", attack_mod),
        ("compliance", compl_mod), ("infra_discovery", infra_mod),
        ("lateral", lateral_mod), ("stats", stats_mod),
        ("recon", recon_mod), ("security_audit", sec_audit_mod),
        ("web_audit", web_audit_mod), ("wifi_scan", wifi_mod),
        ("dns_security", dns_sec_mod), ("iot_scada", iot_mod),
        ("threat_hunt", threat_mod), ("siem_export", siem_mod)
    ]
    ok = [n for n, m in mods if m]
    bad = [n for n, m in mods if not m]
    log.info("Loaded (%d): %s", len(ok), ", ".join(ok) or "-")
    if bad:
        log.warning("Failed (%d): %s", len(bad), ", ".join(bad))


def _find(mod, *names):
    if mod is None:
        return None
    for n in names:
        fn = getattr(mod, n, None)
        if callable(fn):
            return fn
    return None


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="net_scan")
    p.add_argument("-c", "--config", default="config.yaml")
    p.add_argument("-s", "--subnet", action="append", default=[])
    p.add_argument("--profile", choices=list(PROFILES), default="fast")
    p.add_argument("--fast", action="store_true")
    p.add_argument("--arp-only", action="store_true")
    p.add_argument("--serve", action="store_true")
    p.add_argument("--output", default=None)
    p.add_argument("--no-auto", action="store_true")
    p.add_argument("--show-subnets", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def load_config(path: str) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists() or yaml is None:
        return {}
    with p.open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def get_subnets(args, config):
    subs = list(args.subnet) or list(config.get("subnets") or [])
    if subs:
        return subs
    if args.no_auto:
        log.error("No subnets and autodetect disabled")
        sys.exit(2)
    detected: List[str] = []
    if autodetect is not None:
        try:
            detected = autodetect.autodetect_subnets()
        except Exception as e:  # noqa: BLE001
            log.warning("autodetect: %s", e)
    if not detected:
        detected = _inline_autodetect()
    if not detected:
        log.error("No subnets detected. Pass -s <CIDR>")
        sys.exit(2)
    log.info("Subnets: %s", ", ".join(detected))
    return detected


def main(argv=None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    config = load_config(args.config)

    if args.show_subnets:
        pairs = []
        if autodetect is not None:
            try:
                pairs = autodetect.detect_with_sources()
            except Exception:
                pass
        if not pairs:
            pairs = [(n, "fallback") for n in _inline_autodetect()]
        for net, src in pairs:
            print(f"  {net}" + (f"   ({src})" if args.verbose else ""))
        return 0

    _log_modules()
    for k, v in PROFILES.get(args.profile, {}).items():
        config.setdefault(k, v)
    if args.fast:
        config["use_nmap"] = False
    if args.arp_only:
        config["arp_only"] = True

    subnets = get_subnets(args, config)
    
    # Принудительно создаем папку output в текущей директории
    out_path = Path(args.output or config.get("output_dir", "output")).absolute()
    out_path.mkdir(parents=True, exist_ok=True)
    
    run_dir = out_path / f"run_{time.strftime('%Y%m%d_%H%M%S')}"
    run_dir.mkdir(parents=True, exist_ok=True)
    log.info("Output: %s", run_dir)

    if smart_call is None:
        log.error("_adapter missing - cannot proceed"); return 1

    # ============================================================
    # 1. Discovery
    # ============================================================
    log.info("[1/20] Discovery...")
    devices: List[Dict[str, Any]] = []
    fn = _find(discovery, "discover", "discover_subnet")
    for sub in subnets:
        found = smart_call(fn,
                           {"subnet": sub, "cidr": sub, "target": sub,
                            "config": config, "timeout": 3},
                           default=[], label=f"discovery({sub})") or []
        if isinstance(found, dict):
            found = list(found.values())
        devices.extend(found)
    log.info("Devices: %d", len(devices))
    if not devices:
        log.warning("No devices"); return 0

    # ============================================================
    # 2. Names / vendors / ping
    # ============================================================
    log.info("[2/20] Names / vendors / ping...")
    fn_h = _find(names, "resolve", "hostname")
    fn_v = _find(oui, "lookup", "vendor")
    fn_p = _find(ping, "ping", "is_alive")
    for d in devices:
        if not d.get("hostname") and fn_h:
            v = smart_call(fn_h, {"ip": d.get("ip")}, label="names")
            if v: d["hostname"] = v
        if not d.get("vendor") and d.get("mac") and fn_v:
            v = smart_call(fn_v, {"mac": d["mac"]}, label="oui")
            if v: d["vendor"] = v
        if d.get("alive") is None and fn_p:
            d["alive"] = bool(smart_call(fn_p, {"ip": d.get("ip"),
                                                "host": d.get("ip"),
                                                "timeout": 1.0},
                                         label="ping"))

    # ============================================================
    # 3. Ports
    # ============================================================
    if not config.get("arp_only"):
        log.info("[3/20] Port scan...")
        fn = _find(scan, "scan_all", "scan", "scan_ports")
        if fn:
            smart_call(fn, {"devices": devices, "hosts": devices,
                            "config": config,
                            "nmap_args": config.get("nmap_args", "-T4 -F"),
                            "workers": config.get("max_workers", 100)},
                       label="scan")

    # ============================================================
    # 4. TLS
    # ============================================================
    log.info("[4/20] TLS...")
    fn = _find(tls_check, "check_tls", "check")
    if fn:
        for d in devices:
            for p in d.get("ports") or []:
                try:
                    port = int(p.get("port", 0))
                except (TypeError, ValueError):
                    continue
                svc = (p.get("service") or "").lower()
                if "https" in svc or port in (443, 8443, 993, 995, 465):
                    info = smart_call(fn, {"ip": d.get("ip"), "port": port,
                                           "hostname": d.get("hostname") or d.get("ip"),
                                           "timeout": 3}, label="tls")
                    if info:
                        d["tls"] = info
                        break

    # ============================================================
    # 5. Classification
    # ============================================================
    log.info("[5/20] Classification...")
    fn = _find(classifier, "classify_all", "classify")
    if fn:
        smart_call(fn, {"devices": devices, "hosts": devices, "config": config},
                   label="classifier")

    # ============================================================
    # 6. Risk
    # ============================================================
    log.info("[6/20] Risk...")
    risk_cfg = config.get("risk") or {}
    fn_assess = _find(risk_mod, "assess", "score_device", "score")
    fn_sum = _find(risk_mod, "network_summary", "score_network", "summary")
    assessments = []
    if fn_assess:
        for d in devices:
            a = smart_call(fn_assess,
                           {"device": d, "dev": d, "data": d,
                            "ip": d.get("ip"), "ports": d.get("ports", []),
                            "tls": d.get("tls"),
                            "critical_assets": risk_cfg.get("critical_assets") or {},
                            "external_cidrs": risk_cfg.get("external_cidrs") or []},
                           label=f"risk({d.get('ip')})")
            if a is None:
                d["risk"] = {"score": 0, "severity": "low",
                             "factors": [], "recommendations": []}
            else:
                d["risk"] = a.to_dict() if hasattr(a, "to_dict") else (a if isinstance(a, dict) else {"score": 0, "severity": "low"})
                assessments.append(a)
    else:
        for d in devices:
            d["risk"] = {"score": 0, "severity": "low",
                         "factors": [], "recommendations": []}

    if fn_sum:
        risk_summary = smart_call(fn_sum,
                                  {"assessments": assessments, "devices": devices,
                                   "risk_devices": {d.get("ip"): d.get("risk") for d in devices}},
                                  default={}, label="risk_summary") or {}
    else:
        scores = [(d.get("risk") or {}).get("score", 0) for d in devices]
        sev_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for d in devices:
            sev_count[(d.get("risk") or {}).get("severity", "low")] += 1
        risk_summary = {
            "count": len(devices),
            "avg": round(sum(scores) / len(scores), 2) if scores else 0,
            "max": round(max(scores, default=0), 2),
            "by_severity": sev_count,
        }

    # ============================================================
    # 7. Attack Surface
    # ============================================================
    log.info("[7/20] Attack surface...")
    attack: Dict[str, Any] = {}
    fn = _find(attack_mod, "network_attack_surface", "analyze")
    if fn:
        attack = smart_call(fn, {"devices": devices, "hosts": devices},
                            default={}, label="attack_surface") or {}

    # ============================================================
    # 8. Compliance
    # ============================================================
    log.info("[8/20] Compliance...")
    comp_cfg = config.get("compliance") or {}
    compliance: Dict[str, Any] = {}
    if comp_cfg.get("enabled", True):
        fn = _find(compl_mod, "run_compliance", "check_all")
        if fn:
            compliance = smart_call(fn,
                                    {"devices": devices, "hosts": devices,
                                     "checks": comp_cfg.get("checks", [])},
                                    default={}, label="compliance") or {}

    # ============================================================
    # 9. Infra Discovery + Lateral
    # ============================================================
    log.info("[9/20] Infra + lateral...")
    discovery_info = {"isp": {}, "traceroute": [], "snmp": {},
                      "dns": [], "dhcp": [], "shadow_it": []}
    fn = _find(infra_mod, "run_discovery")
    if fn:
        discovery_info = smart_call(fn, {"devices": devices, "config": config},
                                    default=discovery_info,
                                    label="infra_discovery") or discovery_info

    lateral = []
    lat_cfg = config.get("lateral") or {}
    if lat_cfg.get("enabled", True):
        fn = _find(lateral_mod, "find_paths", "analyze")
        if fn:
            targets = (lat_cfg.get("critical_targets")
                       or list((risk_cfg.get("critical_assets") or {}).keys()))
            lateral = smart_call(fn, {"devices": devices, "targets": targets,
                                      "critical_targets": targets},
                                 default=[], label="lateral") or []

    # ============================================================
    # 10. Stats
    # ============================================================
    log.info("[10/20] Stats...")
    trends: List[Dict[str, Any]] = []
    st_cfg = config.get("stats") or {}
    if st_cfg.get("enabled", True) and stats_mod is not None:
        try:
            history_dir = st_cfg.get("history_dir", "history")
            Path(history_dir).mkdir(parents=True, exist_ok=True)
            stats_mod.save_snapshot({"devices": devices,
                                     "risk_summary": risk_summary,
                                     "attack_surface": attack,
                                     "compliance": compliance,
                                     "discovery": discovery_info,
                                     "lateral": lateral},
                                    history_dir)
            trends = stats_mod.get_trends(history_dir, 30)
        except Exception as e:
            log.warning("stats: %s", e)

    # ============================================================
    # 11. Deep Recon
    # ============================================================
    log.info("[11/20] Deep Recon...")
    recon = {}
    if recon_mod:
        try:
            recon = recon_mod.run_recon(devices, config)
        except Exception as e:
            log.warning("recon failed: %s", e)
    log.info("Recon: %d devices with data", len(recon))

    # ============================================================
    # 12. IoT / SCADA
    # ============================================================
    log.info("[12/20] IoT / SCADA...")
    iot_scada = {}
    if iot_mod:
        try:
            iot_scada = iot_mod.run_iot_scada(devices)
        except Exception as e:
            log.warning("iot_scada failed: %s", e)

    # ============================================================
    # 13. DNS Security
    # ============================================================
    log.info("[13/20] DNS Security...")
    dns_security = {}
    if dns_sec_mod:
        try:
            dns_security = dns_sec_mod.run_dns_security(devices, config)
        except Exception as e:
            log.warning("dns_security failed: %s", e)

    # ============================================================
    # 14. Web Audit
    # ============================================================
    log.info("[14/20] Web Audit...")
    web_audit = {}
    if web_audit_mod:
        try:
            web_audit = web_audit_mod.run_web_audit(devices, config)
        except Exception as e:
            log.warning("web_audit failed: %s", e)

    # ============================================================
    # 15. Wi-Fi
    # ============================================================
    log.info("[15/20] Wi-Fi...")
    wifi = {}
    if wifi_mod:
        try:
            wifi = wifi_mod.run_wifi_scan(config)
        except Exception as e:
            log.warning("wifi_scan failed: %s", e)

    # ============================================================
    # 16. Threat Hunt
    # ============================================================
    log.info("[16/20] Threat Hunt...")
    threat_hunt = {}
    if threat_mod:
        try:
            threat_hunt = threat_mod.run_threat_hunt(devices, recon)
        except Exception as e:
            log.warning("threat_hunt failed: %s", e)

    # ============================================================
    # 17. Security Audit
    # ============================================================
    log.info("[17/20] Security Audit...")
    security_audit = {}
    if sec_audit_mod:
        try:
            security_audit = sec_audit_mod.run_security_audit(
                devices,
                compliance=compliance,
                attack_surface=attack,
                risk_devices={d.get("ip"): d.get("risk") for d in devices},
            )
        except Exception as e:
            log.warning("security_audit failed: %s", e)

    # ============================================================
    # 18. SIEM Export
    # ============================================================
    log.info("[18/20] SIEM Export...")
    siem_status = {}
    if siem_mod:
        try:
            siem_status = siem_mod.export_to_siem({
                "security_audit": security_audit,
                "recon": recon,
                "threat_hunt": threat_hunt,
            }, config)
        except Exception as e:
            log.warning("siem_export failed: %s", e)

    # ============================================================
    # 19. Build Report
    # ============================================================
    log.info("[19/20] Report...")
    report_data = {
        "devices": devices,
        "risk_summary": risk_summary,
        "attack_surface": attack,
        "compliance": compliance,
        "security_audit": security_audit,
        "recon": recon,
        "iot_scada": iot_scada,
        "dns_security": dns_security,
        "wifi": wifi,
        "web_audit": web_audit,
        "threat_hunt": threat_hunt,
        "siem": siem_status,
        "discovery": discovery_info,
        "lateral": lateral,
        "trends": trends,
        "subnets": subnets,
        "profile": args.profile,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    # Topology
    topology = {}
    if topo_mod and devices:
        fn = _find(topo_mod, "collect_topology", "collect")
        if fn:
            topology = smart_call(fn, {"devices": devices, "config": config},
                                   default={}, label="topology") or {}
    report_data["topology"] = topology

    # Graph
    graph_obj = None
    if graph_mod and devices:
        fn = _find(graph_mod, "build_graph", "build")
        if fn:
            classifications = {d.get("ip"): d.get("type", "unknown")
                               for d in devices}
            links = topology.get("links", []) if isinstance(topology, dict) else []
            graph_obj = smart_call(fn,
                                    {"devices": devices, "nodes": devices,
                                     "classifications": classifications,
                                     "links": links, "edges": links,
                                     "topology": topology},
                                    label="build_graph")
    report_data["graph_obj"] = graph_obj

    # data.json
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        data_json_path = run_dir / "data.json"
        data_json_path.write_text(
            json.dumps({k: v for k, v in report_data.items() if k != "graph_obj"},
                       ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        log.info("data.json: %s", data_json_path)
    except Exception as e:  # noqa: BLE001
        log.error("Failed to write data.json: %s", e)

    # Report
    if report_mod:
        fn = _find(report_mod, "build_report", "generate")
        if fn:
            try:
                run_dir.mkdir(parents=True, exist_ok=True)
                smart_call(fn, {"report_data": report_data, "data": report_data,
                                "out_dir": str(run_dir), "output_dir": str(run_dir),
                                "path": str(run_dir)},
                           label="report")
                log.info("Report: %s/report.html", run_dir)
            except Exception as e:
                log.error("Report generation failed: %s", e)

    # Graph exports
    if graph_obj is not None and export_mod is not None:
        for fname, ext in [("export_graphml", "topology.graphml"),
                           ("export_mermaid", "topology.mmd")]:
            fn = _find(export_mod, fname)
            if fn:
                smart_call(fn, {"graph": graph_obj, "G": graph_obj,
                                "path": str(run_dir / ext)},
                           label=fname)

    # ============================================================
    # 20. Web Dashboard
    # ============================================================
    if args.serve and webapp_mod:
        log.info("[20/20] Web dashboard...")
        port = int(config.get("webapp_port", 8080))
        fn = _find(webapp_mod, "run_webapp", "run")
        if fn:
            smart_call(fn, {"data": report_data, "report_data": report_data,
                            "port": port, "config": config}, label="webapp")

    log.info("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())