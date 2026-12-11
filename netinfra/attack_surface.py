"""MITRE ATT&CK mapping with PBX/VoIP awareness."""
from __future__ import annotations
from typing import Any, Dict, List

MITRE_MAP: Dict[int, List[tuple]] = {
    21:   [("Credential Access", "T1110", "Brute Force")],
    22:   [("Lateral Movement", "T1021.004", "SSH"),
           ("Credential Access", "T1110", "Brute Force")],
    23:   [("Initial Access", "T1133", "External Remote Services")],
    445:  [("Lateral Movement", "T1210", "Exploitation of Remote Services")],
    139:  [("Lateral Movement", "T1210", "Exploitation of Remote Services")],
    135:  [("Lateral Movement", "T1210", "Exploitation of Remote Services")],
    3389: [("Lateral Movement", "T1021.001", "RDP")],
    5900: [("Lateral Movement", "T1021", "Remote Services")],
    5985: [("Lateral Movement", "T1021.006", "WinRM")],
    5986: [("Lateral Movement", "T1021.006", "WinRM")],
    1433: [("Collection", "T1213", "Data from Information Repositories")],
    1521: [("Collection", "T1213", "Data from Information Repositories")],
    3306: [("Collection", "T1213", "Data from Information Repositories")],
    5432: [("Collection", "T1213", "Data from Information Repositories")],
    6379: [("Execution", "T1059", "Command Interpreter")],
    9200: [("Collection", "T1213", "Data from Information Repositories")],
    27017:[("Collection", "T1213", "Data from Information Repositories")],
    # PBX / VoIP
    5060: [("Initial Access", "T1133", "External Remote Services"),
           ("Collection", "T1071", "Application Layer Protocol")],
    5061: [("Initial Access", "T1133", "External Remote Services")],
    5062: [("Initial Access", "T1133", "External Remote Services")],
    1720: [("Initial Access", "T1133", "External Remote Services")],
    2000: [("Initial Access", "T1133", "External Remote Services")],
    4569: [("Initial Access", "T1133", "External Remote Services")],
    5038: [("Initial Access", "T1133", "External Remote Services")],
}


def _ports(d: Dict) -> set:
    return {int(p["port"]) for p in (d.get("ports") or [])
            if str(p.get("port", "")).isdigit()}


def analyze_device(d: Dict) -> Dict[str, Any]:
    ports = _ports(d)
    tech: List[Dict] = []
    for port in ports:
        for tactic, tid, name in MITRE_MAP.get(port, []):
            tech.append({"tactic": tactic, "technique_id": tid,
                         "technique": name, "port": port})
    uniq = {(t["technique_id"], t["port"]): t for t in tech}
    return {"techniques": list(uniq.values()), "count": len(uniq)}


def network_attack_surface(devices: List[Dict]) -> Dict[str, Any]:
    per: Dict[str, Any] = {}
    tactics: Dict[str, int] = {}
    all_tech: set = set()
    pbx_tech: set = set()
    for d in devices:
        ip = d.get("ip", "?")
        a = analyze_device(d)
        per[ip] = a
        is_pbx = (d.get("type") or "").lower() == "pbx"
        for t in a["techniques"]:
            tactics[t["tactic"]] = tactics.get(t["tactic"], 0) + 1
            all_tech.add(t["technique_id"])
            if is_pbx:
                pbx_tech.add(t["technique_id"])
    return {
        "per_device": per,
        "by_tactic": tactics,
        "unique_techniques": sorted(all_tech),
        "pbx_techniques": sorted(pbx_tech),
        "score": min(100.0, len(all_tech) * 8.0),
    }