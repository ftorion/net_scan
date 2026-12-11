"""History + trends via JSON snapshots in history/."""
from __future__ import annotations
import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, List

log = logging.getLogger("net_scan.stats")


def save_snapshot(report_data: Dict[str, Any], history_dir: str) -> str:
    d = Path(history_dir)
    d.mkdir(parents=True, exist_ok=True)
    fname = d / f"run_{time.strftime('%Y%m%d_%H%M%S')}.json"
    payload = {
        "ts": int(time.time()),
        "devices": report_data.get("devices", []),
        "risk_summary": report_data.get("risk_summary", {}),
        "compliance": report_data.get("compliance", {}),
        "attack_surface": report_data.get("attack_surface", {}),
        "lateral": report_data.get("lateral", []),
        "discovery": report_data.get("discovery", {}),
    }
    fname.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    log.info("snapshot saved: %s", fname)
    return str(fname)


def load_history(history_dir: str) -> List[Dict[str, Any]]:
    d = Path(history_dir)
    if not d.exists():
        return []
    rows: List[Dict[str, Any]] = []
    for f in sorted(d.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        devices = data.get("devices") or []
        scores = [
            float((dev.get("risk") or {}).get("score", 0) or 0)
            for dev in devices
        ]
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for dev in devices:
            s = (dev.get("risk") or {}).get("severity", "low")
            sev[s] = sev.get(s, 0) + 1
        cves = 0
        for dev in devices:
            for factor in (dev.get("risk") or {}).get("factors", []) or []:
                if factor.get("cve"):
                    cves += 1
        rows.append({
            "ts": data.get("ts", 0),
            "date": f.stem,
            "devices": len(devices),
            "avg_risk": round(sum(scores) / len(scores), 2) if scores else 0,
            "max_risk": round(max(scores, default=0), 2),
            "critical": sev["critical"],
            "high": sev["high"],
            "medium": sev["medium"],
            "low": sev["low"],
            "cves": cves,
            "lateral": len(data.get("lateral") or []),
        })
    return rows


def get_trends(history_dir: str, limit: int = 30) -> List[Dict[str, Any]]:
    rows = load_history(history_dir)
    return rows[-limit:]