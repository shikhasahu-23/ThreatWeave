#!/usr/bin/env python3
"""Refresh public ThreatWeave static intelligence datasets from authoritative feeds."""
from __future__ import annotations

import json
import urllib.request
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "public" / "data"
USER_AGENT = "ThreatWeave-Static-Intel/1.0 (+https://github.com/shikhasahu-23/ThreatWeave)"


def get_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=90) as response:
        return json.loads(response.read().decode("utf-8"))


def write_json(name: str, value: object) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / name).write_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def refresh_kev(previous: dict[str, dict]) -> tuple[list[dict], dict]:
    payload = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    now = datetime.now(timezone.utc).isoformat()
    rows = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cveID")
        if not cve:
            continue
        rows.append({
            "id": cve,
            "indicator_type": "cve",
            "value": cve,
            "confidence": 100,
            "cvss_score": None,
            "severity": "high" if item.get("knownRansomwareCampaignUse") == "Known" else "medium",
            "status": "active",
            "description": item.get("shortDescription") or item.get("vulnerabilityName") or "",
            "tags": ["cisa-kev", "known-exploited"] + (["known-ransomware-use"] if item.get("knownRansomwareCampaignUse") == "Known" else []),
            "sources": [{
                "name": "CISA Known Exploited Vulnerabilities",
                "reference": cve,
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            }],
            "vendor_project": item.get("vendorProject"),
            "product": item.get("product"),
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
            "last_seen": now,
        })
    current = {row["value"]: row for row in rows}
    added = len(current.keys() - previous.keys())
    updated = sum(1 for key in current.keys() & previous.keys() if {k: v for k, v in current[key].items() if k != "last_seen"} != {k: v for k, v in previous[key].items() if k != "last_seen"})
    return rows, {"name": "CISA KEV", "status": "succeeded", "last_run": now, "records_seen": len(rows), "indicators_created": added, "indicators_updated": updated}


def refresh_attack(previous: dict[str, dict]) -> tuple[list[dict], dict]:
    bundle = get_json("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
    techniques = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        external_id = next((ref.get("external_id") for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack"), None)
        if not external_id:
            continue
        techniques.append({
            "id": obj.get("id"),
            "external_id": external_id,
            "name": obj.get("name", ""),
            "description": (obj.get("description") or "")[:500],
            "platforms": obj.get("x_mitre_platforms", []),
            "tactics": sorted({phase.get("phase_name", "").replace("-", " ").title() for phase in obj.get("kill_chain_phases", []) if phase.get("kill_chain_name") == "mitre-attack"}),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "revoked": False,
            "deprecated": False,
            "source_url": next((ref.get("url") for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack"), ""),
        })
    techniques.sort(key=lambda row: row["external_id"])
    now = datetime.now(timezone.utc).isoformat()
    current = {row["external_id"]: row for row in techniques}
    added = len(current.keys() - previous.keys())
    updated = sum(1 for key in current.keys() & previous.keys() if current[key] != previous[key])
    return techniques, {"name": "MITRE ATT&CK Enterprise", "status": "succeeded", "last_run": now, "records_seen": len(techniques), "indicators_created": added, "indicators_updated": updated}


def load_previous(name: str, key: str) -> dict[str, dict]:
    path = ROOT / name
    if not path.exists():
        return {}
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        return {str(row[key]): row for row in rows if row.get(key)}
    except (OSError, ValueError, TypeError):
        return {}


def main() -> None:
    started = datetime.now(timezone.utc)
    previous_indicators = load_previous("indicators.json", "value")
    previous_techniques = load_previous("attack-techniques.json", "external_id")
    indicators, kev_feed = refresh_kev(previous_indicators)
    techniques, attack_feed = refresh_attack(previous_techniques)
    finished = datetime.now(timezone.utc)
    now = finished.isoformat()
    run_id = os.getenv("GITHUB_RUN_ID") or f"manual-{finished.strftime('%Y%m%dT%H%M%S')}"
    run_attempt = int(os.getenv("GITHUB_RUN_ATTEMPT", "1"))
    run = {
        "run_id": run_id,
        "run_attempt": run_attempt,
        "status": "succeeded",
        "trigger": os.getenv("GITHUB_EVENT_NAME", "manual"),
        "started_at": started.isoformat(),
        "completed_at": now,
        "duration_seconds": round((finished - started).total_seconds(), 2),
        "sources_succeeded": 2,
        "sources_failed": 0,
        "records_seen": kev_feed["records_seen"] + attack_feed["records_seen"],
        "indicators_created": kev_feed["indicators_created"] + attack_feed["indicators_created"],
        "indicators_updated": kev_feed["indicators_updated"] + attack_feed["indicators_updated"],
        "feeds": [kev_feed, attack_feed],
    }
    history_path = ROOT / "ingestion-runs.json"
    try:
        history = json.loads(history_path.read_text(encoding="utf-8")) if history_path.exists() else []
    except (OSError, ValueError):
        history = []
    history = [item for item in history if item.get("run_id") != run_id]
    history.append(run)
    cutoff = finished - timedelta(days=90)
    history = [item for item in history if datetime.fromisoformat(item["completed_at"].replace("Z", "+00:00")) >= cutoff]
    history.sort(key=lambda item: item.get("completed_at", ""), reverse=True)
    write_json("indicators.json", indicators)
    write_json("attack-techniques.json", techniques)
    write_json("feeds.json", [kev_feed, attack_feed])
    write_json("ingestion-runs.json", history)
    write_json("summary.json", {
        "indicators_total": len(indicators),
        "active_indicators": sum(1 for item in indicators if item.get("status") == "active"),
        "sources_total": 2,
        "ingestion_run_count": len(history),
        "latest_run": {
            "source": "CISA KEV + MITRE ATT&CK",
            "status": "succeeded",
            "started_at": started.isoformat(),
            "completed_at": now,
            "records_seen": run["records_seen"],
            "indicators_created": run["indicators_created"],
            "indicators_updated": run["indicators_updated"],
            "duration_seconds": run["duration_seconds"],
        },
    })
    print(
        f"Updated {len(indicators)} CISA KEV records and {len(techniques)} MITRE ATT&CK techniques; "
        f"{run['indicators_created']} new and {run['indicators_updated']} changed records. "
        f"Recorded {len(history)} successful runs in the last 90 days."
    )

if __name__ == "__main__":
    main()
