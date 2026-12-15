#!/usr/bin/env python3
"""Refresh ThreatWeave from authoritative public threat-intelligence feeds."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "public" / "data"
USER_AGENT = "ThreatWeave-Static-Intel/1.1 (+https://github.com/shikhasahu-23/ThreatWeave)"


def get_bytes(url: str, headers: dict[str, str] | None = None) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def get_json(url: str) -> dict:
    return json.loads(get_bytes(url).decode("utf-8"))


def write_json(name: str, value: object) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / name).write_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def load_rows(name: str, key: str) -> dict[str, dict]:
    path = ROOT / name
    if not path.exists():
        return {}
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        return {str(row[key]): row for row in rows if row.get(key)}
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def indicator(value: str, kind: str, source: str, description: str, tags: list[str],
              severity: str = "high", reference: str | None = None) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "id": f"{source.lower().replace(' ', '-')}-{kind}-{value}",
        "indicator_type": kind, "value": value, "confidence": 85,
        "cvss_score": None, "severity": severity, "status": "active",
        "description": description, "tags": tags,
        "sources": [{"name": source, "reference": reference or value}],
        "last_seen": now, "created_at": now,
    }


def refresh_kev(previous: dict[str, dict]) -> tuple[list[dict], dict]:
    payload = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    rows = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cveID")
        if not cve:
            continue
        rows.append({
            "id": cve, "indicator_type": "cve", "value": cve, "confidence": 100,
            "cvss_score": None,
            "severity": "high" if item.get("knownRansomwareCampaignUse") == "Known" else "medium",
            "status": "active",
            "description": item.get("shortDescription") or item.get("vulnerabilityName") or "",
            "tags": ["cisa-kev", "known-exploited"] + (["known-ransomware-use"] if item.get("knownRansomwareCampaignUse") == "Known" else []),
            "sources": [{"name": "CISA Known Exploited Vulnerabilities", "reference": cve,
                         "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}],
            "vendor_project": item.get("vendorProject"), "product": item.get("product"),
            "date_added": item.get("dateAdded"), "due_date": item.get("dueDate"),
            "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
            "last_seen": datetime.now(timezone.utc).isoformat(),
        })
    current = {row["value"]: row for row in rows}
    added = len(current.keys() - previous.keys())
    updated = sum(1 for key in current.keys() & previous.keys()
                  if {k: v for k, v in current[key].items() if k != "last_seen"} !=
                  {k: v for k, v in previous[key].items() if k != "last_seen"})
    return rows, {"name": "CISA KEV", "status": "succeeded", "last_run": datetime.now(timezone.utc).isoformat(),
                  "records_seen": len(rows), "indicators_created": added, "indicators_updated": updated}


def refresh_attack(previous: dict[str, dict]) -> tuple[list[dict], dict]:
    bundle = get_json("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
    techniques = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        external_id = next((ref.get("external_id") for ref in obj.get("external_references", [])
                            if ref.get("source_name") == "mitre-attack"), None)
        if not external_id:
            continue
        techniques.append({
            "id": obj.get("id"), "external_id": external_id, "name": obj.get("name", ""),
            "description": (obj.get("description") or "")[:500],
            "platforms": obj.get("x_mitre_platforms", []),
            "tactics": sorted({phase.get("phase_name", "").replace("-", " ").title()
                               for phase in obj.get("kill_chain_phases", [])
                               if phase.get("kill_chain_name") == "mitre-attack"}),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "revoked": False, "deprecated": False,
            "source_url": next((ref.get("url") for ref in obj.get("external_references", [])
                                if ref.get("source_name") == "mitre-attack"), ""),
        })
    techniques.sort(key=lambda row: row["external_id"])
    current = {row["external_id"]: row for row in techniques}
    added = len(current.keys() - previous.keys())
    updated = sum(1 for key in current.keys() & previous.keys() if current[key] != previous[key])
    return techniques, {"name": "MITRE ATT&CK Enterprise", "status": "succeeded",
                        "last_run": datetime.now(timezone.utc).isoformat(), "records_seen": len(techniques),
                        "indicators_created": added, "indicators_updated": updated}


def refresh_openphish() -> list[dict]:
    body = get_bytes("https://openphish.com/feed.txt").decode("utf-8", errors="replace")
    rows = []
    for line in body.splitlines():
        value = line.strip()
        if not value.startswith(("http://", "https://")):
            continue
        rows.append(indicator(value, "url", "OpenPhish Community",
                              "Phishing URL reported by the OpenPhish community feed.",
                              ["openphish", "phishing", "community-feed"], "high"))
    return rows


def refresh_feodo() -> list[dict]:
    body = get_bytes("https://feodotracker.abuse.ch/downloads/ipblocklist.csv").decode("utf-8-sig", errors="replace")
    lines = [line for line in body.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        raise ValueError("Feodo Tracker returned an empty feed")
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for row in reader:
        raw_ip = (row.get("dst_ip") or row.get("ip_address") or row.get("ip") or "").strip()
        try:
            ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
        family = (row.get("malware") or row.get("family") or "botnet").strip()
        status = (row.get("c2_status") or row.get("status") or "active").strip()
        rows.append(indicator(ip, "ip", "Feodo Tracker",
                              f"Botnet command-and-control IP associated with {family}; feed status: {status}.",
                              ["feodo-tracker", "botnet", "command-and-control", family.lower()],
                              "high", row.get("first_seen") or ip))
    if not rows:
        raise ValueError("Feodo Tracker feed parsed no valid IP indicators")
    return rows


def refresh_threatcluster() -> list[dict]:
    payload = get_json("https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/all.json")
    generated_at = payload.get("generated_at")
    if not isinstance(payload.get("iocs"), list) or not payload["iocs"]:
        raise ValueError("ThreatCluster snapshot contains no IOC records")
    rows = []
    for item in payload["iocs"]:
        value = str(item.get("value") or "").strip().lower()
        raw_type = str(item.get("type") or "").lower()
        kind = {"ipv4": "ip", "ipv6": "ip", "domain": "domain"}.get(raw_type)
        if not value or not kind:
            continue
        try:
            if kind == "ip":
                value = str(ipaddress.ip_address(value))
            elif len(value) > 253 or "." not in value or any(not part or len(part) > 63 for part in value.rstrip(".").split(".")):
                continue
        except ValueError:
            continue
        row = indicator(value, kind, "ThreatCluster Public IOCs",
                        "High-confidence public IOC snapshot; corroboration details are not included in the free GitHub export. Use for hunting and enrichment, not automatic blocking.",
                        ["threatcluster", "community-aggregated", "30-day-window", "hunt-enrichment"],
                        "medium", generated_at or value)
        row["confidence"] = 75
        row["source_url"] = "https://github.com/Jam0k/Public-Feeds-IOCs"
        row["feed_generated_at"] = generated_at
        rows.append(row)
    if not rows:
        raise ValueError("ThreatCluster snapshot parsed no supported domain or IP indicators")
    return rows

def external_feed(name: str, loader, previous: dict[str, dict]) -> tuple[list[dict], dict]:
    now = datetime.now(timezone.utc).isoformat()
    try:
        rows = loader()
        current = {row["value"]: row for row in rows}
        old = {key: value for key, value in previous.items()
               if any(src.get("name") == name for src in value.get("sources", []) if isinstance(src, dict))}
        added = len(current.keys() - old.keys())
        updated = sum(1 for key in current.keys() & old.keys()
                      if {k: v for k, v in current[key].items() if k in ("description", "tags", "severity")} !=
                      {k: v for k, v in old[key].items() if k in ("description", "tags", "severity")})
        return rows, {"name": name, "status": "succeeded", "last_run": now, "records_seen": len(rows),
                      "indicators_created": added, "indicators_updated": updated}
    except Exception as exc:
        retained = [value for value in previous.values()
                    if any(src.get("name") == name for src in value.get("sources", []) if isinstance(src, dict))]
        return retained, {"name": name, "status": "not_configured" if str(exc).startswith("Not configured:") else "failed",
                          "last_run": now, "records_seen": len(retained), "indicators_created": 0,
                          "indicators_updated": 0, "error": str(exc)[:300]}


def main() -> None:
    started = datetime.now(timezone.utc)
    previous_indicators = load_rows("indicators.json", "value")
    previous_techniques = load_rows("attack-techniques.json", "external_id")

    kev_rows, kev_feed = refresh_kev({k: v for k, v in previous_indicators.items()
                                      if v.get("indicator_type") == "cve"})
    techniques, attack_feed = refresh_attack(previous_techniques)

    external = [
        ("OpenPhish Community", refresh_openphish),
        ("Feodo Tracker", refresh_feodo),
        ("ThreatCluster Public IOCs", refresh_threatcluster),
    ]
    feed_rows = []
    feed_results = []
    for name, loader in external:
        rows, result = external_feed(name, loader, previous_indicators)
        feed_rows.extend(rows)
        feed_results.append(result)

    # Preserve any existing third-party indicators if a source is temporarily unavailable.
    managed_names = {name for name, _ in external} | {"URLhaus"}
    retained = [row for row in previous_indicators.values()
                if row.get("indicator_type") != "cve"
                and not any(src.get("name") in managed_names for src in row.get("sources", []) if isinstance(src, dict))]
    merged = {row["value"]: row for row in [*retained, *kev_rows, *feed_rows]}
    indicators = sorted(merged.values(), key=lambda row: (row.get("indicator_type", ""), row.get("value", "")))

    finished = datetime.now(timezone.utc)
    now = finished.isoformat()
    feeds = [kev_feed, attack_feed, *feed_results]
    successful_sources = sum(1 for item in feeds if item["status"] == "succeeded")
    failed_sources = sum(1 for item in feeds if item["status"] == "failed")
    run_id = os.getenv("GITHUB_RUN_ID") or f"manual-{finished.strftime('%Y%m%dT%H%M%S')}"
    run = {
        "run_id": run_id, "run_attempt": int(os.getenv("GITHUB_RUN_ATTEMPT", "1")),
        "status": "succeeded" if successful_sources >= 2 and failed_sources == 0 else "partial",
        "trigger": os.getenv("GITHUB_EVENT_NAME", "manual"), "started_at": started.isoformat(),
        "completed_at": now, "duration_seconds": round((finished - started).total_seconds(), 2),
        "sources_succeeded": successful_sources, "sources_failed": failed_sources,
        "records_seen": sum(item["records_seen"] for item in feeds),
        "indicators_created": sum(item["indicators_created"] for item in feeds),
        "indicators_updated": sum(item["indicators_updated"] for item in feeds),
        "feeds": feeds,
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
    write_json("feeds.json", feeds)
    write_json("ingestion-runs.json", history)
    write_json("summary.json", {
        "indicators_total": len(indicators),
        "active_indicators": sum(1 for item in indicators if item.get("status") == "active"),
        "sources_total": sum(1 for item in feeds if item["status"] == "succeeded"),
        "ingestion_run_count": len(history),
        "latest_run": {
            "source": "CISA KEV + MITRE ATT&CK + public IOC feeds", "status": run["status"],
            "started_at": started.isoformat(), "completed_at": now,
            "records_seen": run["records_seen"], "indicators_created": run["indicators_created"],
            "indicators_updated": run["indicators_updated"], "duration_seconds": run["duration_seconds"],
        },
    })
    print(f"Published {len(indicators)} indicators from {successful_sources} successful sources; "
          f"{failed_sources} sources failed or need configuration.")


if __name__ == "__main__":
    main()
