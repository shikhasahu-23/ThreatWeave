# ThreatWeave

ThreatWeave is a public threat-intelligence and detection-engineering portfolio. It brings together public indicators, MITRE ATT&CK techniques, cyber news, threat relationships and example detection content.

- **Live site:** https://shikhasahu-23.github.io/ThreatWeave/
- **Repository:** https://github.com/shikhasahu-23/ThreatWeave

## How it works

The public site is a **static, read-only React + TypeScript application** hosted on GitHub Pages.

```text
Public sources
   │
   ▼
GitHub Actions (daily at 08:00 IST)
   │  fetch → normalize → validate
   ▼
frontend/public/data/*.json
   │
   ▼
GitHub Pages
```

There is no running API, database, Redis service or worker behind the public site. Browser-side changes are not shared or persisted to a server.

## Current scheduled sources

The daily refresh uses:

- CISA Known Exploited Vulnerabilities (KEV)
- MITRE ATT&CK Enterprise
- OpenPhish Community
- Feodo Tracker (abuse.ch)
- ThreatCluster Public IOCs

A separate news refresh reads RSS from CISA Advisories, BleepingComputer and The Hacker News. Each feed has its own status in the published data. A failed optional feed may retain its previous snapshot; check the latest run before relying on its data.

**Important:** feed presence is not proof of compromise. Validate indicators against your own telemetry and trusted sources before taking action. Threat news severity is a keyword-based triage label, not a verified incident rating. Correlation uses explicit references in the available snapshot; it does not prove actor attribution.

## Run locally

Requirements: Node.js 22+ and npm.

```bash
cd frontend
npm install
VITE_BASE_PATH=/ npm run dev
```

To create a production build for the GitHub Pages path:

```bash
VITE_BASE_PATH=/ThreatWeave/ npm run build
```

To validate the public-data scripts:

```bash
python -m py_compile scripts/refresh_static_intelligence.py scripts/refresh_public_news.py
```

## Refresh data

1. Open the repository's **Actions** tab.
2. Select **Refresh public threat intelligence**.
3. Choose **Run workflow**.
4. Check the run summary and feed-level results.
5. Confirm the Pages deployment and published data after it completes.

The scheduled run is at **02:30 UTC (08:00 India Standard Time)**. Do not edit generated JSON by hand unless intentionally correcting a snapshot; the next refresh may replace it.

## Repository map

| Path | What belongs here |
|---|---|
| `.github/workflows/` | Build, deployment, data refresh and checks |
| `frontend/src/` | React application and styles |
| `frontend/public/data/` | Public JSON snapshots consumed by the site |
| `scripts/` | Public intelligence and news refresh scripts |
| `backend/` | Retained FastAPI/backend development source; not deployed to Pages |
| `docs/` | Project guides and backend design notes |

## Important limitations

- The public Pages deployment is read-only. Server-side save, import, sync and test-execution actions are unavailable there.
- The rule generator currently uses local templates, including a curated Windows authentication brute-force research profile. It is not a general live research engine and does not verify your SIEM field mappings.
- Detection generation is a direct draft workflow: save an intent, generate platform-specific query drafts, and retain versions in the Rule Library. There is no candidate inventory, validation queue, approval stage or browser-side test runner in the public site.
- Archived detection intents, rules, graph and pipeline data are snapshots; the daily refresh does not recreate backend writes.
- Treat generated rules as drafts. Verify source evidence, telemetry, field mappings, syntax, thresholds and false positives in the target environment before deployment.
- The retained backend is not automatically deployed. Do not assume its historical features are available on the public site.

## Documentation

Start with the [documentation index](docs/README.md). It separates instructions for the current static site from reference material for the retained backend.
