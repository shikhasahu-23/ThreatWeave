# Public site operations

This guide describes the deployed GitHub Pages portfolio only. The retained FastAPI backend is not part of this deployment.

## Architecture

```text
CISA KEV ──────────────┐
MITRE ATT&CK ──────────┤
OpenPhish Community ───┤
Feodo Tracker ─────────┼─ GitHub Actions ─ validate ─ JSON snapshots
ThreatCluster IOCs ────┘                         │
                                                 ▼
                                      GitHub Pages static site
```

A separate step fetches RSS headlines from CISA Advisories, BleepingComputer and The Hacker News.

## Scheduled refresh

Workflow: `.github/workflows/refresh-static-intelligence.yml`

- Schedule: `30 2 * * *` UTC (08:00 India Standard Time).
- Manual run: GitHub → Actions → **Refresh public threat intelligence** → **Run workflow**.
- The workflow fetches public sources, normalizes records, writes JSON, validates the output, commits changed snapshots, builds the site and deploys it.
- Feed-level success/failure and record counts are published in `feeds.json` and `ingestion-runs.json`.
- A failed optional feed may retain its previous records. Inspect its status and error before treating its data as fresh.

## Public data files

All files are in `frontend/public/data/` and are published below `/ThreatWeave/data/`.

| File | Purpose | Refresh |
|---|---|---|
| `summary.json` | Totals and latest run summary | Daily |
| `indicators.json` | Current normalized indicator snapshot | Daily |
| `feeds.json` | Feed status and per-feed counts | Daily |
| `ingestion-runs.json` | Recent ingestion history (up to 90 days) | Daily |
| `attack-techniques.json` | MITRE ATT&CK Enterprise techniques | Daily |
| `cyber-news.json` | Attributed RSS news items | Daily |
| `detection-intents.json` | Exported detection intent snapshot | Migration snapshot |
| `rules-1.json` … `rules-6.json` | Exported rule candidates | Migration snapshot |
| `indicators-history-*.json` | Historical indicator archive | Migration snapshot |
| `threat-graph.json` | Exported entities and relationships | Migration snapshot |
| `pipeline-runs.json` | Exported pipeline history | Migration snapshot |

The refresh currently manages CISA KEV, MITRE ATT&CK Enterprise, OpenPhish Community, Feodo Tracker and ThreatCluster Public IOCs. URLhaus is not an active source. The news script uses CISA Advisories, BleepingComputer and The Hacker News RSS.

## Data interpretation

- CISA KEV membership means a vulnerability is listed as known exploited; it is not a CVSS score.
- The KEV severity label is a ThreatWeave heuristic: High when CISA marks known ransomware campaign use, Medium otherwise.
- ThreatCluster's free export lacks detailed corroboration context; its records are marked for hunting/enrichment, not automatic blocking.
- Cyber-news severity is keyword-based triage, not a verified incident severity. Read the linked publisher report.
- Correlation is based on explicit CVE/indicator references in the archived detection-intent evidence matched against the published indicator snapshot. It does not establish attribution or prove malicious activity.
- Missing CVSS data is unknown, not zero. Confidence is source/ingestion metadata, not a probability of compromise.

## Local checks

From the repository root:

```bash
python -m py_compile scripts/refresh_static_intelligence.py scripts/refresh_public_news.py
```

Build the site:

```bash
cd frontend
npm install
VITE_BASE_PATH=/ThreatWeave/ npm run build
```

CI also runs backend tests, validates public datasets and builds the frontend. The Pages workflow verifies the built artifact and checks that the public bundle does not depend on the retired Render API.

## Troubleshooting

- **The site has old data:** inspect the latest refresh run, feed statuses and Pages deployment. A successful run may have no changed records.
- **A feed is stale or missing:** inspect its status/error in `feeds.json` and the latest `ingestion-runs.json` entry. Optional feeds can retain the last known snapshot after a fetch failure.
- **A JSON file returns 404:** check that it exists under `frontend/public/data/` and that the Vite base path is `/ThreatWeave/`.
- **A write action does not work:** expected on the read-only Pages deployment. A separately deployed and secured backend would be required.
- **A build fails:** inspect the CI or Pages workflow logs and reproduce the frontend build locally.

## Security

The site and all files in `frontend/public/data/` are public. Do not commit credentials, private indicators, customer data or confidential detection logic. Never put tokens or secrets in frontend code or public JSON.
