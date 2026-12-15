# Rule generator: current behavior

This page documents the rule generator in the **public GitHub Pages build**, not the retained backend design.

## What is implemented

The generator runs in the browser and creates local draft candidates. It does not call an LLM, browse vendor documentation at generation time, query a SIEM, or validate against tenant telemetry.

- A curated research profile is selected for Windows authentication brute-force / password-spray intents.
- That profile documents relevant Windows Security events (4625, 4771, 4776 and optional 4624 follow-on), common fields, a tunable starter threshold, caveats and public references.
- It provides starter output for Splunk SPL, Microsoft Sentinel KQL, Google SecOps YARA-L and Sigma.
- Other behaviors use generic keyword-based templates. These templates are placeholders, not source-researched detections.

## Windows authentication brute-force profile

The curated profile uses Event ID 4625 as its primary failed-logon signal. Events 4771 and 4776 may add Kerberos and NTLM failure context when the relevant domain-controller or credential-authority telemetry is collected. Event 4624 can be used as an optional successful-logon follow-on.

The example threshold is **10 or more failures for the same account and source IP within five minutes**. This is only a starting point. Tune it using local baselines, identity architecture and expected authentication volume.

Before using the output, confirm event collection, field mappings, source-IP availability, logon type, service/machine-account exclusions and approved scanner activity. The Chronicle output assumes parser normalization to the referenced UDM fields. The Sigma output is a basic event-selection starter, not a complete correlation implementation.

## What is not implemented

- General live research across Microsoft, Splunk, SigmaHQ, Elastic or Google SecOps documentation.
- Automatic command-line / event-code discovery for arbitrary behavior descriptions.
- Per-tenant data-source and field mapping verification.
- SIEM query compilation or execution.
- Detection efficacy measurement or automatic production deployment.

A generated query is a draft. Validate syntax in the target platform, test positive and negative cases against representative logs, review false positives and obtain the required human approval before deployment.

## Planned next step

A future evidence-backed research pipeline could run in GitHub Actions against selected public documentation and maintained detection-rule repositories. It should record source URLs and retrieval dates, extract telemetry/event IDs/fields/thresholds/exclusions, and produce platform-specific drafts with explicit evidence and gaps. This pipeline is not yet implemented.
