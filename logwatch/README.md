# LogWatch — Smart API Log Analyzer & Incident Detector

LogWatch reads web API logs and detects **incident-level error spikes** using a **statistical baseline** (not a fixed threshold).
It also outputs **root-cause candidates** (endpoint, status code, error type) and produces a JSON report for dashboards/alerts.

## Why this project?
Fixed rules like “3+ errors => alert” are noisy and fragile.
This project uses a rolling baseline (mean + standard deviation) to detect abnormal behavior relative to recent history.

## What it does
- Parses web API logs (timestamp, method, path, status, extra fields like `error=...`)
- Aggregates **ERROR count per minute**
- Detects anomalies via **rolling baseline** (z-score)
- Detects anomalies **per endpoint** (more precise than global alerts)
- Adds **cooldown** to prevent alert spam
- Generates:
  - console incident summaries
  - `outputs/report.json` for integrations

## Example incident output
