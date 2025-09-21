# Phase 5 — Operator Experience

This phase polishes the operator layer: feature flags, thresholds, and cache ops.

## CLI flags (recap)

- `--no-recon` / `--recon-timeout SECONDS`
- `--no-ml` / `--ml-models PATH`
- `--no-intel` / `--intel-timeout SECONDS` / `--cache-ttl SECONDS` / `--config PATH`
- `--threshold N` — exit 1 if score >= N (useful for CI)
- `--inspect-cache` — prints cache summary (honors `--json`)
- `--clear-cache [--older-than DAYS]` — full purge or prune by age

## Config (`configs/config.example.toml`)

```toml
[intel]
enabled = true
per_provider_timeout_seconds = 2.5
retries = 1
backoff_ms = 250
providers = ["virustotal", "urlscan"]
fail_open = true

[intel.weights]
malicious_hit = 25
suspicious_hit = 10
new_domain_bonus = 8
max_bonus = 35

[cache]
path = "data/cache/intel.sqlite3"
ttl_seconds = 86400
max_rows = 50000

[operator]
threshold = 70
allow_recon = true
allow_ml = true
allow_intel = true
