# Phase 4 — Reputation & Caching

> 🔗 **Next:** For operator flags, cache inspection/clearing, and tuning, see **`docs/phase5.md`**.

**Objective:** Enrich recon with external reputation + disk caching to improve accuracy and latency.

## Components

- `intel/providers.py` — thin clients (VirusTotal, Urlscan), timeout-aware, no key echo.
- `ml/recon/checker.py` — async aggregator with retries/backoff, fail-open; caches results.
- `intel/cache.py` — SQLite cache (TTL, LRU-ish via `(hits, created)`), Windows-safe pragmas.
- `ml/recon/scoring.py` — turns intel signals into a bounded reputation **bonus**.
- `detector.py` — plugs intel as **Phase 4** (bonus applied *after* ML blend, still capped at 100).
- `cli.py` — `--no-intel`, `--intel-timeout`, `--cache-ttl`, `--config`.

## Scoring (bounded & monotonic)

The intel stage **never downranks**. `adjust_from_reputation()` adds:

- `malicious_hit` if any provider says `malicious`.
- `suspicious_hit` if any provider says `suspicious`.
- `new_domain_bonus` if no OK providers or no IPs (low signal/throwaway).

The total intel bonus is capped by `max_bonus` (default 35). Final score is clamped 0–100.

## Caching

- Key: `agg:domain:{domain}`
- TTL: full `ttl_seconds` for OK aggregates; short TTL (≤900s) for error-only aggregates.
- PRAGMAs: `journal_mode=DELETE`, `synchronous=NORMAL`, `busy_timeout=1000`, `temp_store=MEMORY`.
- Connection: short-lived per call to avoid Windows file locks.

## Privacy

- Only minimal provider payloads are stored (`stats`, `reputation`, `total`).
- API keys loaded via env (e.g., `.env.local`); never logged (use `utils.redact_api_key` if needed).
- No PII sent; only domain names are queried.

## Failure Modes (Fail-Open)

- Provider timeouts/network errors → normalized to `"status":"err"`, detection continues.
- Event loop already running → detector skips intel with `details.intel.skipped="async_context_busy"`.
- Missing modules → detector sets `details.intel.enabled=false`.

## CLI flags

- `--no-intel` disable intel stage.
- `--intel-timeout SECONDS` override per-provider timeout (applied via config merge).
- `--cache-ttl SECONDS` override cache TTL.
- `--config PATH` TOML config file (see below).

## Example `configs/config.example.toml`

```toml
# ---------------- Intel provider configuration ----------------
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

# ---------------- Cache configuration ----------------
[cache]
path = "data/cache/intel.sqlite3"
ttl_seconds = 86400
max_rows = 50000

# ---------------- Phase 5: Operator defaults ----------------
[operator]
# Default risk threshold (exit 1 if score >= threshold)
threshold = 70

# Toggle defaults (overridden by CLI flags)
allow_recon = true
allow_ml = true
allow_intel = true
