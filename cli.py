"""
A3G1S — The Shield (CLI)
Phase 2/3/4: rules + domain recon + optional ML + optional intel (reputation & caching)
Phase 5: operator experience — toggles, cache ops, thresholds surfaced in meta
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detector import detect

# Re-initialized in main() to honor --no-color
console: Console = Console()

# ---------------- Small UI constants (dedupe literals) ----------------
CACHE_DB_LABEL = "Cache DB"
ENTRIES_LABEL = "Entries"
TTL_LABEL = "TTL"
HIT_RATIO_24H_LABEL = "Hit Ratio (24h)"
OLDEST_LABEL = "Oldest"
NEWEST_LABEL = "Newest"
STATUS_LABEL = "Status"
DOMAIN_LABEL = "Domain"
NOTE_LABEL = "Note"
META_HDR = "Meta:"
INTEL_HDR = "Intel:"
FLAGS_HDR = "Flags:"
ML_PROB_HDR = "ML Prob:"
SCORE_HDR = "Scam Score:"
RISK_HDR = "Risk:"
MSG_HDR = "Message:"
THRESHOLD_USED_HDR = "Threshold Used"
TOGGLES_HDR = "Toggles"

# ---------------- Config helpers (Phase 4/5) ----------------

# tomllib on 3.11+, else tomli
try:
    import tomllib as _toml  # type: ignore[attr-defined]
except Exception:  # pragma: no cover
    import tomli as _toml  # type: ignore


def _load_toml(path: str) -> Dict[str, Any]:
    if not path or not os.path.exists(path):
        return {}
    with open(path, "rb") as f:
        return _toml.load(f)


def _apply_overrides(
    cfg: Dict[str, Any],
    cache_ttl: Optional[int],
    intel_timeout: Optional[float],
) -> Dict[str, Any]:
    """
    Normalize + apply simple CLI overrides without breaking older configs.

    Accept both:
      [intel] per_provider_timeout_seconds, cache_path, cache_ttl_seconds
      [cache] path, ttl_seconds
    """
    cfg = dict(cfg or {})
    cfg.setdefault("intel", {})
    cfg.setdefault("cache", {})

    # Normalize TTL (prefer explicit CLI)
    if cache_ttl is not None:
        cfg["intel"]["cache_ttl_seconds"] = int(cache_ttl)
        cfg["cache"]["ttl_seconds"] = int(cache_ttl)

    # Normalize timeout
    if intel_timeout is not None:
        cfg["intel"]["per_provider_timeout_seconds"] = float(intel_timeout)

    return cfg


def _get_cache_db_path(cfg: Dict[str, Any]) -> str:
    # Prefer [intel].cache_path, fallback to [cache].path, then default
    return (
        cfg.get("intel", {}).get("cache_path")
        or cfg.get("cache", {}).get("path")
        or "data/cache/intel.sqlite3"
    )


def _get_operator_defaults(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Optional structure:

      [operator]
      threshold = 70              # preferred in Phase 5
      default_threshold = 70      # legacy alias still accepted
      allow_recon = true
      allow_ml = true
      allow_intel = true
    """
    return cfg.get("operator", {}) if isinstance(cfg, dict) else {}


def _apply_operator_policy(args, cfg: Dict[str, Any]) -> None:
    """
    Apply config-level operator policy only when the user did not override via CLI.
    Explicit CLI flags always win.
    """
    op = _get_operator_defaults(cfg)

    # Threshold default (accept both 'threshold' and legacy 'default_threshold')
    if getattr(args, "threshold", None) is None:
        t = op.get("threshold", op.get("default_threshold"))
        if isinstance(t, (int, float)):
            args.threshold = int(t)

    # allow_* gates (only enforce if user didn't explicitly disable/enable)
    def _respect_allow(flag_name: str, allow_key: str) -> None:
        current = getattr(args, flag_name)  # e.g., no_ml / no_recon / no_intel
        if current is True:
            return  # user explicitly disabled -> keep
        allow = op.get(allow_key)
        if allow is False:
            setattr(args, flag_name, True)  # force disable via policy

    _respect_allow("no_recon", "allow_recon")
    _respect_allow("no_ml", "allow_ml")
    _respect_allow("no_intel", "allow_intel")


# ---------------- Cache admin helpers (Phase 5) ----------------

def _import_cache_admin():
    """
    Import cache helpers if available. Kept optional so CLI still works
    even when intel/cache helpers aren’t present yet.
    """
    try:
        from intel.cache import inspect_cache, clear_cache  # type: ignore
        return inspect_cache, clear_cache
    except Exception:
        return None, None


def _print_cache_inspection(data: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps({"cache": data}, ensure_ascii=False, indent=2))
        return

    t = Table(show_header=False, box=None, padding=(0, 1))
    t.add_row(CACHE_DB_LABEL, data.get("db_path", "?"))
    t.add_row(ENTRIES_LABEL, str(data.get("entries", "?")))

    if "by_state" in data:
        by_state = ", ".join(f"{k}={v}" for k, v in data["by_state"].items())
        t.add_row("States", by_state)
    if "hit_ratio_24h" in data:
        t.add_row(HIT_RATIO_24H_LABEL, f"{data['hit_ratio_24h']}%")
    if "ttl_seconds" in data:
        t.add_row(TTL_LABEL, f"{data['ttl_seconds']}s (inclusive)")
    if "oldest" in data and "newest" in data:
        t.add_row(OLDEST_LABEL, data["oldest"])
        t.add_row(NEWEST_LABEL, data["newest"])

    console.print(Panel(t, title="[bold]Cache Inspection[/bold]", expand=True))


def _run_cache_inspect(args) -> int:
    inspect_cache, _ = _import_cache_admin()
    if not inspect_cache:
        console.print(
            "[red]Cache inspection not available:[/red] intel.cache.inspect_cache not found."
        )
        return 2
    db_path = _get_cache_db_path(args._intel_cfg)
    ttl = (
        args._intel_cfg.get("intel", {}).get("cache_ttl_seconds")
        or args._intel_cfg.get("cache", {}).get("ttl_seconds")
    )
    data = inspect_cache(db_path, ttl_seconds=int(ttl) if ttl else None)
    _print_cache_inspection(data, as_json=args.json or args.compact_json)
    return 0


def _run_cache_clear(args) -> int:
    _, clear_cache = _import_cache_admin()
    if not clear_cache:
        console.print(
            "[red]Cache clear not available:[/red] intel.cache.clear_cache not found."
        )
        return 2
    db_path = _get_cache_db_path(args._intel_cfg)
    older_than_days = args.older_than
    older_than_ts: Optional[float] = None
    if isinstance(older_than_days, int) and older_than_days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)
        older_than_ts = cutoff.timestamp()

    res = clear_cache(db_path, older_than_ts=older_than_ts)
    if args.json or args.compact_json:
        print(json.dumps({"cleared": res}, ensure_ascii=False, indent=2))
    else:
        t = Table(show_header=False, box=None, padding=(0, 1))
        t.add_row(CACHE_DB_LABEL, db_path)
        t.add_row("Rows Deleted", str(res.get("rows_deleted", "?")))
        t.add_row("Remaining", str(res.get("remaining", "?")))
        console.print(Panel(t, title="[bold]Cache Cleared[/bold]", expand=True))
    return 0


# ---------------- Intel/ML rendering helpers (lower complexity) ----------------

def _intel_status_line(intel: Dict[str, Any]) -> str:
    domains = intel.get("domains") or []
    cache_hit = any(d.get("source") == "cache" for d in domains)
    return "enabled" + (" [cache hit]" if cache_hit else "")


def _add_intel_domain_rows(t: Table, domains: list) -> None:
    for d in domains or []:
        t.add_row(DOMAIN_LABEL, f"{d.get('domain','?')} [{d.get('source','live')}]")
        for p in d.get("providers") or []:
            ms = "M" if p.get("malicious") else "-"
            ss = "S" if p.get("suspicious") else "-"
            t.add_row("", f"· {p.get('name')} — {p.get('status')} [{ms}/{ss}]")


def _add_intel_notes(t: Table, intel: Dict[str, Any]) -> None:
    if intel.get("error"):
        t.add_row(NOTE_LABEL, f"fail-open: {intel['error']}")
    if intel.get("skipped"):
        t.add_row(NOTE_LABEL, f"skipped: {intel['skipped']}")


def _render_intel_block(details: Optional[Dict[str, Any]]) -> Optional[Table]:
    if not isinstance(details, dict):
        return None
    intel = details.get("intel")
    if not (intel and intel.get("enabled")):
        return None

    t = Table(show_header=False, box=None, padding=(0, 1))
    t.add_row(STATUS_LABEL, _intel_status_line(intel))
    _add_intel_domain_rows(t, intel.get("domains") or [])
    _add_intel_notes(t, intel)
    return t


# ---------------- Pretty & JSON output (lower complexity) ----------------

def _build_flags_table(flags: Iterable[str]) -> Table:
    ft = Table(show_header=False, box=None, padding=(0, 1))
    for f in flags:
        ft.add_row("•", f)
    return ft


def _maybe_add_ml_row(table: Table, details: Any) -> None:
    mlp = None
    if isinstance(details, dict):
        mlp = details.get("ml_prob", None)
    elif hasattr(details, "ml_prob"):
        mlp = getattr(details, "ml_prob")
    if mlp is not None:
        table.add_row(f"[bold]{ML_PROB_HDR}[/bold]", f"≈{mlp}%")


def _maybe_add_intel_section(table: Table, details: Optional[Dict[str, Any]]) -> None:
    intel_tbl = _render_intel_block(details if isinstance(details, dict) else None)
    if intel_tbl is not None:
        table.add_row(f"[bold]{INTEL_HDR}[/bold]", "")
        table.add_row("", intel_tbl)


def _maybe_add_meta_section(table: Table, meta: Optional[Dict[str, Any]]) -> None:
    if not meta:
        return
    meta_tbl = Table(show_header=False, box=None, padding=(0, 1))
    meta_tbl.add_row(THRESHOLD_USED_HDR, str(meta.get("threshold_used", "?")))
    toggles = meta.get("toggles", {})
    if toggles:
        toggle_str = ", ".join(f"{k}={'off' if v else 'on'}" for k, v in toggles.items())
        meta_tbl.add_row(TOGGLES_HDR, toggle_str)
    if "cache_db" in meta:
        meta_tbl.add_row(CACHE_DB_LABEL, meta["cache_db"])
    table.add_row(f"[bold]{META_HDR}[/bold]", "")
    table.add_row("", meta_tbl)


def print_pretty(result, meta: Optional[Dict[str, Any]] = None) -> None:
    panel_title = "[bold]🛡 A3G1S – Scam Detection Report[/bold]"
    table = Table(show_header=False, box=None, padding=(0, 1))

    table.add_row(f"[bold]{MSG_HDR}[/bold]", f"{result.message}")

    if getattr(result, "flags", None):
        table.add_row(f"[bold]{FLAGS_HDR}[/bold]", "")
        table.add_row("", _build_flags_table(result.flags))
    else:
        table.add_row(f"[bold]{FLAGS_HDR}[/bold]", "None")

    table.add_row(f"[bold]{SCORE_HDR}[/bold]", f"{result.score} / 100")
    table.add_row(f"[bold]{RISK_HDR}[/bold]", f"{result.risk}")

    details = getattr(result, "details", None)
    _maybe_add_ml_row(table, details if details is not None else result)
    _maybe_add_intel_section(table, details if isinstance(details, dict) else None)
    _maybe_add_meta_section(table, meta)

    console.print(Panel(table, title=panel_title, expand=True))


def print_json(result, compact: bool, meta: Optional[Dict[str, Any]]) -> None:
    payload: Dict[str, Any] = {
        "message": result.message,
        "flags": result.flags,
        "score": result.score,
        "risk": result.risk,
    }
    # Include detector details (Phase 3/4) if present + attach Phase-5 meta
    details = getattr(result, "details", None)
    if isinstance(details, dict):
        d = dict(details)
        if meta:
            d["meta"] = dict(meta)
        payload["details"] = d
    elif hasattr(result, "ml_prob"):
        payload["details"] = {"ml_prob": getattr(result, "ml_prob"), "meta": meta or {}}
    else:
        if meta:
            payload["details"] = {"meta": meta}

    if compact:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), indent=None))
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))


# --------------- core helpers ---------------

def _detect_with_optional_features(text: str, args):
    """
    Call detector.detect, passing optional args (ML + Intel) only if supported.
    Keeps CLI compatible across phases.
    """
    sig = inspect.signature(detect)
    extra: Dict[str, Any] = {}

    # Phase 3 (ML)
    if "use_ml" in sig.parameters:
        extra["use_ml"] = not args.no_ml
    if "models_dir" in sig.parameters:
        extra["models_dir"] = args.ml_models

    # Phase 4 (intel)
    if "enable_intel" in sig.parameters:
        extra["enable_intel"] = not args.no_intel
    if "intel_cfg" in sig.parameters:
        # Note: if --no-intel is set, we pass None (detector will skip)
        extra["intel_cfg"] = args._intel_cfg if (not args.no_intel) else None

    return detect(
        text,
        enable_recon=not args.no_recon,
        recon_timeout=args.recon_timeout,
        **extra,
    )


def _phase5_meta(args) -> Dict[str, Any]:
    return {
        "threshold_used": args.threshold if args.threshold is not None else None,
        "toggles": {
            "recon": args.no_recon,  # True means OFF
            "ml": args.no_ml,
            "intel": args.no_intel,
        },
        "cache_db": _get_cache_db_path(args._intel_cfg),
    }


def analyze_and_emit(text: str, args) -> bool:
    """
    Analyze one text, emit per args, return True if score >= threshold.
    """
    result = _detect_with_optional_features(text, args)
    meta = _phase5_meta(args)
    if args.json or args.compact_json:
        print_json(result, compact=args.compact_json, meta=meta)
    else:
        print_pretty(result, meta=meta)

    return (args.threshold is not None) and (result.score >= args.threshold)


def run_stream(lines: Iterable[str], args) -> int:
    any_exceeded = False
    for raw in lines:
        text = raw.strip()
        if not text:
            continue
        exceeded = analyze_and_emit(text, args)
        any_exceeded = any_exceeded or exceeded
    return 1 if any_exceeded else 0


def handle_file(path: str, args) -> int:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return run_stream(fh, args)
    except FileNotFoundError:
        console.print(f"[red]File not found:[/red] {path}")
        return 2


def handle_stdin(args) -> int:
    try:
        return run_stream(sys.stdin, args)
    except KeyboardInterrupt:
        console.print("\n[red]Aborted[/red]")
        return 1


def handle_text(text: str, args) -> int:
    return 1 if analyze_and_emit(text, args) else 0


def handle_interactive(args) -> int:
    console.print(
        "[bold cyan]Interactive mode[/bold cyan] — paste a message, then press Enter (Ctrl+C to quit):"
    )
    try:
        text = input("> ").strip()
    except KeyboardInterrupt:
        console.print("\n[red]Aborted[/red]")
        return 1
    return handle_text(text, args)


# --------------- arg parsing ----------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="A3G1S — The Shield: Detect scam job messages."
    )
    p.add_argument("--text", help="Message text to analyze.")
    p.add_argument(
        "--file",
        help="Path to a text file; each non-empty line is analyzed as a separate message.",
    )
    p.add_argument("--json", action="store_true", help="Output JSON only.")
    p.add_argument(
        "--compact-json",
        action="store_true",
        help="Emit one-line JSON (no indent) — useful for logs.",
    )
    p.add_argument(
        "--threshold",
        type=int,
        default=None,
        help="Exit with code 1 if score >= THRESHOLD (CI/pipelines).",
    )
    p.add_argument(
        "--no-recon", action="store_true", help="Disable Phase 2 domain recon (default: enabled)."
    )
    p.add_argument(
        "--recon-timeout",
        type=float,
        default=2.0,
        help="DNS/WHOIS timeout in seconds (default: 2.0).",
    )
    p.add_argument(
        "--no-color", action="store_true", help="Disable ANSI colors/styling in pretty output."
    )
    p.add_argument("--stdin", action="store_true", help="Read messages from stdin (one per line).")

    # Phase-3 toggles
    p.add_argument("--no-ml", action="store_true", help="Disable ML signal even if models exist.")
    p.add_argument(
        "--ml-models", default="models", help="Directory for vectorizer.joblib/classifier.joblib"
    )

    # Phase-4 toggles
    p.add_argument(
        "--no-intel", action="store_true", help="Disable external reputation/caching (Phase 4)."
    )
    p.add_argument(
        "--intel-timeout",
        type=float,
        default=None,
        help="Per-provider HTTP timeout seconds (override config).",
    )
    p.add_argument("--cache-ttl", type=int, default=None, help="Cache TTL override in seconds.")
    p.add_argument(
        "--config",
        type=str,
        default="configs/config.example.toml",
        help="TOML config path for Phase 4/5.",
    )

    # Phase-5 operator tools
    p.add_argument(
        "--inspect-cache",
        action="store_true",
        help="Inspect intel cache and print summary (honors --json).",
    )
    p.add_argument(
        "--clear-cache",
        action="store_true",
        help="Clear intel cache; combine with --older-than to prune.",
    )
    p.add_argument(
        "--older-than",
        type=int,
        default=None,
        help="Used with --clear-cache: delete rows older than N days.",
    )

    return p


# ------------------ main/dispatch --------------------

def dispatch(args) -> int:
    # Cache admin short-circuits
    if args.inspect_cache:
        return _run_cache_inspect(args)
    if args.clear_cache:
        return _run_cache_clear(args)

    if args.file:
        return handle_file(args.file, args)

    should_read_stdin = args.stdin or (not sys.stdin.isatty() and not args.text)
    if should_read_stdin:
        return handle_stdin(args)

    if args.text:
        return handle_text(args.text, args)

    return handle_interactive(args)


def main() -> None:
    global console
    args = build_parser().parse_args()
    console = Console(no_color=args.no_color)  # honor --no-color

    # Load config (Phase 4) and stash on args for internal use
    cfg = _load_toml(args.config)
    args._intel_cfg = _apply_overrides(cfg, args.cache_ttl, args.intel_timeout)

    # Apply operator policy from config (Phase 5) — only when user didn't override
    _apply_operator_policy(args, args._intel_cfg)

    exit_code = dispatch(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
