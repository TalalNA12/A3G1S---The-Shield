# cli.py
"""
A3G1S — The Shield (CLI)
Phase 2: rules + domain recon
- Pretty or JSON output
- Optional recon toggle & timeout
- Reads from --text, --file, or stdin (piped)
"""

import argparse
import json
import sys
from typing import Iterable, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detector import detect

# Re-initialized in main() to honor --no-color
console: Console = Console()


# ---------------- UI helpers ----------------

def print_pretty(result) -> None:
    panel_title = "[bold]🛡 A3G1S – Scam Detection Report[/bold]"
    table = Table(show_header=False, box=None, padding=(0, 1))
    table.add_row("[bold]Message:[/bold]", f"{result.message}")

    if result.flags:
        flags_table = Table(show_header=False, box=None, padding=(0, 1))
        for f in result.flags:
            flags_table.add_row("•", f)
        table.add_row("[bold]Flags:[/bold]", "")
        table.add_row("", flags_table)
    else:
        table.add_row("[bold]Flags:[/bold]", "None")

    table.add_row("[bold]Scam Score:[/bold]", f"{result.score} / 100")
    table.add_row("[bold]Risk:[/bold]", f"{result.risk}")

    console.print(Panel(table, title=panel_title, expand=True))


def print_json(result, compact: bool = False) -> None:
    payload = {
        "message": result.message,
        "flags": result.flags,
        "score": result.score,
        "risk": result.risk,
    }
    if compact:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), indent=None))
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))


# --------------- core helpers ---------------

def analyze_and_emit(text: str, args) -> bool:
    """
    Analyze one text, emit per args, return True if score >= threshold.
    """
    result = detect(
        text,
        enable_recon=not args.no_recon,
        recon_timeout=args.recon_timeout,
    )
    if args.json:
        print_json(result, compact=args.compact_json)
    else:
        print_pretty(result)

    return (args.threshold is not None) and (result.score >= args.threshold)


def run_stream(lines: Iterable[str], args) -> int:
    """
    Process an iterable of lines. Returns exit code (0/1).
    """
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
    p.add_argument("--file", help="Path to a text file; each non-empty line is analyzed as a separate message.")
    p.add_argument("--json", action="store_true", help="Output JSON only.")
    p.add_argument("--compact-json", action="store_true", help="Emit one-line JSON (no indent) — useful for logs.")
    p.add_argument("--threshold", type=int, default=None, help="Exit with code 1 if score >= THRESHOLD (CI/pipelines).")
    p.add_argument("--no-recon", action="store_true", help="Disable Phase 2 domain recon (default: enabled).")
    p.add_argument("--recon-timeout", type=float, default=2.0, help="DNS/WHOIS timeout in seconds (default: 2.0).")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors/styling in pretty output.")
    p.add_argument("--stdin", action="store_true", help="Read messages from stdin (one per line).")
    return p


# ------------------ main --------------------

def dispatch(args) -> int:
    """
    Decide the input source and run. Kept tiny to satisfy complexity checks.
    """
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
    exit_code = dispatch(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
