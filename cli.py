# cli.py
import argparse
import json
import sys
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from detector import detect

console = Console()

def print_pretty(result):
    panel_title = "[bold]🛡 A3G1S – Scam Detection Report[/bold]"
    table = Table(show_header=False, box=None, padding=(0,1))
    table.add_row("[bold]Message:[/bold]", f"{result.message}")

    if result.flags:
        flags_table = Table(show_header=False, box=None, padding=(0,1))
        for f in result.flags:
            flags_table.add_row("•", f)
        table.add_row("[bold]Flags:[/bold]", "")
        table.add_row("", flags_table)
    else:
        table.add_row("[bold]Flags:[/bold]", "None")

    table.add_row("[bold]Scam Score:[/bold]", f"{result.score} / 100")
    table.add_row("[bold]Risk:[/bold]", f"{result.risk}")

    console.print(Panel(table, title=panel_title, expand=True))

def print_json(result):
    print(json.dumps({
        "message": result.message,
        "flags": result.flags,
        "score": result.score,
        "risk": result.risk
    }, ensure_ascii=False, indent=2))

def analyze_and_emit(text: str, as_json: bool, threshold: int | None) -> bool:
    """
    Analyze one text, emit output in the requested format,
    and return True if the result meets/exceeds the threshold.
    """
    result = detect(text)
    if as_json:
        print_json(result)
    else:
        print_pretty(result)

    return (threshold is not None) and (result.score >= threshold)

def main():
    parser = argparse.ArgumentParser(
        description="A3G1S — The Shield: Detect scam job messages."
    )
    parser.add_argument("--text", help="Message text to analyze.")
    parser.add_argument("--file", help="Path to a text file; each non-empty line is analyzed as a separate message.")
    parser.add_argument("--json", action="store_true", help="Output JSON only.")
    parser.add_argument("--threshold", type=int, default=None,
                        help="Exit with code 1 if score >= THRESHOLD (useful for CI/pipelines).")
    args = parser.parse_args()

    # Batch mode: --file
    if args.file:
        any_exceeded = False
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                for raw in fh:
                    text = raw.strip()
                    if not text:
                        continue
                    exceeded = analyze_and_emit(text, args.json, args.threshold)
                    any_exceeded = any_exceeded or exceeded
        except FileNotFoundError:
            console.print(f"[red]File not found:[/red] {args.file}")
            sys.exit(2)

        if any_exceeded:
            sys.exit(1)
        return

    # Single message mode: --text or interactive
    if not args.text:
        console.print("[bold cyan]Interactive mode[/bold cyan] — paste a message, then press Enter (Ctrl+C to quit):")
        try:
            args.text = input("> ").strip()
        except KeyboardInterrupt:
            console.print("\n[red]Aborted[/red]")
            sys.exit(1)

    exceeded = analyze_and_emit(args.text, args.json, args.threshold)
    if exceeded:
        sys.exit(1)

if __name__ == "__main__":
    main()