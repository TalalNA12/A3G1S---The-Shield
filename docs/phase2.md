# Phase 2 — Reconnaissance Layer

**The Shield:** “Where deception breaks.”

## Goal
Augment Phase 1 text heuristics with **live domain intelligence**: WHOIS age, DNS shape, and TLD risk. Merge with text rules into a single Scam Score.

## Components
- `checker.py` — Domain recon: WHOIS (optional / fail-safe), DNS A/MX/TXT, TLD risk, simple scoring, small caches.
- `detector.py` — Phase 1 rules + **worst** domain penalty from recon; risk bands; `recon_timeout` support.
- `utils.py` — `extract_domains`, normalization, weak-password detection.
- `cli.py` — Pretty/JSON output, `--no-recon`, `--recon-timeout`, `--stdin`, `--no-color`, `--compact-json`.

## Scoring (recon)
- Suspicious TLD (.xyz/.top/.tk/.ml/.ga/.cf/.gq/.buzz/.work/.click/.country/.zip) → +30
- Newly registered (<30 days) → +40
- No A / MX / TXT → +30 / +20 / +10  
Trust = `100 − penalty` (floor at 0).  
Detector adds **worst**(100 − trust) across domains to the text score (capped at 100).

## Risk Bands
- **CRITICAL** ≥ 90  
- **HIGH** 70–89  
- **MEDIUM** 40–69  
- **LOW** < 40

## Examples
```bash
python cli.py --text "Register now at shadyabc.xyz for a quick job"
# Flags: Suspicious TLD .xyz, No A/MX/TXT, maybe Newly registered
# Score typically 90–100 → CRITICAL/HIGH
