# A3G1S — Phase 1 (Foundation)

## Goals
- Rules-based scam detection
- CLI interface with pretty + JSON outputs
- Stubs ready for Phase 2 (domain recon) & Phase 3 (ML)

## Rules & Weights
See `detector.py` → `WEIGHTS`, `PHRASES`. Tweak as needed.

## Test Examples
- Scam sample: `data/samples_scam.txt`
- Legit sample: `data/samples_legit.txt`

## Next
- Phase 2: `checker.py` for domain reputation (WHOIS age, DNS shape, etc.)
- Phase 3: ML classifier from `models/`
