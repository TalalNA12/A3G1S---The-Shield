# checker.py
"""
A3G1S — Domain Recon Module (Phase 2)
- WHOIS (optional, fails safe)
- DNS shape (A/MX/TXT)
- TLD risk heuristics
- Simple trust/penalty scoring with clear flags
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple
import logging
import re

# Quiet down noisy whois logs (timeouts, etc.)
logging.getLogger("whois").setLevel(logging.CRITICAL)
logging.getLogger("whois.whois").setLevel(logging.CRITICAL)

# Optional deps
try:
    import whois  # python-whois
except Exception:
    whois = None

import dns.resolver  # dnspython
from dns.exception import DNSException
from dns.resolver import NXDOMAIN, NoAnswer, NoNameservers

RISKY_TLDS: set[str] = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "work", "click", "country", "zip"
}

# Very light domain shape check (not a full PSL-aware validator)
_LABEL_RE = re.compile(r"^[a-zA-Z0-9-]{1,63}$")

@dataclass
class ReconConfig:
    new_domain_days: int = 30
    timeout_seconds: float = 2.0
    enable_cache: bool = True
    weights: Dict[str, int] = field(default_factory=lambda: {
        "suspicious_tld": 30,
        "new_domain": 40,
        "no_a": 30,
        "no_mx": 20,
        "no_txt": 10,
    })

class DomainChecker:
    """
    Domain recon:
      - IDNA-normalizes domains for DNS/WHOIS
      - Flags risky TLDs, newly-registered domains, missing DNS records
      - Safe fallbacks (errors → just no flags/records)
    """

    def __init__(self, config: Optional[ReconConfig] = None) -> None:
        self.cfg = config or ReconConfig()

        # DNS resolver instance (lets us tune timeouts)
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = self.cfg.timeout_seconds
        self._resolver.lifetime = self.cfg.timeout_seconds

        # Tiny in-memory caches for batch speed
        self._dns_cache: Dict[Tuple[str, str], bool] = {}
        self._whois_cache: Dict[str, Optional[datetime]] = {}

    # ---- basic helpers ---------------------------------------------------
    def _normalize_domain(self, domain: str) -> Tuple[str, str, bool]:
        """
        Returns (ascii_domain, original_lower, is_idn).
        Uses Python's built-in 'idna' codec (no extra dependency).
        """
        orig = domain.strip().lower().strip(".")
        try:
            ascii_dom = orig.encode("idna").decode("ascii")
        except Exception:
            ascii_dom = orig  # best-effort
        is_idn = ("xn--" in ascii_dom) or any(ord(c) > 127 for c in orig)
        return ascii_dom, orig, is_idn

    def _is_plausible_domain(self, ascii_dom: str) -> bool:
        # Basic total length limit
        if not ascii_dom or len(ascii_dom) > 253 or "." not in ascii_dom:
            return False
        labels = ascii_dom.split(".")
        return all(_LABEL_RE.match(lbl) for lbl in labels if lbl)

    def _tld(self, ascii_dom: str) -> str:
        parts = ascii_dom.rsplit(".", 1)
        return parts[1].lower() if len(parts) == 2 else ""

    # ---- WHOIS (optional) ------------------------------------------------
    def _whois_created(self, ascii_dom: str) -> Optional[datetime]:
        if whois is None:
            return None
        if self.cfg.enable_cache and ascii_dom in self._whois_cache:
            return self._whois_cache[ascii_dom]

        created_dt: Optional[datetime] = None
        try:
            w = whois.whois(ascii_dom)  # type: ignore[call-arg]
            created = getattr(w, "creation_date", None)
            if isinstance(created, list):
                created = created[0]
            if isinstance(created, datetime):
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                created_dt = created.astimezone(timezone.utc)
        except Exception:
            created_dt = None

        if self.cfg.enable_cache:
            self._whois_cache[ascii_dom] = created_dt
        return created_dt

    def _is_new_domain(self, created: Optional[datetime]) -> bool:
        if not created:
            return False  # no signal → don’t penalize as "new"
        age_days = (datetime.now(timezone.utc) - created).days
        return age_days < self.cfg.new_domain_days

    # ---- DNS helpers -----------------------------------------------------
    def _dns_has(self, ascii_dom: str, rtype: str) -> bool:
        key = (ascii_dom, rtype)
        if self.cfg.enable_cache and key in self._dns_cache:
            return self._dns_cache[key]
        try:
            answers = self._resolver.resolve(ascii_dom, rtype)
            ok = len(answers) > 0
        except (NXDOMAIN, NoAnswer, NoNameservers, DNSException, TimeoutError):
            ok = False
        except Exception:
            ok = False

        if self.cfg.enable_cache:
            self._dns_cache[key] = ok
        return ok

    # ---- External API stubs (future) ------------------------------------
    def _external_reputation(self, _: str) -> List[str]:
        """Phase 3+: VirusTotal / URLScan / ScamAdviser (stub)."""
        return []

    # ---- Public API ------------------------------------------------------
    def check(self, domain: str) -> Dict[str, Any]:
        flags: List[str] = []
        penalty = 0

        ascii_dom, original_dom, is_idn = self._normalize_domain(domain)

        if is_idn:
            # Informational flag only; no penalty by default.
            flags.append("IDN/punycode domain")

        plausible = self._is_plausible_domain(ascii_dom)

        # TLD risk (based on normalized ASCII)
        tld = self._tld(ascii_dom) if plausible else ""
        if tld in RISKY_TLDS:
            flags.append(f"Suspicious TLD: .{tld}")
            penalty += self.cfg.weights["suspicious_tld"]

        # WHOIS (optional, fail-safe)
        created = self._whois_created(ascii_dom) if plausible else None
        if self._is_new_domain(created):
            flags.append("Newly registered (<30 days)")
            penalty += self.cfg.weights["new_domain"]

        # DNS shape (only if plausible)
        if plausible:
            has_a = self._dns_has(ascii_dom, "A")
            has_mx = self._dns_has(ascii_dom, "MX")
            has_txt = self._dns_has(ascii_dom, "TXT")
        else:
            flags.append("Invalid domain syntax")
            has_a = has_mx = has_txt = False

        if not has_a:
            flags.append("No A records")
            penalty += self.cfg.weights["no_a"]
        if not has_mx:
            flags.append("No MX records")
            penalty += self.cfg.weights["no_mx"]
        if not has_txt:
            flags.append("No TXT records")
            penalty += self.cfg.weights["no_txt"]

        # External reputation hooks (future)
        flags.extend(self._external_reputation(ascii_dom))

        # Trust score = 100 - penalty (floor at 0)
        trust_score = max(0, 100 - penalty)

        return {
            "domain": original_dom,
            "flags": flags,
            "trust_score": trust_score,
            "raw": {
                "input": original_dom,
                "ascii": ascii_dom,
                "tld": tld or None,
                "idn": is_idn,
                "whois_created": created.isoformat() if created else None,
                "dns": {"A": has_a, "MX": has_mx, "TXT": has_txt},
            },
        }
