"""
A3G1S — Phase 2 Detector
- Phase 1 rules (domains/phrases/weak passwords)
- Phase 2 recon (WHOIS/DNS/TLD) via DomainChecker
- Conservative merge: final = clamp(text_score + worst_recon_penalty, 0..100)
"""

from dataclasses import dataclass, field
from typing import List, Tuple
import re

from utils import normalize, extract_domains, contains_weak_password
from checker import DomainChecker, ReconConfig  # timeout control

__all__ = ["DetectionResult", "detect"]

# ----------------------------- Config ---------------------------------------

MAX_SCORE = 100

# Risk bands are data-driven so you can tweak without touching code paths
RISK_BANDS: List[Tuple[int, str]] = [
    (90, "CRITICAL"),
    (70, "HIGH"),
    (40, "MEDIUM"),
    (0,  "LOW"),
]

WEIGHTS = {
    "suspicious_domain": 35,
    "weak_password": 25,
    "deposit_or_topup": 25,
    "too_good_to_be_true": 20,
    "urgency_pressure": 15,
    "shady_platform_flow": 20,
}

PHRASES = {
    "deposit_or_topup": [
        "deposit to withdraw", "deposit before withdraw", "top up first",
        "recharge to unlock", "pay to activate", "advance fee",
        "security deposit", "withdrawal password",
    ],
    "too_good_to_be_true": [
        "minutes of work", "no experience needed", "guaranteed income",
        "instant earnings", "high commission", "easy money",
    ],
    "urgency_pressure": [
        "limited slots", "act now", "urgent", "immediately", "within 5 minutes",
    ],
    "shady_platform_flow": [
        "register at", "fill form here", "task platform", "bind bank",
        "bind card", "whatsapp only", "telegram only", "outside platform",
    ],
}

# Basic heuristic to mark domains that *look* random/throwaway (e.g., ylthvwknxz.com)
RANDOMISH_DOMAIN_RE = re.compile(r"^[a-z]{8,}\.[a-z]{2,}$")

# ----------------------------- Types ----------------------------------------

@dataclass
class DetectionResult:
    message: str
    flags: List[str] = field(default_factory=list)
    score: int = 0
    risk: str = "LOW"

# ----------------------------- Small helpers --------------------------------

def _risk_label(score: int) -> str:
    for threshold, label in RISK_BANDS:
        if score >= threshold:
            return label
    return "LOW"

def _flag(add_to: List[str], label: str, details: str | None = None) -> None:
    add_to.append(label if details is None else f"{label}: {details}")

def _dedup_flags(flags: List[str]) -> List[str]:
    seen, out = set(), []
    for f in flags:
        if f not in seen:
            out.append(f)
            seen.add(f)
    return out

# ----------------------------- Scoring helpers ------------------------------

def _domain_flags(domains: List[str]) -> tuple[int, List[str]]:
    score, flags = 0, []
    for d in domains:
        if RANDOMISH_DOMAIN_RE.match(d) or d.count("-") >= 2:
            score += WEIGHTS["suspicious_domain"]
            _flag(flags, "Suspicious domain", d)
    return score, flags

def _password_flags(message: str) -> tuple[int, List[str]]:
    weak = contains_weak_password(message)
    if weak:
        return WEIGHTS["weak_password"], [f"Weak password pattern: {weak}"]
    return 0, []

def _phrase_flags(message: str) -> tuple[int, List[str]]:
    low = normalize(message)
    score, flags = 0, []
    for key, phrases in PHRASES.items():
        for p in phrases:
            if p in low:
                score += WEIGHTS[key]
                _flag(flags, key.replace("_", " ").title(), p)
    return score, flags

def _recon_flags(domains: List[str], enable_recon: bool, recon_timeout: float | None) -> tuple[int, List[str]]:
    if not enable_recon or not domains:
        return 0, []
    cfg = ReconConfig(timeout_seconds=recon_timeout if recon_timeout is not None else 2.0)
    checker = DomainChecker(cfg)
    worst_penalty, flags = 0, []
    for d in domains:
        recon = checker.check(d)  # {domain, flags, trust_score, raw}
        flags.extend(recon["flags"])
        penalty = MAX_SCORE - recon["trust_score"]
        worst_penalty = max(worst_penalty, penalty)
    return worst_penalty, flags

# ----------------------------- Main API -------------------------------------

def detect(message: str, enable_recon: bool = True, recon_timeout: float | None = None) -> DetectionResult:
    """
    Analyze a message for scam indicators.

    Args:
        message: Raw message text.
        enable_recon: If True, runs domain reconnaissance (WHOIS/DNS/TLD).
        recon_timeout: Timeout (seconds) for DNS/WHOIS calls. If None, defaults to 2.0.

    Returns:
        DetectionResult(message, flags, score 0..100, risk label)
    """
    res = DetectionResult(message=message)

    # Guard: empty inputs
    if not message or not message.strip():
        res.flags = []
        res.score = 0
        res.risk = "LOW"
        return res

    domains = extract_domains(message)

    # Phase 1 — text rules
    d_score, d_flags = _domain_flags(domains)
    p_score, p_flags = _password_flags(message)
    ph_score, ph_flags = _phrase_flags(message)

    res.score = min(MAX_SCORE, d_score + p_score + ph_score)
    res.flags.extend(d_flags + p_flags + ph_flags)

    # Phase 2 — recon (add worst domain penalty)
    recon_penalty, recon_flags = _recon_flags(domains, enable_recon, recon_timeout)
    res.score = min(MAX_SCORE, res.score + recon_penalty)
    res.flags.extend(recon_flags)

    # Finalize
    res.flags = _dedup_flags(res.flags)
    res.risk = _risk_label(res.score)
    return res
