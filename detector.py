# detector.py
from dataclasses import dataclass, field
from typing import List, Dict, Tuple
import re

from utils import normalize, extract_domains, contains_weak_password

# ---- Simple rule weights (tune later) ----
WEIGHTS = {
    "suspicious_domain": 35,  # was 30
    "weak_password": 25,
    "deposit_or_topup": 25,
    "too_good_to_be_true": 20,
    "urgency_pressure": 15,
    "shady_platform_flow": 20,
}


# Phrase banks (expand in docs/phase1.md)
PHRASES = {
    "deposit_or_topup": [
        "deposit to withdraw", "deposit before withdraw", "top up first",
        "recharge to unlock", "pay to activate", "advance fee",
        "security deposit", "withdrawal password"
    ],
    "too_good_to_be_true": [
        "minutes of work", "no experience needed", "guaranteed income",
        "instant earnings", "high commission", "easy money"
    ],
    "urgency_pressure": [
        "limited slots", "act now", "urgent", "immediately", "within 5 minutes"
    ],
    "shady_platform_flow": [
        "register at", "fill form here", "task platform", "bind bank",
        "bind card", "whatsapp only", "telegram only", "outside platform"
    ],
}

# Basic heuristic to mark domains that *look* random/throwaway (e.g., ylthvwknxz.com)
RANDOMISH_DOMAIN_RE = re.compile(r"^[a-z]{8,}\.[a-z]{2,}$")

@dataclass
class DetectionResult:
    message: str
    flags: List[str] = field(default_factory=list)
    score: int = 0
    risk: str = "LOW"

def _score_to_risk(score: int) -> str:
    if score >= 80: return "HIGH"
    if score >= 50: return "MEDIUM"
    return "LOW"

def _flag(add_to: List[str], label: str, details: str | None = None):
    add_to.append(label if details is None else f"{label}: {details}")

def detect(message: str) -> DetectionResult:
    res = DetectionResult(message=message)
    low = normalize(message)

    # 1) Domains
    domains = extract_domains(message)
    for d in domains:
        if RANDOMISH_DOMAIN_RE.match(d) or d.count("-") >= 2:
            res.score += WEIGHTS["suspicious_domain"]
            _flag(res.flags, "Suspicious domain", d)

    # 2) Weak passwords
    weak = contains_weak_password(message)
    if weak:
        res.score += WEIGHTS["weak_password"]
        _flag(res.flags, "Weak password pattern", weak)

    # 3) Phrase checks
    for key, phrases in PHRASES.items():
        for p in phrases:
            if p in low:
                res.score += WEIGHTS[key]
                _flag(res.flags, key.replace("_", " ").title(), p)

    # Clamp score to 100
    res.score = min(res.score, 100)
    res.risk = _score_to_risk(res.score)
    return res
