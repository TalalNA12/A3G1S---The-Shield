"""
A3G1S — Phase 2/3 Detector
- Phase 1 rules (domains/phrases/weak passwords)
- Phase 2 recon (WHOIS/DNS/TLD) via DomainChecker
- Phase 3 ML (optional): blend ML probability if artifacts exist
"""

from dataclasses import dataclass, field
from typing import List, Tuple, Optional
import re
import os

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
    # Phase-3 extras (optional)
    details: Optional[dict] = None
    ml_prob: Optional[float] = None  # kept for UI compatibility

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

def _clamp(x: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, x))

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

# ----------------------------- ML helper ------------------------------------

def _ml_prob_0_100(text: str, models_dir: str) -> Optional[float]:
    """
    Returns ML probability in 0..100 if Phase-3 artifacts exist, else None:
      - models/vectorizer.joblib (CharTfidf wrapper)
      - models/classifier.joblib (LogisticRegression)
    """
    vec_p = os.path.join(models_dir, "vectorizer.joblib")
    clf_p = os.path.join(models_dir, "classifier.joblib")
    if not (os.path.exists(vec_p) and os.path.exists(clf_p)):
        return None
    try:
        import joblib  # lazy import
        from scipy.sparse import hstack, csr_matrix
        from ml.features import engineered_features  # local module
        tfidf = joblib.load(vec_p)   # CharTfidf wrapper (has .transform)
        clf   = joblib.load(clf_p)   # LogisticRegression
        x_tfidf = tfidf.transform([text or ""])
        x_eng   = engineered_features([text or ""])
        X       = hstack([x_tfidf, csr_matrix(x_eng)])
        prob01  = float(clf.predict_proba(X)[:, 1][0])
        return _clamp(prob01 * 100.0)
    except Exception:
        # If anything goes wrong (missing scipy, corrupt model, etc.), just skip ML.
        return None

# ----------------------------- Main API -------------------------------------

def detect(
    message: str,
    enable_recon: bool = True,
    recon_timeout: float | None = None,
    *,
    use_ml: bool = True,
    models_dir: str = "models",
) -> DetectionResult:
    """
    Analyze a message for scam indicators.

    Args:
        message: Raw message text.
        enable_recon: If True, runs domain reconnaissance (WHOIS/DNS/TLD).
        recon_timeout: Timeout (seconds) for DNS/WHOIS calls. If None, defaults to 2.0.
        use_ml: If True, blend Phase-3 ML probability if model artifacts exist.
        models_dir: Directory containing vectorizer.joblib and classifier.joblib.

    Returns:
        DetectionResult(message, flags, score 0..100, risk label, details.ml_prob if ML used)
    """
    res = DetectionResult(message=message)

    # Guard: empty inputs
    if not message or not message.strip():
        res.flags = []
        res.score = 0
        res.risk = "LOW"
        res.details = {"ml_prob": None}
        res.ml_prob = None
        return res

    domains = extract_domains(message)

    # Phase 1 — text rules
    d_score, d_flags = _domain_flags(domains)
    p_score, p_flags = _password_flags(message)
    ph_score, ph_flags = _phrase_flags(message)

    base_score = min(MAX_SCORE, d_score + p_score + ph_score)
    flags: List[str] = []
    flags.extend(d_flags + p_flags + ph_flags)

    # Phase 2 — recon (add worst domain penalty)
    recon_penalty, recon_flags = _recon_flags(domains, enable_recon, recon_timeout)
    base_score = min(MAX_SCORE, base_score + recon_penalty)
    flags.extend(recon_flags)

    # Phase 3 — optional ML blend
    ml_prob = _ml_prob_0_100(message, models_dir) if use_ml else None
    if ml_prob is not None:
        blended = 0.6 * base_score + 0.4 * ml_prob
        # 🔒 monotonic: keep the higher of (base_score, blended)
        final_score = int(round(_clamp(max(base_score, blended))))
        if ml_prob >= 70:
            flags.append(f"ML model signal (prob≈{ml_prob:.0f}%)")
    else:
        final_score = int(round(_clamp(base_score)))

    # Finalize
    flags = _dedup_flags(flags)
    res.flags = flags
    res.score = final_score
    res.risk = _risk_label(res.score)
    res.details = {"ml_prob": None if ml_prob is None else round(ml_prob, 2)}
    res.ml_prob = None if ml_prob is None else round(ml_prob, 2)
    return res
