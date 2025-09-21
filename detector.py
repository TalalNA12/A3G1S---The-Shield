"""
A3G1S — Detector (Phases 1→5)
- Phase 1 rules: domains / phrases / weak passwords
- Phase 2 recon: WHOIS/DNS/TLD via DomainChecker
- Phase 3 ML (optional): blend ML probability if artifacts exist (monotonic)
- Phase 4 intel (optional): external reputation + cache → bounded bonus (monotonic)
- Phase 5 operator UX: expose minimal meta (toggles & components) in details
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from utils import normalize, extract_domains, contains_weak_password
from checker import DomainChecker, ReconConfig  # timeout control

__all__ = ["DetectionResult", "detect"]

# ----------------------------- Scoring Config --------------------------------

MAX_SCORE = 100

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

RANDOMISH_DOMAIN_RE = re.compile(r"^[a-z]{8,}\.[a-z]{2,}$")

# ----------------------------- Types -----------------------------------------

@dataclass
class DetectionResult:
    message: str
    flags: List[str] = field(default_factory=list)
    score: int = 0
    risk: str = "LOW"
    details: Optional[dict] = None
    ml_prob: Optional[float] = None  # kept for UI compatibility

# ----------------------------- Small helpers ---------------------------------

def _risk_label(score: int) -> str:
    for threshold, label in RISK_BANDS:
        if score >= threshold:
            return label
    return "LOW"

def _flag(add_to: List[str], label: str, details: str | None = None) -> None:
    add_to.append(label if details is None else f"{label}: {details}")

def _dedup(flags: List[str]) -> List[str]:
    seen, out = set(), []
    for f in flags:
        if f not in seen:
            out.append(f)
            seen.add(f)
    return out

def _clamp(x: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, x))

def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base or {})
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out

# ----------------------------- Phase 1: Text rules ---------------------------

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

# ----------------------------- Phase 2: Recon --------------------------------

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

# ----------------------------- Phase 3: ML -----------------------------------

def _ml_prob_0_100(text: str, models_dir: str) -> Optional[float]:
    vec_p = os.path.join(models_dir, "vectorizer.joblib")
    clf_p = os.path.join(models_dir, "classifier.joblib")
    if not (os.path.exists(vec_p) and os.path.exists(clf_p)):
        return None
    try:
        import joblib
        from scipy.sparse import hstack, csr_matrix
        from ml.features import engineered_features
        tfidf = joblib.load(vec_p)
        clf   = joblib.load(clf_p)
        x_tfidf = tfidf.transform([text or ""])
        x_eng   = engineered_features([text or ""])
        X       = hstack([x_tfidf, csr_matrix(x_eng)])
        prob01  = float(clf.predict_proba(X)[:, 1][0])
        return _clamp(prob01 * 100.0)
    except Exception:
        return None

# ----------------------------- Phase 4: Intel --------------------------------

def _load_phase4_modules():
    """Soft-import Phase 4 modules; keep detector functional if not installed."""
    try:
        from intel.cache import IntelCache  # type: ignore
        from ml.recon.checker import IntelChecker  # type: ignore
        from ml.recon.scoring import adjust_from_reputation  # type: ignore
        return IntelCache, IntelChecker, adjust_from_reputation
    except Exception:
        return None, None, None

def _default_intel_cfg() -> Dict[str, Any]:
    return {
        "intel": {
            "enabled": True,
            "per_provider_timeout_seconds": 2.5,
            "providers": ["virustotal", "urlscan"],
            "fail_open": True,
            "weights": {
                "malicious_hit": 25,
                "suspicious_hit": 10,
                "new_domain_bonus": 8,
                "max_bonus": 35,
            },
        },
        "cache": {
            "path": "data/cache/intel.sqlite3",
            "ttl_seconds": 86400,
            "max_rows": 50_000,
        },
    }

def _run_async(coro):
    """Best-effort async runner; skips if an event loop is already running."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            return None
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)

def _phase4_intel_bonus_for_domains(
    domains: List[str],
    enable_intel: bool,
    intel_cfg: Optional[Dict[str, Any]],
) -> tuple[int, Dict[str, Any]]:
    """
    Returns (bonus_points, details_intel_dict). If intel disabled/unavailable,
    returns (0, {"enabled": False}).
    """
    if not enable_intel or not domains:
        return 0, {"enabled": False}

    intel_cache_cls, intel_checker_cls, adjust_from_reputation_fn = _load_phase4_modules()
    if not (intel_cache_cls and intel_checker_cls and adjust_from_reputation_fn):
        return 0, {"enabled": False, "reason": "phase4_modules_missing"}

    cfg = _deep_merge(_default_intel_cfg(), intel_cfg or {})
    if not cfg.get("intel", {}).get("enabled", True):
        return 0, {"enabled": False}

    try:
        cache = intel_cache_cls(cfg["cache"]["path"], cfg["cache"]["max_rows"])
        checker = intel_checker_cls(cfg, cache)

        per_domain = []
        max_bonus = 0
        weights = cfg["intel"].get("weights", {})
        cap = int(weights.get("max_bonus", 35))

        for d in domains:
            result = _run_async(checker.check_domain(d))
            if result is None:
                return 0, {"enabled": True, "skipped": "async_context_busy"}

            agg = result["result"]  # {"domain","ips","providers":[...]}

            bonus = adjust_from_reputation_fn(0, agg, weights, cap)
            max_bonus = max(max_bonus, int(bonus))

            per_domain.append({
                "domain": agg.get("domain", d),
                "source": result.get("source"),
                "providers": [
                    {
                        "name": p.get("name"),
                        "status": p.get("status"),
                        "malicious": p.get("malicious"),
                        "suspicious": p.get("suspicious"),
                    } for p in (agg.get("providers") or [])
                ],
            })

        return min(cap, max_bonus), {"enabled": True, "domains": per_domain}

    except Exception as e:
        return 0, {"enabled": True, "error": str(e), "fail_open": True}

# ----------------------------- Public API ------------------------------------

def detect(
    message: str,
    enable_recon: bool = True,
    recon_timeout: float | None = None,
    *,
    use_ml: bool = True,
    models_dir: str = "models",
    enable_intel: bool = True,
    intel_cfg: Optional[Dict[str, Any]] = None,
) -> DetectionResult:
    """
    Analyze a message for scam indicators.
    Returns DetectionResult with score 0..100, risk label, flags, and details.
    """
    res = DetectionResult(message=message)

    if not message or not message.strip():
        res.flags = []
        res.score = 0
        res.risk = "LOW"
        res.details = {
            "ml_prob": None,
            "intel": {"enabled": False},
            "meta": {"toggles": {"recon": False, "ml": False, "intel": False}},
        }
        res.ml_prob = None
        return res

    domains = extract_domains(message)

    # Phase 1 — text rules
    d_score, d_flags = _domain_flags(domains)
    p_score, p_flags = _password_flags(message)
    ph_score, ph_flags = _phrase_flags(message)

    base_score = min(MAX_SCORE, d_score + p_score + ph_score)
    flags: List[str] = d_flags + p_flags + ph_flags

    # Phase 2 — recon
    recon_penalty, recon_flags = _recon_flags(domains, enable_recon, recon_timeout)
    base_score = min(MAX_SCORE, base_score + recon_penalty)
    flags.extend(recon_flags)

    # Phase 3 — ML (monotonic)
    ml_prob = _ml_prob_0_100(message, models_dir) if use_ml else None
    if ml_prob is not None:
        blended = 0.6 * base_score + 0.4 * ml_prob
        score_after_ml = int(round(_clamp(max(base_score, blended))))
        if ml_prob >= 70:
            flags.append(f"ML model signal (prob≈{ml_prob:.0f}%)")
    else:
        score_after_ml = int(round(_clamp(base_score)))

    # Phase 4 — intel (bounded + monotonic)
    intel_bonus, intel_details = _phase4_intel_bonus_for_domains(domains, enable_intel, intel_cfg)
    if intel_bonus > 0:
        score_after_ml = int(_clamp(score_after_ml + intel_bonus))

    # Finalize
    flags = _dedup(flags)
    res.flags = flags
    res.score = score_after_ml
    res.risk = _risk_label(res.score)

    # Phase 5 — tiny meta block
    meta = {"toggles": {"recon": bool(enable_recon), "ml": bool(use_ml), "intel": bool(enable_intel)}}

    res.details = {
        "ml_prob": None if ml_prob is None else round(ml_prob, 2),
        "intel": intel_details if intel_details else {"enabled": False},
        "meta": meta,
    }
    res.ml_prob = None if ml_prob is None else round(ml_prob, 2)
    return res
