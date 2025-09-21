from __future__ import annotations
from typing import Any, Dict

def adjust_from_reputation(
    base: int,
    agg: Dict[str, Any],
    weights: Dict[str, int] | None = None,
    cap: int = 35,
) -> int:
    """
    Compute a bounded, non-negative adjustment from intel aggregation.

    Inputs
    ------
    base : current score before intel
    agg  : {"domain": str, "ips": [str], "providers": [{name,status,malicious,suspicious,raw}, ...]}
    weights : {
        "malicious_hit": int,   # add if any provider flags malicious
        "suspicious_hit": int,  # add if any provider flags suspicious
        "new_domain_bonus": int,# add if appears new/low-signal across providers
    }
    cap : max bonus from intel (prevents overshoot)

    Returns
    -------
    base + bonus, where 0 <= bonus <= cap

    Notes
    -----
    * This function NEVER subtracts from the score (monotonic).
    * "new_domain_bonus" is added when no provider returns ok/malicious/suspicious,
      or when there are zero IPs; this nudges throwaway/new domains upward.
    """
    weights = weights or {}
    w_mal = int(weights.get("malicious_hit", 25))
    w_sus = int(weights.get("suspicious_hit", 10))
    w_new = int(weights.get("new_domain_bonus", 8))

    providers = list(agg.get("providers") or [])
    any_ok = any(p.get("status") == "ok" for p in providers)
    any_mal = any(bool(p.get("malicious")) for p in providers if p.get("status") == "ok")
    any_sus = any(bool(p.get("suspicious")) for p in providers if p.get("status") == "ok")

    bonus = 0
    if any_mal:
        bonus += w_mal
    if any_sus:
        bonus += w_sus

    ips = list(agg.get("ips") or [])
    # "new/low-signal" heuristic: nothing ok OR no IPs resolved
    if (not any_ok) or (len(ips) == 0):
        bonus += w_new

    # Bound the total intel bonus
    bonus = max(0, min(int(bonus), int(cap)))
    return int(base) + bonus
