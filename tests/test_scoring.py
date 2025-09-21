from ml.recon.scoring import adjust_from_reputation

def _agg(providers, ips=None):
    return {"domain": "x.test", "ips": ips if ips is not None else ["1.2.3.4"], "providers": providers}

def test_bonus_caps_and_combines():
    agg = _agg(
        providers=[
            {"name": "virustotal", "status": "ok", "malicious": True, "suspicious": False, "raw": {}},
            {"name": "urlscan",   "status": "ok", "malicious": False, "suspicious": True,  "raw": {}},
        ]
    )
    out = adjust_from_reputation(50, agg, {"malicious_hit": 25, "suspicious_hit": 10, "new_domain_bonus": 8, "max_bonus": 35}, cap=35)
    # 50 + 25 + 10 = 85 (<= cap 35 applies to bonus, not final score delta stacking beyond 35)
    assert out == 85

def test_new_domain_bonus_when_no_ok():
    agg = _agg(
        providers=[
            {"name": "vt", "status": "err", "malicious": False, "suspicious": False, "raw": {}},
        ]
    )
    out = adjust_from_reputation(10, agg, {"malicious_hit": 25, "suspicious_hit": 10, "new_domain_bonus": 8}, cap=35)
    # Only new-domain bonus should fire
    assert out == 18

def test_new_domain_bonus_when_no_ips():
    agg = {"domain": "x.test", "ips": [], "providers": [
        {"name": "urlscan", "status": "ok", "malicious": False, "suspicious": False, "raw": {}}
    ]}
    out = adjust_from_reputation(0, agg, {"malicious_hit": 25, "suspicious_hit": 10, "new_domain_bonus": 8}, cap=35)
    assert out == 8

def test_cap_is_respected():
    agg = _agg(
        providers=[
            {"name": "a", "status": "ok", "malicious": True, "suspicious": True, "raw": {}},
            {"name": "b", "status": "ok", "malicious": True, "suspicious": True, "raw": {}},
        ]
    )
    out = adjust_from_reputation(0, agg, {"malicious_hit": 30, "suspicious_hit": 20, "new_domain_bonus": 10}, cap=35)
    # Uncapped would be 60; capped to 35
    assert out == 35
