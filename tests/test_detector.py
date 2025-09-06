# tests/test_detector.py
# Pytest tests that stub the 'checker' module so no network or path issues.

import sys
import types
import importlib
from typing import List, Optional


def _install_checker_stub(monkeypatch, trust_score: int = 50, extra_flags: Optional[List[str]] = None):
    """
    Create a fake 'checker' module with DomainChecker + ReconConfig and
    inject it into sys.modules, then reload 'detector' to use the stub.
    """
    mod = types.ModuleType("checker")

    class StubChecker:
        def __init__(self, *_args, **_kwargs):
            # Intentionally minimal; placeholder avoids "empty method" warnings.
            self._placeholder = None

        def check(self, domain: str):
            return {
                "domain": domain,
                "flags": list(extra_flags) if extra_flags is not None else ["Suspicious TLD: .xyz"],
                "trust_score": trust_score,
                "raw": {},
            }

    class StubReconConfig:
        # detector imports ReconConfig(timeout_seconds=...), so accept **kwargs
        def __init__(self, **kwargs):
            # Store for potential assertions later if desired
            self.kwargs = kwargs

    mod.DomainChecker = StubChecker
    mod.ReconConfig = StubReconConfig

    monkeypatch.setitem(sys.modules, "checker", mod)

    # Reload detector so its "from checker import ..." binds to our stub.
    det = importlib.import_module("detector")
    det = importlib.reload(det)
    return det


def test_recon_changes_score(monkeypatch):
    det = _install_checker_stub(monkeypatch, trust_score=50)  # adds 50 penalty
    msg = "Register now at shadyabc.xyz for a quick job"

    with_recon = det.detect(msg, enable_recon=True, recon_timeout=0.5)
    without_recon = det.detect(msg, enable_recon=False)

    assert with_recon.score >= without_recon.score
    assert any("Suspicious domain" in f for f in with_recon.flags)
    assert any("Suspicious TLD" in f for f in with_recon.flags)


def test_weak_password_flag(monkeypatch):
    det = _install_checker_stub(monkeypatch, trust_score=100, extra_flags=[])  # no recon penalty
    msg = "Please set password 123456 to log in"

    res = det.detect(msg, enable_recon=True)
    assert any("Weak password pattern" in f for f in res.flags)
    assert res.score >= 25


def test_low_risk_legit(monkeypatch):
    det = _install_checker_stub(monkeypatch, trust_score=100, extra_flags=[])  # no recon penalty
    msg = "Please email careers@google.com about the role."

    res = det.detect(msg, enable_recon=True)
    assert res.score < 40
    assert res.risk in ("LOW", "MEDIUM")
