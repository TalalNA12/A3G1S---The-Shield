import os, sys, importlib
from pathlib import Path
from contextlib import contextmanager   # <-- add this

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import detector as det_mod

@contextmanager                              # <-- add this decorator
def _reload_with_stubs(base_score: int, ml_prob: float | None):
    """
    Monkeypatch internal helpers so:
      - domain/password/phrase scores sum to base_score
      - _ml_prob_0_100 returns ml_prob
    """
    # snapshot originals
    orig_domain = det_mod._domain_flags
    orig_pass   = det_mod._password_flags
    orig_phrase = det_mod._phrase_flags
    orig_ml     = det_mod._ml_prob_0_100

    # stubs
    def _domain_flags(_): return (base_score, [])
    def _password_flags(_): return (0, [])
    def _phrase_flags(_): return (0, [])
    def _ml_prob_0_100(_, __): return ml_prob

    det_mod._domain_flags = _domain_flags
    det_mod._password_flags = _password_flags
    det_mod._phrase_flags = _phrase_flags
    det_mod._ml_prob_0_100 = _ml_prob_0_100
    try:
        yield det_mod
    finally:
        # restore
        det_mod._domain_flags = orig_domain
        det_mod._password_flags = orig_pass
        det_mod._phrase_flags = orig_phrase
        det_mod._ml_prob_0_100 = orig_ml



def test_ml_never_downranks(tmp_path):
    # base 90, ml 50 → monotonic should keep 90 (not drop to blended 74)
    with _reload_with_stubs(base_score=90, ml_prob=50.0) as dm:
        res = dm.detect("dummy", enable_recon=False, use_ml=True, models_dir=str(tmp_path))
        assert res.score == 90, f"Expected monotonic hold at base, got {res.score}"

def test_ml_can_bump(tmp_path):
    # base 60, ml 90 → blended = 0.6*60 + 0.4*90 = 72; monotonic keeps 72 (>60)
    with _reload_with_stubs(base_score=60, ml_prob=90.0) as dm:
        res = dm.detect("dummy", enable_recon=False, use_ml=True, models_dir=str(tmp_path))
        assert res.score == 72, f"Expected bump to 72, got {res.score}"
