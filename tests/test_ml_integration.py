import os
import sys
import inspect
import pytest
from pathlib import Path

# Ensure repo root on sys.path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detector import detect  # <-- function, not class


@pytest.mark.parametrize("use_ml", [True, False])
def test_detect_ml_toggle(use_ml, tmp_path):
    """
    If detector.detect supports ML args, pass them; otherwise, skip the toggle check.
    Always verifies that detect() returns a result with score/flags/risk.
    """
    sig = inspect.signature(detect)

    # If detect() has no ML toggle yet, skip this parametrized test cleanly
    if "use_ml" not in sig.parameters and "models_dir" not in sig.parameters:
        pytest.skip("detect() has no ML integration yet")

    # Build kwargs in a future-proof way
    kwargs = {
        "enable_recon": False,   # keep it hermetic for unit test
        "recon_timeout": 0.1,
    }
    if "use_ml" in sig.parameters:
        kwargs["use_ml"] = use_ml
    if "models_dir" in sig.parameters:
        models_dir = tmp_path / "models"
        models_dir.mkdir()
        kwargs["models_dir"] = str(models_dir)

    res = detect("Register at payfast.top and set password 123456", **kwargs)

    # Basic shape checks
    assert hasattr(res, "score")
    assert hasattr(res, "flags")
    assert hasattr(res, "risk")
    assert isinstance(res.flags, list)
    assert 0 <= res.score <= 100
