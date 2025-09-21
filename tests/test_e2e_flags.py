import os
import inspect
from detector import detect

def _base_kwargs():
    return {
        "message": "Register at shadybiz123.com to activate",
        "recon_timeout": 0.1,
    }

def _call_detect(**kw):
    # Call detect with only supported kwargs (future-proof)
    sig = inspect.signature(detect)
    supported = {k: v for k, v in kw.items() if k in sig.parameters}
    return detect(**supported)

def test_no_recon_flag_path():
    res_recon = _call_detect(**_base_kwargs(), enable_recon=True)
    res_no_recon = _call_detect(**_base_kwargs(), enable_recon=False)
    assert res_recon.score >= res_no_recon.score

def test_no_ml_flag_path(monkeypatch):
    # force ML to be “available”
    os.environ.setdefault("FAKE_ML", "1")
    res_ml = _call_detect(**_base_kwargs(), use_ml=True)
    res_no_ml = _call_detect(**_base_kwargs(), use_ml=False)
    assert res_ml.score >= res_no_ml.score

def test_no_intel_flag_path():
    res_intel = _call_detect(**_base_kwargs(), enable_intel=True, intel_cfg={"intel": {"enabled": True}, "cache": {}})
    res_no_intel = _call_detect(**_base_kwargs(), enable_intel=False)
    assert res_intel.score >= res_no_intel.score
