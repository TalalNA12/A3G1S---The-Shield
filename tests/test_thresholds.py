import types
import detector as det_mod

def test_threshold_meta_present():
    # Ensure detector details include meta.toggles even without CLI
    res = det_mod.detect("hello", enable_recon=False, use_ml=False, enable_intel=False)
    assert isinstance(res.details, dict)
    meta = res.details.get("meta", {})
    assert "toggles" in meta
    assert set(meta["toggles"].keys()) >= {"recon", "ml", "intel"}
