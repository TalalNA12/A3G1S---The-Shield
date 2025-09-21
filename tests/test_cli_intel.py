import os
import asyncio
import json
import io
import sys
import pytest
import httpx

respx = pytest.importorskip("respx", reason="respx not installed; skipping CLI intel test")

from detector import detect  # we’ll call detector directly to avoid subprocess noise

CFG = {
    "intel": {
        "enabled": True,
        "providers": ["virustotal", "urlscan"],
        "per_provider_timeout_seconds": 0.5,
        "retries": 0,
        "backoff_ms": 10,
        "fail_open": True,
    },
    "cache": {
        "ttl_seconds": 60,
        "max_rows": 500,
        # NOTE: detector path-based cache is internal to intel cache class; we don't override here
    },
}

@pytest.mark.parametrize("text", ["Register at example.com to activate"])
def test_detect_emits_intel_details(text):
    # Ensure providers actually fire
    os.environ.setdefault("VT_API_KEY", "test_vt_key")
    os.environ.setdefault("URLSCAN_API_KEY", "test_us_key")

    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
            return_value=httpx.Response(200, json={
                "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 1, "undetected": 45}, "reputation": 0}}
            })
        )
        respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(200, json={"total": 2})
        )

        # Call detector directly (same code path CLI uses)
        r = detect(
            text,
            enable_recon=False,  # avoid DNS/WHOIS in unit test
            use_ml=False,        # keep test deterministic
            enable_intel=True,
            intel_cfg=CFG,
        )
        assert isinstance(r.details, dict)
        intel = r.details.get("intel")
        assert intel and intel.get("enabled") is True
        # Ensure provider summaries exist
        domains = intel.get("domains") or []
        assert any(d.get("domain") == "example.com" for d in domains)
