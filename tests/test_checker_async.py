import os
import asyncio
import tempfile
import shutil
import gc
import pytest
import httpx

# Skip gracefully if respx isn't installed
respx = pytest.importorskip(
    "respx", reason="respx not installed; skipping network-mock test"
)

from intel.cache import IntelCache
from ml.recon.checker import IntelChecker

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
        "max_rows": 1000,
    },
}

def test_checker_aggregates_and_caches():
    # Ensure providers don't short-circuit due to missing keys
    os.environ.setdefault("VT_API_KEY", "test_vt_key")
    os.environ.setdefault("URLSCAN_API_KEY", "test_us_key")

    with respx.mock:
        vt_route = respx.get(
            "https://www.virustotal.com/api/v3/domains/example.com"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 1,
                                "undetected": 45,
                            },
                            "reputation": 0,
                        }
                    }
                },
            )
        )
        us_route = respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(200, json={"total": 3})
        )

        # Use mkdtemp so we control cleanup; Windows can hold sqlite files briefly
        tmpdir = tempfile.mkdtemp(prefix="a3g1s_cache_")
        path = os.path.join(tmpdir, "intel.sqlite3")
        try:
            cache = IntelCache(path, max_rows=100)
            checker = IntelChecker(CFG, cache)

            async def _run():
                start_calls = len(respx.calls)

                # first call hits network
                out1 = await checker.check_domain("example.com")
                assert out1["source"] == "live"
                providers = out1["result"]["providers"]
                assert any(p["status"] == "ok" for p in providers)

                calls_after_live = len(respx.calls)
                assert vt_route.called
                assert us_route.called
                assert calls_after_live >= start_calls + 2

                # second call should hit cache (no new HTTP calls)
                out2 = await checker.check_domain("example.com")
                assert out2["source"] == "cache"
                assert len(respx.calls) == calls_after_live

            asyncio.run(_run())
        finally:
            # Encourage GC to release any lingering handles
            del checker, cache
            gc.collect()

            # Best-effort cleanup (Windows may still briefly lock the file)
            try:
                if os.path.exists(path):
                    try:
                        os.remove(path)
                    except PermissionError:
                        pass  # leave file; remove directory anyway
                shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception:
                # Never fail the test on cleanup
                pass
