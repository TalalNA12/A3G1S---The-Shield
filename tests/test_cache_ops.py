import os
import tempfile
from intel.cache import inspect_cache, clear_cache, IntelCache

def test_inspect_and_clear_cache_roundtrip():
    tmpdb = os.path.join(tempfile.gettempdir(), "a3g1s_phase5_test.sqlite3")
    cache = IntelCache(tmpdb, max_rows=10)
    cache.set("k", {"x": 1}, "ok", 60)

    summary = inspect_cache(tmpdb, ttl_seconds=60)
    assert summary["entries"] >= 1
    assert "by_state" in summary

    out = clear_cache(tmpdb, older_than_ts=None)
    assert out["rows_deleted"] >= 1
    assert out["remaining"] >= 0
