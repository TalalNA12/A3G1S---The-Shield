import time, tempfile, os
from intel.cache import IntelCache

def test_cache_set_get_and_expire():
    path = os.path.join(tempfile.gettempdir(), "intel_test.sqlite3")
    cache = IntelCache(path, max_rows=10)
    cache.set("k1", {"a":1}, "ok", 1)
    assert cache.get("k1").value["a"] == 1
    time.sleep(1.2)
    assert cache.get("k1") is None
