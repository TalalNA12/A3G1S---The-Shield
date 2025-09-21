from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Optional, Dict, Any

__all__ = ["CacheEntry", "IntelCache", "inspect_cache", "clear_cache"]

# ------------------------- constants -------------------------
SQL_COUNT_ROWS = "SELECT COUNT(*) FROM intel_cache"


@dataclass
class CacheEntry:
    value: dict
    status: str
    created_at: int
    ttl_seconds: int
    hits: int


# ------------------------- shared connection helpers -------------------------

def _open_conn(db_path: str) -> sqlite3.Connection:
    """
    Short-lived connection with Windows-friendly PRAGMAs.
    isolation_level=None → autocommit per statement.
    """
    # Ensure parent dir exists (safe if path contains directories)
    d = os.path.dirname(db_path)
    if d:
        os.makedirs(d, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=1.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA busy_timeout=1000")
    return conn


def _init_db_if_needed(db_path: str) -> None:
    with _open_conn(db_path) as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS intel_cache (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                ttl_seconds INTEGER NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0
            )"""
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_intel_cache_created ON intel_cache(created_at)")


# ------------------------------- main cache API ------------------------------

class IntelCache:
    """
    SQLite-backed cache with Windows-friendly PRAGMAs and short-lived connections.
    Each call opens/closes its own connection to avoid file-lock issues on Windows.
    """

    def __init__(self, path: str, max_rows: int = 50_000):
        self.path = path
        self.max_rows = max_rows
        _init_db_if_needed(self.path)

    # ---- public API ----

    def get(self, key: str) -> Optional[CacheEntry]:
        now = int(time.time())
        with _open_conn(self.path) as c:
            row = c.execute(
                "SELECT value_json,status,created_at,ttl_seconds,hits FROM intel_cache WHERE key=?",
                (key,),
            ).fetchone()
            if not row:
                return None
            value_json, status, created, ttl, hits = row
            # inclusive expiry (1s TTL expires on next tick)
            if created + ttl <= now:
                c.execute("DELETE FROM intel_cache WHERE key=?", (key,))
                return None
            # bump hits
            c.execute("UPDATE intel_cache SET hits=hits+1 WHERE key=?", (key,))
            return CacheEntry(json.loads(value_json), status, created, ttl, hits + 1)

    def set(self, key: str, value: dict, status: str, ttl_seconds: int) -> None:
        now = int(time.time())
        with _open_conn(self.path) as c:
            c.execute(
                """INSERT INTO intel_cache(key,value_json,status,created_at,ttl_seconds,hits)
                   VALUES(?,?,?,?,?,0)
                   ON CONFLICT(key) DO UPDATE SET
                     value_json=excluded.value_json,
                     status=excluded.status,
                     created_at=excluded.created_at,
                     ttl_seconds=excluded.ttl_seconds
                """,
                (key, json.dumps(value), status, now, ttl_seconds),
            )
            self._prune_if_needed(c)

    # ---- maintenance ----

    def _prune_if_needed(self, c: sqlite3.Connection) -> None:
        count = c.execute(SQL_COUNT_ROWS).fetchone()[0]
        if count <= self.max_rows:
            return
        # drop coldest rows first (least hits, then oldest)
        to_delete = count - self.max_rows
        c.execute(
            """DELETE FROM intel_cache WHERE key IN (
                   SELECT key FROM intel_cache
                   ORDER BY hits ASC, created_at ASC
                   LIMIT ?
               )""",
            (to_delete,),
        )


# --------------------------- Phase-5 operator helpers ------------------------

def inspect_cache(db_path: str, ttl_seconds: int | None = None) -> Dict[str, Any]:
    """
    Return a compact summary for operator tooling / CLI:
      {
        "db_path": "...",
        "entries": 412,
        "by_state": {"ok": 380, "err": 32},
        "ttl_seconds": 86400,
        "oldest": "2025-09-01 11:22:10",
        "newest": "2025-09-10 16:47:55",
        "hit_ratio_24h": 62.4
      }
    Notes:
    - hit_ratio_24h is an approximation: share of rows created within 24h that have hits>0.
    """
    _init_db_if_needed(db_path)
    now = int(time.time())
    day_ago = now - 24 * 3600

    with _open_conn(db_path) as c:
        total = c.execute(SQL_COUNT_ROWS).fetchone()[0]

        # by_state derives from the free-form `status` column (e.g., "ok", "err")
        by_state: Dict[str, int] = {}
        for status, cnt in c.execute("SELECT status, COUNT(*) FROM intel_cache GROUP BY status"):
            by_state[status] = int(cnt)

        # oldest/newest (format as UTC-ish wall time; operator-friendly)
        row_old = c.execute("SELECT MIN(created_at) FROM intel_cache").fetchone()
        row_new = c.execute("SELECT MAX(created_at) FROM intel_cache").fetchone()
        oldest_ts = int(row_old[0]) if row_old and row_old[0] is not None else None
        newest_ts = int(row_new[0]) if row_new and row_new[0] is not None else None

        def _fmt(ts: Optional[int]) -> str:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) if ts else "—"

        # Approximate “hit ratio in last 24h”: rows created within 24h that have hits>0
        recent_row = c.execute(
            "SELECT COUNT(*) FROM intel_cache WHERE created_at >= ?", (day_ago,)
        ).fetchone()[0]
        recent_hits = c.execute(
            "SELECT COUNT(*) FROM intel_cache WHERE created_at >= ? AND hits > 0",
            (day_ago,),
        ).fetchone()[0]
        hit_ratio_24h = round((recent_hits / recent_row) * 100.0, 1) if recent_row else 0.0

    return {
        "db_path": db_path,
        "entries": int(total),
        "by_state": by_state,
        "ttl_seconds": int(ttl_seconds) if ttl_seconds is not None else None,
        "oldest": _fmt(oldest_ts),
        "newest": _fmt(newest_ts),
        "hit_ratio_24h": hit_ratio_24h,
    }


def clear_cache(db_path: str, older_than_ts: float | None = None) -> Dict[str, Any]:
    """
    Delete rows from the cache. If `older_than_ts` is provided, only purge rows with
    created_at < older_than_ts. Returns {"rows_deleted": N, "remaining": M}.
    """
    _init_db_if_needed(db_path)
    with _open_conn(db_path) as c:
        if older_than_ts is None:
            # full purge
            deleted = c.execute("DELETE FROM intel_cache").rowcount
        else:
            deleted = c.execute(
                "DELETE FROM intel_cache WHERE created_at < ?",
                (int(older_than_ts),),
            ).rowcount

        remaining = c.execute(SQL_COUNT_ROWS).fetchone()[0]

    return {"rows_deleted": int(deleted), "remaining": int(remaining)}
