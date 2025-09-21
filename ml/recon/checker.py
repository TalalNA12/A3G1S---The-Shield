from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx

from intel.cache import IntelCache
from intel.providers import VirusTotalProvider, UrlscanProvider
from .dns_async import resolve_a

# ----------------------------- constants ---------------------------------

DEFAULT_UA = "A3G1S-Intel/1.0 (+github.com/your-org/a3g1s)"
HDR_USER_AGENT = "user-agent"

# Provider names (avoid stringly-typed typos)
PROV_VT = "virustotal"
PROV_URLSCAN = "urlscan"


# ----------------------------- IntelChecker ---------------------------------

class IntelChecker:
    """
    Aggregates domain reputation from multiple providers with:
      - disk caching (SQLite)
      - per-provider timeout & simple retry with backoff
      - fail-open policy (never blocks pipeline on intel failures)
      - Phase 5: lightweight operator meta (timings/attempts/cache_hit/skip reasons)
    """

    def __init__(self, cfg: dict, cache: IntelCache):
        self.cfg = cfg or {}
        self.cache = cache

        intel_cfg = self.cfg.get("intel", {}) or {}
        providers = intel_cfg.get("providers", []) or []
        self.per_timeout = float(intel_cfg.get("per_provider_timeout_seconds", 2.5))
        self.retries = int(intel_cfg.get("retries", 1))
        self.backoff_ms = int(intel_cfg.get("backoff_ms", 250))
        self.fail_open = bool(intel_cfg.get("fail_open", True))

        self._providers, self._skipped = self._build_providers(providers)

    # ---------------------- public API ----------------------

    async def check_domain(self, domain: str) -> Dict[str, Any]:
        """
        Returns:
            {
              "source": "cache" | "live",
              "result": {
                  "domain": str,
                  "ips": [str],
                  "providers": [
                      {"name": str, "status": "ok"|"err", "malicious": bool, "suspicious": bool, "raw": {...}},
                      ...
                  ],
                  # (phase 5) optional:
                  "meta": {"elapsed_ms": int, "per_provider_elapsed_ms": {...}, "attempts": {...}, "skipped_providers": [...]}
              }
            }
        """
        ckey = f"agg:domain:{domain}"
        cached = self.cache.get(ckey)
        if cached:
            out = {"source": "cache", "result": dict(cached.value)}
            out["result"].setdefault("meta", {})
            out["result"]["meta"]["cache_hit"] = True
            return out

        # Lightweight DNS warm-up (non-blocking signal; ok if empty)
        ips = await resolve_a(domain, timeout=1.0)

        # Short-circuit when there are no usable providers
        if not self._providers:
            agg = {"domain": domain, "ips": ips, "providers": [], "meta": {"skipped_providers": self._skipped}}
            # store a short-lived "err" so we don't thrash
            ttl_def = int(self.cfg.get("cache", {}).get("ttl_seconds", 86400))
            self.cache.set(ckey, agg, "err", min(900, ttl_def))
            return {"source": "live", "result": agg}

        headers = {HDR_USER_AGENT: DEFAULT_UA}
        t0 = time.perf_counter()
        async with httpx.AsyncClient(follow_redirects=True, headers=headers) as client:
            tasks = [
                self._call_provider_with_retries(p, domain, client)
                for p in self._providers
            ]
            # Do not raise errors here; gather exceptions and normalize below
            results = await asyncio.gather(*tasks, return_exceptions=True)

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        norm, per_attempts, per_elapsed = self._normalize_results(results)

        agg = {
            "domain": domain,
            "ips": ips,
            "providers": norm,
            "meta": {
                "elapsed_ms": elapsed_ms,
                "per_provider_elapsed_ms": per_elapsed,
                "attempts": per_attempts,
                "skipped_providers": self._skipped,
            },
        }

        ok = any(p["status"] == "ok" for p in norm)
        ttl_def = int(self.cfg.get("cache", {}).get("ttl_seconds", 86400))
        ttl = ttl_def if ok else min(900, ttl_def)
        self.cache.set(ckey, agg, "ok" if ok else "err", ttl)
        return {"source": "live", "result": agg}

    # ---------------------- internals ----------------------

    def _build_providers(self, names: List[str]) -> Tuple[List[Any], List[Dict[str, str]]]:
        """
        Return (providers, skipped_info). We skip providers with missing API keys
        and surface the reason for operators.
        """
        provs: List[Any] = []
        skipped: List[Dict[str, str]] = []
        for name in names:
            if name == PROV_VT:
                key = os.getenv("VT_API_KEY")
                if key:
                    provs.append(VirusTotalProvider(key))
                else:
                    skipped.append({"name": PROV_VT, "reason": "missing_api_key"})
            elif name == PROV_URLSCAN:
                key = os.getenv("URLSCAN_API_KEY")
                if key:
                    provs.append(UrlscanProvider(key))
                else:
                    skipped.append({"name": PROV_URLSCAN, "reason": "missing_api_key"})
            else:
                skipped.append({"name": str(name), "reason": "unknown_provider"})
        return provs, skipped

    async def _call_provider_with_retries(
        self,
        provider: Any,
        domain: str,
        client: httpx.AsyncClient,
    ) -> Any:
        """
        Calls provider.domain_repute with simple retry/backoff.
        Enforces timeout via asyncio.wait_for *and* passes timeout to the provider
        for its own internal usage. On persistent failure returns the Exception
        (normalized later).
        """
        attempt = 0
        last_exc: Optional[BaseException] = None

        while attempt <= max(0, self.retries):
            try:
                t0 = time.perf_counter()
                # Pass timeout to provider (API compatibility) and wrap with wait_for for hard cap.
                res = await asyncio.wait_for(
                    provider.domain_repute(domain, client, self.per_timeout),
                    timeout=self.per_timeout,
                )
                setattr(res, "_elapsed_ms", int((time.perf_counter() - t0) * 1000))
                setattr(res, "_attempts", attempt + 1)
                return res
            except Exception as e:
                last_exc = e
                attempt += 1
                if attempt > self.retries:
                    break
                await asyncio.sleep(self.backoff_ms / 1000.0)

        # If we reach here, all attempts failed (normalized later)
        return last_exc

    def _normalize_results(self, results: List[Any]) -> Tuple[List[Dict[str, Any]], Dict[str, int], Dict[str, int]]:
        """
        Convert provider responses/exceptions to a uniform dict list and
        collect attempts/elapsed per provider for meta.
        """
        norm: List[Dict[str, Any]] = []
        per_attempts: Dict[str, int] = {}
        per_elapsed: Dict[str, int] = {}

        for r in results:
            # Successful provider return (IntelResult from providers.py)
            if hasattr(r, "__dict__") and getattr(r, "provider", None):
                name = r.provider
                norm.append(
                    {
                        "name": name,
                        "status": r.status,
                        "malicious": bool(getattr(r, "malicious", False)),
                        "suspicious": bool(getattr(r, "suspicious", False)),
                        "raw": getattr(r, "raw", {}),
                    }
                )
                per_attempts[name] = int(getattr(r, "_attempts", 1))
                per_elapsed[name] = int(getattr(r, "_elapsed_ms", 0))
            else:
                # Exception or unknown value — label using class name
                name = getattr(getattr(r, "__class__", None), "__name__", "unknown")
                norm.append({
                    "name": name,
                    "status": "err",
                    "malicious": False,
                    "suspicious": False,
                    "raw": {"e": str(r)},
                })
                per_attempts[name] = per_attempts.get(name, 0) + 1
                per_elapsed[name] = per_elapsed.get(name, 0)  # unknown timing

        return norm, per_attempts, per_elapsed
