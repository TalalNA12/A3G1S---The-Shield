from __future__ import annotations
from typing import Any, Dict, Optional
import os

import httpx

from .models import IntelResult
from .errors import IntelTimeout, IntelNetwork


class BaseProvider:
    name: str
    async def domain_repute(self, domain: str, client: httpx.AsyncClient, timeout: float) -> IntelResult:
        raise NotImplementedError


class VirusTotalProvider(BaseProvider):
    name = "virustotal"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("VT_API_KEY")

    async def domain_repute(self, domain: str, client: httpx.AsyncClient, timeout: float) -> IntelResult:
        # No API key → mark as err but do not raise; checker will continue (fail-open)
        if not self.api_key:
            return IntelResult(self.name, "err", False, False, {"error": "no_api_key"})

        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": self.api_key}

        try:
            r = await client.get(url, headers=headers, timeout=timeout)
            r.raise_for_status()
            try:
                data: Dict[str, Any] = r.json()
            except ValueError as e:
                # Bad JSON from VT; treat as network error
                raise httpx.HTTPError(f"Invalid JSON from VT: {e}") from e

            attrs = (data.get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious", 0) or 0) > 0
            suspicious = int(stats.get("suspicious", 0) or 0) > 0

            # Keep payload minimal to avoid cache bloat
            raw = {
                "stats": {
                    "malicious": int(stats.get("malicious", 0) or 0),
                    "suspicious": int(stats.get("suspicious", 0) or 0),
                    "undetected": int(stats.get("undetected", 0) or 0),
                },
                "reputation": attrs.get("reputation"),
            }
            return IntelResult(self.name, "ok", malicious, suspicious, raw)

        except httpx.TimeoutException as e:
            # Let checker normalize this into status="err"
            raise IntelTimeout(str(e))
        except httpx.HTTPError as e:
            # Includes non-200s and JSON errors
            raise IntelNetwork(str(e))


class UrlscanProvider(BaseProvider):
    name = "urlscan"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("URLSCAN_API_KEY")

    async def domain_repute(self, domain: str, client: httpx.AsyncClient, timeout: float) -> IntelResult:
        headers = {"API-Key": self.api_key} if self.api_key else {}

        try:
            r = await client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": domain},
                headers=headers,
                timeout=timeout,
            )
            r.raise_for_status()
            try:
                data: Dict[str, Any] = r.json()
            except ValueError as e:
                raise httpx.HTTPError(f"Invalid JSON from urlscan: {e}") from e

            total = int(data.get("total", 0) or 0)
            suspicious = total > 0  # heuristic: seen in scans ≠ malicious, but raises interest
            return IntelResult(self.name, "ok", False, suspicious, {"total": total})

        except httpx.TimeoutException as e:
            raise IntelTimeout(str(e))
        except httpx.HTTPError as e:
            raise IntelNetwork(str(e))
