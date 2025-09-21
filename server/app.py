# server/app.py
from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List, Deque
from urllib.parse import urlparse
from collections import deque, Counter
from datetime import datetime, timezone
import os
import sys
import traceback
import uvicorn

# Phase 1–5 detector
import detector  # returns dict or a custom object (e.g., DetectionResult)

A3G1S_API_TOKEN = os.getenv("A3G1S_API_TOKEN", "").strip()  # optional
DEV_MODE = os.getenv("A3G1S_DEV", "1") == "1"

app = FastAPI(title="A3G1S Service", version="0.6.3")

# ----- Telemetry state -----
app.state.total_scans: int = 0
app.state.by_risk: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
app.state.last_scans: Deque[Dict[str, Any]] = deque(maxlen=50)  # Phase 6.2
app.state.domain_counter: Counter = Counter()

# ----- CORS (tight in prod, relaxed in dev) -----
origins = ["chrome-extension://*"]
if DEV_MODE:
    origins += [
        "http://127.0.0.1:8787",
        "http://localhost:8787",
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----- Models -----
class DetectRequest(BaseModel):
    text: str = Field(..., min_length=1)
    enable_recon: Optional[bool] = None
    enable_ml: Optional[bool] = None
    enable_intel: Optional[bool] = None
    overrides: Optional[Dict[str, Any]] = None

class DetectResponse(BaseModel):
    message: str
    flags: List[str]
    score: int
    risk: str
    details: Dict[str, Any]

# ----- Utils -----
def _normalize_result(res: Any) -> Dict[str, Any]:
    """Return a plain dict regardless of the detector's return type."""
    if isinstance(res, dict):
        return res
    for meth in ("to_dict", "dict", "model_dump"):
        fn = getattr(res, meth, None)
        if callable(fn):
            out = fn()
            if isinstance(out, dict):
                return out
    return {
        "message": getattr(res, "message", ""),
        "flags":   list(getattr(res, "flags", []) or []),
        "score":   int(getattr(res, "score", 0) or 0),
        "risk":    str(getattr(res, "risk", "LOW") or "LOW"),
        "details": getattr(res, "details", {}) or {},
    }

def _extract_text(raw_text: str) -> str:
    """Trim and, if URL-like, return hostname for domain checks."""
    text = (raw_text or "").strip()
    if not text:
        return text
    try:
        parsed = urlparse(text)
        if parsed.scheme and (parsed.netloc or parsed.hostname):
            return parsed.hostname or parsed.netloc
    except Exception:
        pass
    return text

def _update_telemetry(app_obj: FastAPI, result: Dict[str, Any], *, client: str, domain: str):
    app_obj.state.total_scans += 1
    risk = (result.get("risk") or "").upper()
    if risk in app_obj.state.by_risk:
        app_obj.state.by_risk[risk] += 1
    if domain:
        app_obj.state.domain_counter[domain] += 1
    app_obj.state.last_scans.append({
        "time": datetime.now(timezone.utc).isoformat(),
        "risk": risk,
        "score": result.get("score"),
        "message": (result.get("message") or "")[:80],  # preview
        "domain": domain,
        "client": client or "unknown",
    })

# ----- Routes -----
@app.get("/health")
def health():
    return {"ok": True, "version": app.version if hasattr(app, "version") else "0.6.3"}

@app.get("/metrics")
def metrics():
    return {
        "total": app.state.total_scans,
        "by_risk": app.state.by_risk,
        "top_domains": app.state.domain_counter.most_common(5),
        "last_scans": list(app.state.last_scans),
        "version": "0.6.3",
    }

@app.post("/detect", response_model=DetectResponse)
def detect(
    req: DetectRequest,
    request: Request,
    x_a3g1s_key: Optional[str] = Header(None, alias="X-A3G1S-Key"),
    x_a3g1s_client: Optional[str] = Header(None, alias="X-A3G1S-Client"),
):
    # Token auth (optional)
    if A3G1S_API_TOKEN and x_a3g1s_key != A3G1S_API_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid or missing API token")

    try:
        text = _extract_text(req.text)
        if not text:
            raise HTTPException(status_code=400, detail="Empty text")

        raw = detector.detect(text)          # your Phase 1–5 engine
        result = _normalize_result(raw)      # ensure plain dict

        # pull 1st domain from intel if present (for metrics)
        domain = ""
        intel = result.get("details", {}).get("intel", {})
        if isinstance(intel, dict):
            domains = intel.get("domains") or []
            if domains and isinstance(domains, list):
                domain = (domains[0] or {}).get("domain", "") or ""

        _update_telemetry(app, result, client=x_a3g1s_client or "unknown", domain=domain)
        return result

    except HTTPException:
        raise
    except Exception as e:
        print("Detector error:", e, file=sys.stderr)
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))

# ----- Entrypoint -----
if __name__ == "__main__":
    uvicorn.run("server.app:app", host="127.0.0.1", port=8787, reload=True)
