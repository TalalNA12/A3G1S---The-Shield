from dataclasses import dataclass
from typing import Any, Dict

@dataclass
class IntelResult:
    provider: str
    status: str            # "ok" | "err"
    malicious: bool
    suspicious: bool
    raw: Dict[str, Any]
