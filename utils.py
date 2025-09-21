from __future__ import annotations
import re
import os
from typing import List, Optional, Dict, Any

# Matches domain-like tokens (labels up to 63 chars, final TLD 2..63)
DOMAIN_RE = re.compile(
    r"\b((?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63})\b"
)

WEAK_PASSWORDS = {
    # common weak credentials (keep "password" for explicit self-assignments)
    "123456", "12345678", "123456789", "password", "qwerty", "111111",
    "123123", "abc123", "12345", "000000", "iloveyou", "admin", "welcome",
}

# capture a credential value following a keyword like password/pwd/passcode/pin
_PWD_VALUE_RE = re.compile(
    r"\b(?:password|pwd|passcode|pin)\b\s*[:=]?\s*([^\s,;:.]{1,32})",
    flags=re.IGNORECASE,
)


def normalize(text: str) -> str:
    """Lowercase + collapse spaces for simpler matching."""
    return re.sub(r"\s+", " ", text.strip().lower())


def extract_domains(text: str) -> List[str]:
    """
    Return all domain-like tokens from text.
    Uses capture group 1 (the domain) from DOMAIN_RE.
    """
    if not text:
        return []
    # Use group(1) to avoid trailing punctuation and keep canonical case-lowered
    return sorted({m.group(1).lower() for m in DOMAIN_RE.finditer(text)})


def _looks_numeric_weak(s: str) -> bool:
    """Heuristics for very weak numeric passwords."""
    # 6+ identical digits, e.g., 111111, 0000000
    if re.fullmatch(r"(\d)\1{5,}", s):
        return True
    # simple ascending sequences
    if s in ("123456", "1234567", "12345678", "123456789", "012345", "0123456"):
        return True
    return False


def contains_weak_password(text: str) -> Optional[str]:
    """
    Return a weak password value found in text (prefer captured values), or None.

    Priority:
    1) Explicit assignments (password/pwd/passcode/pin) -> value judged
    2) Standalone weak tokens (except bare 'password' unless self-assigned)
    3) Generic repeated digits anywhere (e.g., 'code 777777')
    """
    low = text.lower()

    # 1) Prefer explicit "password <value>" forms and judge the value.
    for m in _PWD_VALUE_RE.finditer(text):
        candidate = m.group(1)
        cand_low = candidate.lower()
        if cand_low in WEAK_PASSWORDS or _looks_numeric_weak(candidate):
            return candidate  # return the actual weak value (e.g., "123456")

    # 2) Fallback to standalone weak tokens (avoid bare 'password' unless self-assigned).
    for pwd in sorted(WEAK_PASSWORDS, key=len, reverse=True):
        if pwd == "password":
            # only treat 'password' as weak if explicitly assigned to itself
            if re.search(r"\bpassword\b\s*(?:is|=|:)\s*\bpassword\b", low):
                return "password"
            continue
        if re.search(rf"\b{re.escape(pwd)}\b", low):
            return pwd

    # 3) Generic repeated digits anywhere (e.g., "code 777777")
    if re.search(r"\b(\d)\1{5,}\b", low):
        return "repeated-digit"

    return None


# ---------------- Phase 4 helpers ----------------

# Load .env.local once (safe no-op if not present)
def load_env_file(path: str = ".env.local") -> None:
    """Load key=value pairs from .env.local into os.environ (without overwriting)."""
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key, val = key.strip(), val.strip()
                if key and key not in os.environ:
                    os.environ[key] = val
    except Exception:
        # fail-open: never crash if env file is malformed
        return


# tomllib is stdlib in 3.11+, else use tomli
try:
    import tomllib as _toml  # type: ignore[attr-defined]
except Exception:  # pragma: no cover
    import tomli as _toml  # type: ignore


def load_toml(path: str) -> Dict[str, Any]:
    """Load a TOML file into a dict, or {} if missing/error."""
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "rb") as fh:
            return _toml.load(fh)
    except Exception:
        return {}


def redact_api_key(value: Optional[str]) -> str:
    """Return API key partially redacted for logs/printing."""
    if not value:
        return "<none>"
    if len(value) <= 6:
        return "***"
    return value[:3] + "..." + value[-3:]
