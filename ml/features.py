from __future__ import annotations
from dataclasses import dataclass
from typing import Optional, Dict, Any, List, Tuple
import re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

# ---------------------------
# Feature configuration
# ---------------------------

CHAR_NGRAM_RANGE: Tuple[int, int] = (3, 5)  # char 3–5-grams
MAX_FEATURES: Optional[int] = 100_000
LOWERCASE: bool = True

WEAK_PASS_RE = re.compile(r"\b(?:123456|password|qwerty|111111|000000)\b", re.I)
SUS_FLOW_RE = re.compile(r"\b(register|signup|verify|withdraw|link|bonus|fast cash)\b", re.I)

@dataclass
class EngineeredFeats:
    has_weak_pass: int
    sus_flow_hits: int
    text_len: int
    digit_ratio: float
    symbol_ratio: float

def engineered_features(texts: List[str]) -> np.ndarray:
    feats: List[List[float]] = []
    for t in texts:
        t0 = t or ""
        length = len(t0)
        digits = sum(ch.isdigit() for ch in t0) or 0
        symbols = sum(1 for ch in t0 if not ch.isalnum() and not ch.isspace()) or 0
        row = EngineeredFeats(
            has_weak_pass = 1 if WEAK_PASS_RE.search(t0) else 0,
            sus_flow_hits = len(SUS_FLOW_RE.findall(t0)),
            text_len      = length,
            digit_ratio   = (digits / max(1, length)),
            symbol_ratio  = (symbols / max(1, length)),
        )
        feats.append([row.has_weak_pass, row.sus_flow_hits, row.text_len, row.digit_ratio, row.symbol_ratio])
    return np.asarray(feats, dtype=np.float32)

class CharTfidf:
    """
    Wrapper around scikit-learn TF-IDF to keep project structure clean.
    """
    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=CHAR_NGRAM_RANGE,
            lowercase=LOWERCASE,
            max_features=MAX_FEATURES,
            strip_accents="unicode"
        )

    def fit_transform(self, texts: List[str]):
        return self.vectorizer.fit_transform(texts)

    def transform(self, texts: List[str]):
        return self.vectorizer.transform(texts)
