from __future__ import annotations
import argparse
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from .features import CharTfidf, engineered_features

RANDOM_STATE = 42
TEST_SIZE = 0.2


def load_dataset(path: str):
    """
    Read a CSV with at least two columns: {text/message/content, label/target/class/y}.
    Handles UTF-8 BOMs, weird spacing/casing, and auto-detects the separator.
    """
    # auto-detect sep and handle BOM
    df = pd.read_csv(path, encoding="utf-8-sig", sep=None, engine="python")

    # normalize column names
    norm = []
    for c in df.columns:
        s = str(c).replace("\ufeff", "").strip().lower()
        norm.append(s)
    df.columns = norm

    # pick text/label columns
    text_col = next((c for c in df.columns if c in ("text", "message", "content", "prompt")), None)
    label_col = next((c for c in df.columns if c in ("label", "target", "class", "y")), None)

    # fallback: if at least 2 cols, take first as text, second as label
    if text_col is None or label_col is None:
        if df.shape[1] >= 2:
            text_col = df.columns[0] if text_col is None else text_col
            label_col = df.columns[1] if label_col is None else label_col
        else:
            raise ValueError(
                f"Dataset must have 'text' and 'label' columns (or synonyms). "
                f"Found columns: {df.columns.tolist()}"
            )

    # clean and coerce
    texts = df[text_col].astype(str).fillna("").tolist()

    # try numeric labels; if not, map common strings
    try:
        y = pd.to_numeric(df[label_col], errors="raise").astype(int).values
    except Exception:
        mapping = {"spam": 1, "scam": 1, "fraud": 1, "ham": 0, "legit": 0, "ok": 0}
        y = df[label_col].astype(str).str.strip().str.lower().map(mapping)
        if y.isna().any():
            raise ValueError(
                f"Could not parse labels in column '{label_col}'. "
                f"Use 0/1 or one of {sorted(set(mapping.keys()))}."
            )
        y = y.astype(int).values

    return texts, y


def main():
    ap = argparse.ArgumentParser(description="Train ML model for A3G1S.")
    ap.add_argument("--input", required=True, help="Path to data/ml/dataset.csv")
    ap.add_argument("--outdir", default="models", help="Output dir for saved models")
    ap.add_argument("--C", type=float, default=1.0, help="Inverse regularization strength")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    texts, y = load_dataset(args.input)

    # -------- robust split for tiny datasets --------
    n_samples = len(texts)
    n_classes = len(np.unique(y))
    stratify_labels = y if n_samples >= 2 * n_classes else None
    desired = int(np.ceil(TEST_SIZE * n_samples))
    test_size = max(1, desired)
    if stratify_labels is not None:
        test_size = max(test_size, n_classes)
    max_test_size = n_samples - n_classes
    test_size = min(test_size, max_test_size) if max_test_size >= 1 else 1
    if stratify_labels is not None and (n_samples - test_size) < n_classes:
        stratify_labels = None

    train_texts, test_texts, y_train, y_test = train_test_split(
        texts, y, test_size=test_size, random_state=RANDOM_STATE, stratify=stratify_labels
    )
    print(f"[INFO] Split: n={n_samples}, test_size={test_size}, stratify={'on' if stratify_labels is not None else 'off'}")
    # -----------------------------------------------

    tfidf = CharTfidf()
    x_train_tfidf = tfidf.fit_transform(train_texts)
    x_test_tfidf = tfidf.transform(test_texts)

    x_train_eng = engineered_features(train_texts)
    x_test_eng = engineered_features(test_texts)

    from scipy.sparse import csr_matrix, hstack
    x_train = hstack([x_train_tfidf, csr_matrix(x_train_eng)])
    x_test = hstack([x_test_tfidf, csr_matrix(x_test_eng)])

    clf = LogisticRegression(
        penalty="l2",
        C=args.C,
        class_weight="balanced",
        solver="liblinear",
        random_state=RANDOM_STATE,
        max_iter=200,
    )
    clf.fit(x_train, y_train)

    prob = clf.predict_proba(x_test)[:, 1]
    auc = roc_auc_score(y_test, prob)
    y_pred = (prob >= 0.5).astype(int)
    print(f"[METRIC] ROC-AUC: {auc:.4f}")
    print("[REPORT]\n", classification_report(y_test, y_pred, digits=4))
    print("[CONFUSION]\n", confusion_matrix(y_test, y_pred))

    vec_path = os.path.join(args.outdir, "vectorizer.joblib")
    clf_path = os.path.join(args.outdir, "classifier.joblib")
    joblib.dump(tfidf, vec_path)
    joblib.dump(clf, clf_path)
    print(f"[SAVE] {vec_path}")
    print(f"[SAVE] {clf_path}")


if __name__ == "__main__":
    main()
