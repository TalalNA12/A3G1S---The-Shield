# Phase 3 — ML Signal (Completed)

## Goal
Add a probabilistic classifier to complement rules + recon; reduce false negatives without increasing false positives.

## Data
- `data/ml/dataset.csv` (text,label), UTF-8 w/ BOM handled
- Small seed set, expanding over time

## Features
- Char TF-IDF (3–5 grams, wb)
- Engineered: weak-pass flag, suspicious-flow count, length, digit/symbol ratios

## Model
- Logistic Regression (L2, class_weight=balanced, liblinear)
- Artifacts:
  - `models/vectorizer.joblib` (CharTfidf wrapper)
  - `models/classifier.joblib` (scikit model)

## Training
```bash
python -m ml.train --input data/ml/dataset.csv --outdir models
