import argparse, pandas as pd, sys, os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detector import detect

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="CSV with one of: text/message/content")
    ap.add_argument("--use-ml", action="store_true")
    args = ap.parse_args()

    df = pd.read_csv(args.input, encoding="utf-8-sig")
    text_col = next((c for c in df.columns if str(c).strip().lower() in ("text","message","content","prompt")), df.columns[0])
    texts = df[text_col].astype(str).tolist()
    bad = 0
    for t in texts:
        res = detect(t, enable_recon=False, use_ml=args.use_ml)  # text-only FP check
        if res.risk in ("HIGH","CRITICAL") or res.score >= 70:
            bad += 1
    rate = (bad / max(1, len(texts))) * 100
    print(f"[FP] high-risk rate on legit set: {rate:.2f}% ({bad}/{len(texts)})")

if __name__ == "__main__":
    main()
