import json
from collections import defaultdict, deque

import joblib
import numpy as np

from config import FEATS, MODEL_DIR, SEQ_LEN

# ---- sensitivity (raise these to get fewer false positives)
ISO_MARGIN = 0.05     # IsolationForest must be this far past its boundary (0 = old behaviour)
AE_MARGIN = 1.5       # autoencoder error must exceed threshold * 1.5 (1.0 = old behaviour)
LSTM_MARGIN = 1.5     # same for the LSTM autoencoder
DEBUG = True          # True: print raw scores so you can see how far normal traffic sits from the limits


class MLScorer:
    def __init__(self):
        from tensorflow import keras        # imported here so the dashboard starts fast
        self.scaler = joblib.load(MODEL_DIR / "scaler.pkl")
        self.iso = joblib.load(MODEL_DIR / "iso.pkl")
        self.ae = keras.models.load_model(MODEL_DIR / "ae.keras")
        self.lstm = keras.models.load_model(MODEL_DIR / "lstm_ae.keras")
        self.thr = json.load(open(MODEL_DIR / "thresholds.json"))
        self.buf = defaultdict(lambda: deque(maxlen=SEQ_LEN))   # last windows per device

    def vote(self, ip, f):
        """f = dict with the 5 feature values. Returns (votes, [reasons])."""
        x = self.scaler.transform(np.log1p(np.array([[f[k] for k in FEATS]], dtype=float)))
        self.buf[ip].append(x[0])
        votes, why = 0, []

        # decision_function < 0 means "outlier"; require a clear margin, not just a hair past it
        iso_score = float(self.iso.decision_function(x)[0])
        if iso_score < -ISO_MARGIN:
            votes += 1
            why.append(f"IsolationForest score={iso_score:.2f}")

        ae_err = float(np.mean((x - self.ae.predict(x, verbose=0)) ** 2))
        if ae_err > self.thr["ae"] * AE_MARGIN:
            votes += 1
            why.append(f"Autoencoder err={ae_err:.2f} (limit {self.thr['ae'] * AE_MARGIN:.2f})")

        lstm_err = None
        if len(self.buf[ip]) == SEQ_LEN:                  # LSTM needs a full sequence
            seq = np.array(self.buf[ip])[None]
            lstm_err = float(np.mean((seq - self.lstm.predict(seq, verbose=0)) ** 2))
            if lstm_err > self.thr["lstm"] * LSTM_MARGIN:
                votes += 1
                why.append(f"LSTM-AE err={lstm_err:.2f} (limit {self.thr['lstm'] * LSTM_MARGIN:.2f})")

        if DEBUG:
            print(f"[ML] {ip} iso={iso_score:.3f} "
                  f"ae={ae_err:.3f}/{self.thr['ae']:.3f} "
                  f"lstm={'n/a' if lstm_err is None else f'{lstm_err:.3f}'}/{self.thr['lstm']:.3f} "
                  f"votes={votes}")
        return votes, why


def load_scorer():
    """Used by the dashboard. Returns (scorer or None, message)."""
    needed = ["scaler.pkl", "iso.pkl", "ae.keras", "lstm_ae.keras", "thresholds.json"]
    missing = [n for n in needed if not (MODEL_DIR / n).exists()]
    if missing:
        return None, ("ML models not trained yet (missing: " + ", ".join(missing) +
                      "). Collect baseline data, then run: python train_models.py")
    try:
        return MLScorer(), "ML models loaded."
    except Exception as exc:
        return None, f"ML could not load ({type(exc).__name__}: {exc})"
