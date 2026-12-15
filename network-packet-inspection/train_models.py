import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from config import FEATS, FEATURES_CSV, MODEL_DIR, SEQ_LEN, WINDOW_SEC
from ml_model import AE_MARGIN, LSTM_MARGIN

MIN_SCALE = 0.5      # floor for the scaler's std. Features that are almost always 0
                     # (no_sni, new_dests, iat_*) have a tiny std, so one normal non-zero
                     # window became a z-score of 20+ and looked like an attack.

MODEL_DIR.mkdir(exist_ok=True)
rng = np.random.default_rng(42)

df = pd.read_csv(FEATURES_CSV).sort_values(["ip", "time"])
df = df[df.groupby("ip").cumcount() >= 10]          # drop warm-up windows
df["rank"] = df.groupby("ip").cumcount() / df.groupby("ip")["time"].transform("count")
train, hold = df[df["rank"] < 0.8], df[df["rank"] >= 0.8]
print("train rows:", len(train), "holdout rows:", len(hold))
if len(train) < 300:
    raise SystemExit("Not enough data yet - keep Learn mode running longer (aim for 500+ rows).")

from tensorflow import keras            
from tensorflow.keras import layers    

tf = lambda d: np.log1p(d[FEATS].values)
scaler = StandardScaler().fit(tf(train))
scaler.scale_ = np.maximum(scaler.scale_, MIN_SCALE)
joblib.dump(scaler, MODEL_DIR / "scaler.pkl")
Xtr, Xho = scaler.transform(tf(train)), scaler.transform(tf(hold))
Xtr = Xtr[rng.permutation(len(Xtr))]     # shuffle: Keras validation_split takes the LAST rows,
                                         # which would otherwise be one device only
thr = {}


def pick_threshold(train_err, hold_err):
    """Errors: higher = more abnormal. Never lower than the tail of the training error;
    the holdout set can be tiny or easy."""
    tail = np.percentile(train_err, 99.5)
    if len(hold_err) >= 20:
        return float(max(np.percentile(hold_err, 99), tail))
    return float(tail)


def pick_iso_threshold(train_score, hold_score):
    """IsolationForest scores: LOWER = more abnormal, so the limit is a low percentile.
    This calibrates it on real data instead of trusting the 'contamination' setting."""
    tail = np.percentile(train_score, 0.5)
    if len(hold_score) >= 20:
        return float(min(np.percentile(hold_score, 1), tail))
    return float(tail)


# 1. Isolation Forest
cont = 0.01 if len(train) > 1000 else "auto"
iso = IsolationForest(n_estimators=200, contamination=cont, random_state=42).fit(Xtr)
joblib.dump(iso, MODEL_DIR / "iso.pkl")
iso_tr = iso.decision_function(Xtr)
iso_ho = iso.decision_function(Xho) if len(Xho) else np.array([])
thr["iso"] = pick_iso_threshold(iso_tr, iso_ho)

stop = keras.callbacks.EarlyStopping(patience=10, restore_best_weights=True)

# 2. Autoencoder
i = keras.Input(shape=(len(FEATS),))
h = layers.Dense(8, activation="relu")(i)
h = layers.Dense(3, activation="relu")(h)
h = layers.Dense(8, activation="relu")(h)
o = layers.Dense(len(FEATS))(h)
ae = keras.Model(i, o)
ae.compile(optimizer="adam", loss="mse")
ae.fit(Xtr, Xtr, epochs=100, batch_size=32, validation_split=0.1, callbacks=[stop], verbose=2)
ae_tr = np.mean((Xtr - ae.predict(Xtr, verbose=0)) ** 2, axis=1)
ae_ho = np.mean((Xho - ae.predict(Xho, verbose=0)) ** 2, axis=1) if len(Xho) else np.array([])
thr["ae"] = pick_threshold(ae_tr, ae_ho)
ae.save(MODEL_DIR / "ae.keras")


# 3. LSTM Autoencoder (sequences of the last SEQ_LEN windows, no gaps)
def seqs(d):
    out = []
    for ip, g in d.groupby("ip"):
        a, t = scaler.transform(tf(g)), g["time"].values
        for k in range(len(a) - SEQ_LEN + 1):
            if t[k + SEQ_LEN - 1] - t[k] <= SEQ_LEN * WINDOW_SEC * 2:   # skip offline gaps
                out.append(a[k:k + SEQ_LEN])
    return np.array(out)


S, Sh = seqs(train), seqs(hold)
if len(S) < 50:
    raise SystemExit("Not enough continuous sequences for the LSTM - keep Learn mode running longer.")
S = S[rng.permutation(len(S))]
i = keras.Input(shape=(SEQ_LEN, len(FEATS)))
h = layers.LSTM(16)(i)
h = layers.RepeatVector(SEQ_LEN)(h)
h = layers.LSTM(16, return_sequences=True)(h)
o = layers.TimeDistributed(layers.Dense(len(FEATS)))(h)
lstm = keras.Model(i, o)
lstm.compile(optimizer="adam", loss="mse")
lstm.fit(S, S, epochs=100, batch_size=32, validation_split=0.1, callbacks=[stop], verbose=2)
ls_tr = np.mean((S - lstm.predict(S, verbose=0)) ** 2, axis=(1, 2))
ls_ho = np.mean((Sh - lstm.predict(Sh, verbose=0)) ** 2, axis=(1, 2)) if len(Sh) else np.array([])
thr["lstm"] = pick_threshold(ls_tr, ls_ho)
lstm.save(MODEL_DIR / "lstm_ae.keras")

json.dump(thr, open(MODEL_DIR / "thresholds.json", "w"))
print("Done. thresholds:", thr)

# ---- false-positive report on the holdout (normal) data, using the live margins
if len(Xho):
    iso_rate = np.mean(iso_ho < thr["iso"])
    ae_rate = np.mean(ae_ho > thr["ae"] * AE_MARGIN)
    print(f"Holdout false-positive rate  IsolationForest: {iso_rate:.1%}  Autoencoder: {ae_rate:.1%}", end="")
    if len(ls_ho):
        print(f"  LSTM-AE: {np.mean(ls_ho > thr['lstm'] * LSTM_MARGIN):.1%}")
    else:
        print()
    print("Aim for under 2% each. If higher, raise AE_MARGIN / LSTM_MARGIN in ml_model.py "
          "or collect more varied Learn data.")
