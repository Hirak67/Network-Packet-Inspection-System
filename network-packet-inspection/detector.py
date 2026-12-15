import csv
import json
import statistics
import time

from config import (
    BASELINE_JSON, CHAIN_SEC, DATA_DIR, DETECTIONS_CSV, FEATS, FEATURES_CSV,
    MIN_BASELINE_WINDOWS,
)
from features import FeatureExtractor

# ---- tunable thresholds (raise them to get fewer false positives)
SUSPICIOUS_PTS = 2      # was 1
COMPROMISED_PTS = 4     # was 3
BEACON_PTS = 2          # was 2
ML_BONUS_PTS = 1        # was 2, and ML alone could trigger an alert
ADAPT_BELOW_PTS = 2     # windows scoring below this extend the baseline


def limit(values, k, rel, floor):
    """Upper normal limit: mean + k * max(std, rel*mean, floor)."""
    if not values:
        return float("inf")
    m = statistics.mean(values)
    sd = statistics.pstdev(values) if len(values) > 1 else 0.0
    return m + k * max(sd, rel * m, floor)


class Detector:
    FEATS = FEATS

    def __init__(self, subnet, infrastructure):
        self.extractor = FeatureExtractor(subnet, infrastructure)
        self.mode = "Learn"
        self.ml = None

    # ---- pass-through to the feature extractor
    @property
    def devices(self):
        return self.extractor.devices

    def is_lan(self, ip):
        return self.extractor.is_lan(ip)

    def is_device(self, ip):
        return self.extractor.is_device(ip)

    def state(self, ip):
        return self.extractor.state(ip)

    def on_packet(self, p):
        self.extractor.on_packet(p)

    def reset_live(self):
        self.extractor.reset_live()

    def reset_all(self):
        self.extractor.reset_all()

    # ---- end of window
    def close_window(self):
        """Returns a list of alerts: (ip, status, score, [reasons])."""
        alerts = []
        for ip, st in self.devices.items():
            if st.out_b == 0 and st.in_b == 0:
                continue

            f, regular = self.extractor.compute(st)

            if self.mode == "Learn":
                self.learn(st, f, regular)
                self.write_row(FEATURES_CSV, ip, f)
            else:
                alert = self.detect(ip, st, f, regular)
                if alert:
                    alerts.append(alert)

            st.windows += 1
            st.reset_window()
        return alerts

    def learn(self, st, f, regular):
        if st.windows >= 2:                       # first windows: everything is "new"
            st.hist["out_bytes"].append(f["out_bytes"])
            st.hist["ratio"].append(f["ratio"])
            st.hist["new_dests"].append(f["new_dests"])
            st.hist["no_sni"].append(f["no_sni"])
            st.learned += 1
        st.known |= st.dsts
        st.beacon_ok |= {dst for dst, _, _ in regular}
        st.status = f"Learning {min(st.learned, MIN_BASELINE_WINDOWS)}/{MIN_BASELINE_WINDOWS}"
        st.score, st.reasons = 0, []

    def detect(self, ip, st, f, regular):
        if st.learned < MIN_BASELINE_WINDOWS:
            st.status = "No baseline"
            st.score, st.reasons = 0, ["Learn baseline first"]
            return None

        now = time.monotonic()
        pts, why, rules = 0, [], set()
        h = st.hist

        mean_out = statistics.mean(h["out_bytes"]) if h["out_bytes"] else 0
        if f["out_bytes"] > limit(h["out_bytes"], 4, 0.5, 50_000) and f["out_bytes"] > 500_000:
            pts += 1
            rules.add("upload")
            why.append(f"Upload {f['out_bytes'] / 1e6:.1f} MB vs normal {mean_out / 1e6:.2f} MB")

        if (f["ratio"] > limit(h["ratio"], 4, 0.5, 1) and f["ratio"] >= 5
                and f["out_bytes"] > 100_000):
            pts += 1
            rules.add("upload")
            why.append(f"Upload/download ratio {f['ratio']:.1f} (baseline {statistics.mean(h['ratio']):.1f})")

        if f["new_dests"] > limit(h["new_dests"], 4, 0.5, 2) and f["new_dests"] >= 10:
            pts += 1
            rules.add("newdest")
            why.append(f"{f['new_dests']} new destinations")

        for dst, m, sd in regular:
            if dst in st.beacon_ok:
                continue
            pts += BEACON_PTS
            rules.add("beacon")
            why.append(f"Beaconing to {dst} every {m:.1f}s (+-{sd:.2f})")

        if f["no_sni"] >= 3 and f["no_sni"] > limit(h["no_sni"], 3, 1, 1):
            pts += 1
            rules.add("nosni")
            why.append(f"{f['no_sni']} TLS connections without server name")

        for r in rules:
            st.events.append((now, r))
        recent = {r for t, r in st.events if now - t <= CHAIN_SEC}
        if {"newdest", "beacon", "upload"} <= recent:
            pts += 2
            why.append("Attack chain: new destination -> beaconing -> upload")

        # ML is supporting evidence only: it can raise an existing score
        # but can never raise an alert on its own.
        if self.ml is not None:
            try:
                votes, ml_why = self.ml.vote(ip, {k: f[k] for k in self.FEATS})
                if votes >= 2 and pts >= 1:
                    pts += ML_BONUS_PTS
                # always record what ML said, so you can see that it ran
                why.append(f"ML {votes}/3 flagged")
                why += ml_why
            except Exception as exc:
                why.append(f"ML error: {exc}")

        st.score, st.reasons = pts, why
        if pts >= COMPROMISED_PTS:
            st.status = "Compromised"
        elif pts >= SUSPICIOUS_PTS:
            st.status = "Suspicious"
        else:
            st.status = "Normal"

        # Clean or only mildly odd windows extend the baseline, so false alarms
        # on normal traffic stop repeating, while real attacks (high score)
        # still cannot poison the baseline.
        if pts < ADAPT_BELOW_PTS:
            st.known |= st.dsts
            # beacon_ok is filled only in Learn mode; adding here hid a beacon after one window
            for key, val in (("out_bytes", f["out_bytes"]), ("ratio", f["ratio"]),
                             ("new_dests", f["new_dests"]), ("no_sni", f["no_sni"])):
                h[key].append(val)

        self.write_row(DETECTIONS_CSV, ip, f, st)
        return (ip, st.status, pts, why) if pts >= SUSPICIOUS_PTS else None

    # ---- files
    def write_row(self, path, ip, f, st=None):
        try:
            DATA_DIR.mkdir(exist_ok=True)
            new = not path.exists()
            with open(path, "a", newline="") as fh:
                w = csv.writer(fh)
                base = [f["ratio"], f["new_dests"], f["iat_mean"], f["iat_std"], f["no_sni"]]
                if st is None:
                    if new:
                        w.writerow(["time", "ip"] + self.FEATS)
                    w.writerow([time.time(), ip] + base)
                else:
                    if new:
                        w.writerow(["time", "ip"] + self.FEATS +
                                   ["out_bytes", "score", "status", "reasons"])
                    w.writerow([time.time(), ip] + base +
                               [f["out_bytes"], st.score, st.status, " | ".join(st.reasons)])
        except OSError:
            pass

    def save_baseline(self):
        try:
            DATA_DIR.mkdir(exist_ok=True)
            data = {
                ip: {
                    "hist": {k: list(v) for k, v in st.hist.items()},
                    "known": sorted(st.known),
                    "beacon_ok": sorted(st.beacon_ok),
                    "learned": st.learned,
                }
                for ip, st in self.devices.items() if st.learned
            }
            BASELINE_JSON.write_text(json.dumps(data))
        except OSError:
            pass

    def load_baseline(self):
        try:
            data = json.loads(BASELINE_JSON.read_text())
        except (OSError, ValueError):
            return 0
        for ip, d in data.items():
            st = self.state(ip)
            for k, v in d.get("hist", {}).items():
                if k in st.hist:
                    st.hist[k].extend(v)
            st.known = set(d.get("known", []))
            st.beacon_ok = set(d.get("beacon_ok", []))
            st.learned = d.get("learned", 0)
            st.windows = 2
            st.status = "Baseline loaded"
        return len(data)
