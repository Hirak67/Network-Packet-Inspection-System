
import statistics
import time
from collections import defaultdict, deque

from config import (
    BEACON_MAX_CV, BEACON_MIN_GAP, BEACON_MIN_SYNS, HISTORY_SEC,
)


def dest_group(ip):
    """Group IPv4 destinations by /24. CDNs (Google, Cloudflare, Akamai...) rotate
    IPs inside the same network all the time, which made normal browsing look like
    'many new destinations'."""
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3])
    return ip                                       # IPv6 or anything else: keep as is


class DeviceState:
    """Everything we remember about one device."""

    def __init__(self):
        self.hist = {k: deque(maxlen=500)
                     for k in ("out_bytes", "ratio", "new_dests", "no_sni")}
        self.known = set()                         # destination networks seen in normal use
        self.syn = defaultdict(lambda: deque(maxlen=200))   # dst -> connection times
        self.beacon_ok = set()                     # regular talkers seen while learning
        self.events = deque(maxlen=50)             # (time, rule) for chain detection
        self.windows = 0
        self.learned = 0
        self.status = "Learning"
        self.score = 0
        self.reasons = []
        self.last = None
        self.reset_window()

    def reset_window(self):
        self.out_b = 0
        self.in_b = 0
        self.dsts = set()
        self.no_sni = 0


class FeatureExtractor:
    def __init__(self, subnet, infrastructure):
        self.subnet = subnet
        self.infrastructure = infrastructure
        self.devices = {}

    # ---- helpers
    def is_lan(self, ip):
        return ip.startswith(self.subnet)

    def is_device(self, ip):
        return self.is_lan(ip) and ip not in self.infrastructure

    def state(self, ip):
        if ip not in self.devices:
            self.devices[ip] = DeviceState()
        return self.devices[ip]

    # ---- per packet
    def on_packet(self, p):
        if self.is_device(p.src_ip) and not self.is_lan(p.dst_ip):      # upload
            st = self.state(p.src_ip)
            st.out_b += p.length
            st.dsts.add(dest_group(p.dst_ip))
            if p.syn:
                st.syn[p.dst_ip].append(time.monotonic())
            if p.tls == "nosni":
                st.no_sni += 1
        elif self.is_device(p.dst_ip) and not self.is_lan(p.src_ip):    # download
            self.state(p.dst_ip).in_b += p.length

    # ---- timing / beaconing
    def beacon_info(self, st):
        """Returns (best_mean, best_std, [(dst, mean, std), ...regular talkers])."""
        now = time.monotonic()
        best, best_cv, regular = (0.0, 0.0), None, []
        # Only destinations with enough connections are judged. With just 4 samples
        # some destination always looks "regular" by pure chance, which made iat_std
        # tiny and noisy and confused the ML models.
        min_n = max(4, BEACON_MIN_SYNS)
        for dst, q in list(st.syn.items()):
            while q and now - q[0] > HISTORY_SEC:
                q.popleft()
            if not q:
                del st.syn[dst]
                continue
            if len(q) < min_n:
                continue
            times = list(q)
            gaps = [b - a for a, b in zip(times, times[1:])]
            m, sd = statistics.mean(gaps), statistics.pstdev(gaps)
            cv = sd / (m + 1e-9)
            if best_cv is None or cv < best_cv:
                best, best_cv = (m, sd), cv
            if m >= BEACON_MIN_GAP and cv < BEACON_MAX_CV:
                regular.append((dst, m, sd))
        return best[0], best[1], regular

    # ---- end of window
    def compute(self, st):
        """Feature dict for the window that just ended, plus the regular talkers."""
        iat_mean, iat_std, regular = self.beacon_info(st)
        f = {
            "ratio": st.out_b / (st.in_b + 1),
            "new_dests": len(st.dsts - st.known),
            "iat_mean": iat_mean,
            "iat_std": iat_std,
            "no_sni": st.no_sni,
            "out_bytes": st.out_b,
        }
        st.last = f
        return f, regular

    def reset_live(self):
        for st in self.devices.values():
            st.reset_window()

    def reset_all(self):
        self.devices.clear()
