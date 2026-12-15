
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
FEATURES_CSV = DATA_DIR / "features.csv"        # clean training data (Learn mode)
DETECTIONS_CSV = DATA_DIR / "detections.csv"    # scored windows (Detect mode)
BASELINE_JSON = DATA_DIR / "baseline.json"      # saved per-device baselines

# ---- network
DEVICE_SUBNET = "10.42.0."                      # employee PCs live here
INFRASTRUCTURE_IPS = {"10.42.0.1", "10.42.0.235"}   # gateway PC + router (not devices)
DEFAULT_INTERFACE = "enp2s0"

# ---- features / detection
FEATS = ["ratio", "new_dests", "iat_mean", "iat_std", "no_sni"]
WINDOW_SEC = 30             # default feature window (changeable in the UI)
MIN_BASELINE_WINDOWS = 60   # was 10 (only 5 min). 60 x 30 s = 30 min of learning before scoring
BEACON_MIN_SYNS = 8         # was 6. connections needed before we call it beaconing
BEACON_MAX_CV = 0.10        # was 0.15. std/mean of the gaps below this = very regular
BEACON_MIN_GAP = 10.0       # was 3.0. ignore keep-alives and bursts faster than this (seconds)
HISTORY_SEC = 600           # how long connection times are remembered
CHAIN_SEC = 600             # window in which the attack chain must complete

# ---- ML
SEQ_LEN = 10                # LSTM looks at the last 10 windows

# ---- simulation (demo only)
SIM_ATTACK_START = 120      # seconds into the simulation before the attack starts
SIM_ATTACKER = "10.42.0.28"
SIM_C2 = "203.0.113.50"     # documentation address (TEST-NET-3), not a real host
