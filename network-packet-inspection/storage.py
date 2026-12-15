
import csv
import json
import os
import tempfile
from pathlib import Path


def read_json(path, default=None):
    """Return the parsed JSON file, or `default` if the file does not exist.

    A file that exists but is corrupt raises ValueError, so callers can tell
    "no record yet" apart from "record unreadable".
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    return json.loads(text)          # json.JSONDecodeError is a ValueError


def atomic_json(path, data):
    """Write JSON so readers never see a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def append_rows(path, fields, rows):
    """Append dict rows to a CSV, writing the header first if the file is new.

    A row with a key that is not in `fields` raises ValueError.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    new_file = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(fields), extrasaction="raise")
        if new_file:
            writer.writeheader()
        writer.writerows(rows)
