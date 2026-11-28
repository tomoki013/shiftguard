"""Test helpers: put src/ on sys.path and build throwaway workspaces."""

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from shiftguard.config import load_config  # noqa: E402


def temp_config(tmp, **overrides):
    """A Config whose every directory lives under ``tmp``."""
    for d in ("inbox", "out", "run", "traces"):
        os.makedirs(os.path.join(tmp, d), exist_ok=True)
    base = {
        "INBOX_DIR": os.path.join(tmp, "inbox"),
        "SHIFTS_FILE": os.path.join(tmp, "shifts.csv"),
        "CATEGORIES_FILE": os.path.join(tmp, "categories.json"),
        "OUT_DIR": os.path.join(tmp, "out"),
        "RUN_DIR": os.path.join(tmp, "run"),
        "TRACES_DIR": os.path.join(tmp, "traces"),
    }
    base.update({k: str(v) for k, v in overrides.items()})
    return load_config(env_path=None, environ={}, overrides=base, base_dir=tmp)


def tempdir(testcase):
    d = tempfile.TemporaryDirectory()
    testcase.addCleanup(d.cleanup)
    return os.path.realpath(d.name)
