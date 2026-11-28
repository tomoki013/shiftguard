#!/usr/bin/env python3
"""ShiftGuard entry point: ``python3 shiftguard.py --help``."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from shiftguard.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
