"""Clock: pinned (AGENT_NOW / --as-of) or system time, always in the configured
fixed UTC offset.

Two notions of time are kept apart on purpose:
- ``now()``  — the *business* clock used for deadlines; pinnable for determinism.
- ``wall()`` — real wall-clock time, used for trace timestamps, STOP timestamps
  and heartbeats (a pinned clock must never make a heartbeat look fresh).
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional


def parse_datetime(value: str, tz: timezone) -> datetime:
    """Parse an ISO-8601 datetime or date. Naive values get ``tz``.
    A trailing ``Z`` is accepted. Raises ValueError on garbage."""
    v = value.strip()
    if v.endswith("Z") or v.endswith("z"):
        v = v[:-1] + "+00:00"
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.astimezone(tz)


class Clock:
    def __init__(self, tz: timezone, pinned: Optional[str] = None):
        self.tz = tz
        self._pinned: Optional[datetime] = parse_datetime(pinned, tz) if pinned else None

    @classmethod
    def from_config(cls, cfg, as_of: Optional[str] = None) -> "Clock":
        return cls(cfg.tz, as_of or cfg.agent_now)

    @property
    def pinned(self) -> bool:
        return self._pinned is not None

    def now(self) -> datetime:
        if self._pinned is not None:
            return self._pinned
        return datetime.now(timezone.utc).astimezone(self.tz)

    def wall(self) -> datetime:
        return datetime.now(timezone.utc).astimezone(self.tz)

    @staticmethod
    def monotonic() -> float:
        return time.monotonic()


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def wall_iso(tz: Optional[timezone] = None) -> str:
    """Real time, microsecond precision, in ``tz`` (UTC if None)."""
    dt = datetime.now(timezone.utc)
    if tz is not None:
        dt = dt.astimezone(tz)
    return dt.isoformat(timespec="microseconds")
