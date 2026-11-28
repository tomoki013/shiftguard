"""Configuration: a dependency-free .env loader and a typed, validated Config.

Precedence (highest first): explicit overrides > process environment > .env
file > built-in defaults. Only the keys in ``DEFAULTS`` are read; anything else
in the environment is ignored.

Relative paths are resolved against ``base_dir`` (default: the current working
directory). The README tells users to run from the repo root. (Simpler option
chosen over "relative to the .env file"; noted per build rules.)
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from typing import Dict, Mapping, Optional


class ConfigError(ValueError):
    """Raised for an invalid configuration value."""


DEFAULTS: Dict[str, str] = {
    "INBOX_DIR": "fixtures/inbox",
    "SHIFTS_FILE": "fixtures/shifts.csv",
    "CATEGORIES_FILE": "fixtures/categories.json",
    "OUT_DIR": "out",
    "RUN_DIR": "run",
    "TRACES_DIR": "traces",
    "TZ_OFFSET": "+09:00",
    "DEFAULT_CURRENCY": "JPY",
    "AGENT_NOW": "",
    "MAX_ITEMS": "500",
    "MAX_TOOL_CALLS": "2000",
    "MAX_ITEM_BYTES": "512000",
    "MONITOR_PORT": "8765",
    "POLL_SECONDS": "30",
}

_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_TZ_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def parse_env_file(text: str) -> Dict[str, str]:
    """Parse KEY=VALUE lines. Supports comments, blank lines, ``export KEY=..``,
    matching single/double quotes, and `` # comment`` after unquoted values.
    Malformed lines are skipped (a .env is a convenience, not a program)."""
    out: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _KEY_RE.match(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            idx = value.find(" #")
            if idx != -1:
                value = value[:idx].rstrip()
        out[key] = value
    return out


def load_env_file(path: str) -> Dict[str, str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return parse_env_file(fh.read())
    except FileNotFoundError:
        return {}


def parse_tz_offset(value: str) -> timezone:
    m = _TZ_RE.match(value.strip())
    if not m:
        raise ConfigError(f"TZ_OFFSET must look like +09:00, got {value!r}")
    sign = 1 if m.group(1) == "+" else -1
    hours, minutes = int(m.group(2)), int(m.group(3))
    if hours > 14 or minutes > 59:
        raise ConfigError(f"TZ_OFFSET out of range: {value!r}")
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def _pos_int(key: str, value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise ConfigError(f"{key} must be an integer, got {value!r}") from None
    if n <= 0:
        raise ConfigError(f"{key} must be positive, got {n}")
    return n


@dataclass(frozen=True)
class Config:
    inbox_dir: str
    shifts_file: str
    categories_file: str
    out_dir: str
    run_dir: str
    traces_dir: str
    tz_offset_str: str
    tz: timezone
    default_currency: str
    agent_now: Optional[str]
    max_items: int
    max_tool_calls: int
    max_item_bytes: int
    monitor_port: int
    poll_seconds: int = 30
    raw: Dict[str, str] = field(default_factory=dict, compare=False, repr=False)

    # Derived paths -------------------------------------------------------
    @property
    def state_file(self) -> str:
        return os.path.join(self.out_dir, "state.json")

    @property
    def decisions_file(self) -> str:
        return os.path.join(self.out_dir, "decisions.jsonl")

    @property
    def quarantine_dir(self) -> str:
        return os.path.join(self.out_dir, "quarantine")

    @property
    def reminders_dir(self) -> str:
        return os.path.join(self.out_dir, "reminders")

    @property
    def drafts_dir(self) -> str:
        return os.path.join(self.out_dir, "drafts")

    @property
    def status_file(self) -> str:
        return os.path.join(self.run_dir, "status.json")

    @property
    def stop_file(self) -> str:
        return os.path.join(self.run_dir, "STOP")

    @property
    def lock_file(self) -> str:
        return os.path.join(self.run_dir, "agent.lock")

    def summary(self) -> Dict[str, object]:
        """Non-secret summary for the trace's run_start record."""
        return {
            "inbox_dir": self.inbox_dir,
            "shifts_file": self.shifts_file,
            "out_dir": self.out_dir,
            "run_dir": self.run_dir,
            "traces_dir": self.traces_dir,
            "tz_offset": self.tz_offset_str,
            "default_currency": self.default_currency,
            "agent_now": self.agent_now,
            "max_items": self.max_items,
            "max_tool_calls": self.max_tool_calls,
            "max_item_bytes": self.max_item_bytes,
        }


def load_config(
    env_path: Optional[str] = ".env",
    environ: Optional[Mapping[str, str]] = None,
    overrides: Optional[Mapping[str, str]] = None,
    base_dir: Optional[str] = None,
) -> Config:
    environ = os.environ if environ is None else environ
    merged: Dict[str, str] = dict(DEFAULTS)
    if env_path:
        merged.update({k: v for k, v in load_env_file(env_path).items() if k in DEFAULTS})
    merged.update({k: environ[k] for k in DEFAULTS if k in environ})
    if overrides:
        merged.update({k: str(v) for k, v in overrides.items() if k in DEFAULTS})

    base = os.path.abspath(base_dir or os.getcwd())

    def path(key: str) -> str:
        p = merged[key].strip()
        if not p:
            raise ConfigError(f"{key} must not be empty")
        return os.path.abspath(os.path.join(base, os.path.expanduser(p)))

    currency = merged["DEFAULT_CURRENCY"].strip().upper()
    if not re.fullmatch(r"[A-Z]{3}", currency):
        raise ConfigError(f"DEFAULT_CURRENCY must be a 3-letter ISO code, got {currency!r}")

    agent_now = merged["AGENT_NOW"].strip() or None
    port = _pos_int("MONITOR_PORT", merged["MONITOR_PORT"])
    if port > 65535:
        raise ConfigError("MONITOR_PORT out of range")

    return Config(
        inbox_dir=path("INBOX_DIR"),
        shifts_file=path("SHIFTS_FILE"),
        categories_file=path("CATEGORIES_FILE"),
        out_dir=path("OUT_DIR"),
        run_dir=path("RUN_DIR"),
        traces_dir=path("TRACES_DIR"),
        tz_offset_str=merged["TZ_OFFSET"].strip(),
        tz=parse_tz_offset(merged["TZ_OFFSET"]),
        default_currency=currency,
        agent_now=agent_now,
        max_items=_pos_int("MAX_ITEMS", merged["MAX_ITEMS"]),
        max_tool_calls=_pos_int("MAX_TOOL_CALLS", merged["MAX_TOOL_CALLS"]),
        max_item_bytes=_pos_int("MAX_ITEM_BYTES", merged["MAX_ITEM_BYTES"]),
        monitor_port=port,
        poll_seconds=_pos_int("POLL_SECONDS", merged["POLL_SECONDS"]),
        raw=merged,
    )
