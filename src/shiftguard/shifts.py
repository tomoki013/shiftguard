"""shifts.csv validation, busy windows, free-window search (DESIGN §4).

Format: ``date,start,end,label`` (``#`` comment lines and a header row are
skipped). ``end ≤ start`` ⇒ the shift ends the next day. A row with empty
start AND end is a day off: it carries no shift but extends coverage (so a
schedule says explicitly which days it knows about). Anything else that does
not parse is rejected and reported (``Schedule.invalid``), never guessed.

- night shift: the shift interval overlaps 00:00–05:00 of any day it spans.
- busy = each shift + 1 h commute before it + 8 h recovery after a night shift.
- coverage = [min_date 00:00, max_date 23:59] over valid rows. Time outside
  coverage is UNKNOWN — never assumed free.
- free window = a gap of ≥ 30 min inside 08:00–23:00 of a day, outside busy,
  inside coverage.

All intervals are half-open ``[start, end)``: a deadline at exactly the end
of a recovery buffer is not inside it.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import List, Optional, Tuple

COMMUTE = timedelta(hours=1)
RECOVERY = timedelta(hours=8)
NIGHT_START, NIGHT_END = time(0, 0), time(5, 0)
DAY_START, DAY_END = time(8, 0), time(23, 0)
MIN_WINDOW = timedelta(minutes=30)
MAX_ROWS = 5000

_TIME_RE = re.compile(r"^(\d{1,2}):(\d{2})$")
Interval = Tuple[datetime, datetime]


@dataclass
class Shift:
    day: date
    start: datetime
    end: datetime
    label: str
    night: bool
    line_no: int


@dataclass
class Schedule:
    shifts: List[Shift] = field(default_factory=list)
    invalid: List[Tuple[int, str]] = field(default_factory=list)
    coverage: Optional[Interval] = None      # [start, end) — end = day after max_date, 00:00
    days: List[date] = field(default_factory=list)

    # -------------------------------------------------------------- busy
    def busy(self) -> List[Tuple[datetime, datetime, str, Shift]]:
        out = []
        for s in self.shifts:
            out.append((s.start - COMMUTE, s.start, "commute", s))
            out.append((s.start, s.end, "shift", s))
            if s.night:
                out.append((s.end, s.end + RECOVERY, "recovery", s))
        return sorted(out, key=lambda x: (x[0], x[1]))

    def busy_at(self, t: datetime) -> List[Tuple[datetime, datetime, str, Shift]]:
        return [b for b in self.busy() if b[0] <= t < b[1]]

    def covered(self, a: datetime, b: datetime) -> bool:
        if self.coverage is None:
            return False
        return self.coverage[0] <= a and b <= self.coverage[1]

    # -------------------------------------------------------------- free windows
    def free_windows(self, now: datetime, until: datetime) -> List[Interval]:
        """≥30-min gaps inside 08:00–23:00, outside busy, inside coverage, within [now, until]."""
        if self.coverage is None or until <= now:
            return []
        lo = max(now, self.coverage[0])
        hi = min(until, self.coverage[1])
        if hi <= lo:
            return []
        tz = now.tzinfo
        busy = _merge([(b[0], b[1]) for b in self.busy()])
        out: List[Interval] = []
        d = lo.date()
        while d <= hi.date():
            ws = max(lo, datetime.combine(d, DAY_START, tz))
            we = min(hi, datetime.combine(d, DAY_END, tz))
            if we > ws:
                for piece in _subtract((ws, we), busy):
                    if piece[1] - piece[0] >= MIN_WINDOW:
                        out.append(piece)
            d += timedelta(days=1)
        return out

    def night_runs(self) -> List[List[Shift]]:
        """Maximal runs of night shifts on consecutive start days."""
        nights = sorted((s for s in self.shifts if s.night), key=lambda s: s.start)
        runs: List[List[Shift]] = []
        for s in nights:
            if runs and (s.day - runs[-1][-1].day).days == 1:
                runs[-1].append(s)
            elif runs and s.day == runs[-1][-1].day:
                runs[-1].append(s)
            else:
                runs.append([s])
        return runs


def _merge(iv: List[Interval]) -> List[Interval]:
    out: List[Interval] = []
    for a, b in sorted(iv):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _subtract(win: Interval, busy: List[Interval]) -> List[Interval]:
    pieces = [win]
    for b0, b1 in busy:
        nxt = []
        for a, b in pieces:
            if b1 <= a or b0 >= b:
                nxt.append((a, b))
                continue
            if a < b0:
                nxt.append((a, b0))
            if b1 < b:
                nxt.append((b1, b))
        pieces = nxt
    return pieces


def _parse_time(s: str) -> Optional[time]:
    m = _TIME_RE.match(s)
    if not m:
        return None
    h, mi = int(m.group(1)), int(m.group(2))
    if h > 23 or mi > 59:
        return None
    return time(h, mi)


def is_night(start: datetime, end: datetime) -> bool:
    d = start.date()
    while d <= end.date():
        n0 = datetime.combine(d, NIGHT_START, start.tzinfo)
        n1 = datetime.combine(d, NIGHT_END, start.tzinfo)
        if start < n1 and n0 < end:
            return True
        d += timedelta(days=1)
    return False


def parse(text: Optional[str], tz: Optional[timezone] = None) -> Schedule:
    tz = tz or timezone.utc
    sch = Schedule()
    if not text:
        return sch
    lines = text.splitlines()
    rows: List[Tuple[int, str]] = [(i + 1, ln) for i, ln in enumerate(lines)
                                   if ln.strip() and not ln.lstrip().startswith("#")]
    if rows and rows[0][1].strip().lower().replace(" ", "").startswith("date,start,end"):
        rows = rows[1:]
    days = set()
    for line_no, raw in rows[:MAX_ROWS]:
        try:
            cells = next(csv.reader([raw]))
        except (csv.Error, StopIteration):
            sch.invalid.append((line_no, "unparseable CSV row"))
            continue
        cells = [c.strip() for c in cells]
        if len(cells) < 3 or len(cells) > 4:
            sch.invalid.append((line_no, f"expected 4 columns, got {len(cells)}"))
            continue
        d_s, st_s, en_s = cells[:3]
        label = (cells[3] if len(cells) == 4 else "")[:40]
        try:
            d = date.fromisoformat(d_s)
        except ValueError:
            sch.invalid.append((line_no, "invalid date (want YYYY-MM-DD)"))
            continue
        if not st_s and not en_s:
            days.add(d)            # day off: coverage only
            continue
        st, en = _parse_time(st_s), _parse_time(en_s)
        if st is None or en is None:
            sch.invalid.append((line_no, "invalid or missing start/end time (want HH:MM)"))
            continue
        start = datetime.combine(d, st, tz)
        end = datetime.combine(d, en, tz)
        if end <= start:
            end += timedelta(days=1)
        days.add(d)
        sch.shifts.append(Shift(day=d, start=start, end=end, label=label, night=is_night(start, end),
                                line_no=line_no))
    if len(rows) > MAX_ROWS:
        sch.invalid.append((rows[MAX_ROWS][0], f"more than {MAX_ROWS} rows: rest ignored"))
    if days:
        sch.days = sorted(days)
        sch.coverage = (datetime.combine(sch.days[0], time(0, 0), tz),
                        datetime.combine(sch.days[-1] + timedelta(days=1), time(0, 0), tz))
    sch.shifts.sort(key=lambda s: s.start)
    return sch
