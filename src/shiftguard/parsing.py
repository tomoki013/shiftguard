"""Money + date parsing (DESIGN §1 "Money, dates, identity", §2 "Extraction").

Everything here is a pure function over text. No regex has a nested
quantifier; every scan is linear in the input. Unknown is ``None``, never 0
and never a guess; every rejection carries a flag.

Money
-----
- A candidate is a currency-marked number (``¥ ￥ JPY $ US$ USD € EUR`` before,
  or ``円 JPY USD EUR`` after), or an unmarked number placed directly after a
  top label (``Total: 1,280``), whose currency is then the configured default
  and ``currency_assumed`` is set.
- Each candidate's label comes from its *zone*: the text between the previous
  candidate on the same line (or the line start) and the candidate. If the
  zone holds no label and the candidate is the first on its line, the label
  of the line above is used — but only when that line holds no amount itself
  (a heading such as ``ご請求金額`` on its own line).
- Label classes: ``top`` (total, 合計, amount due, ご請求金額 …) and
  ``exclude`` (subtotal, 小計, tax, 税, points, ポイント — plus change/tendered/
  discount lines, a small extension). Exclusion wins over top inside a zone
  (``Total tax``). ``税込``/``incl. tax`` are qualifiers, masked before the
  exclusion test (``税込合計`` is a total; ``税抜合計`` is not).
- Separators: ``,`` thousands (groups of exactly 3) and ``.`` decimal. ``1,2,80``
  and ``12.345.67`` are ``malformed_amount``. Decimals beyond the currency's
  minor unit (JPY 0, USD/EUR 2) are malformed too. Values become integer minor
  units via ``Decimal``.
- Negative (``-``, ``−``, ``▲``, ``△``), zero and > ``MAX_AMOUNT_MINOR`` values
  are kept and flagged, never corrected.
- ``pick_amount``: agreeing top values → high; conflicting top values → None +
  ``conflicting_totals``; no top → a single unlabeled value → medium; several
  unlabeled values → None + ``multiple_amounts``.

Dates
-----
ISO ``2026-11-30``, ``2026/11/30``, ``2026.11.30``, ``2026年11月30日``,
``11月30日`` (year inferred), ``30 Nov 2026``, ``Nov 30, 2026``, ``Nov 30``
(year inferred), numeric ``DD/MM/YYYY`` or ``MM/DD/YYYY`` only when one part is
>12 (else None + ``ambiguous_date``). Impossible dates → None +
``invalid_date``. An optional time follows: ``15:00``, ``3:00 pm``, ``15時``,
``15時30分`` (a ``(日)``/``(Sun)`` weekday in between is allowed).

Roles come from the same zone/line-above rule, by priority
cancel_by > renewal > due > issued (so ``有効期限`` is a renewal, not a due date,
and ``Due date:`` is due, not issued).

Year inference (``11月30日``, ``Nov 30``): needs a reference date (the email
Date). For deadline roles (due/renewal/cancel_by) the year is the next
occurrence on or after the reference; for other roles (receipt dates) it is the
nearest occurrence — a receipt for 11月27日 mailed on 11/28 is not from next
year. Confidence is ``medium`` and the basis is recorded. Without a reference
the date is None + ``year_unknown``.

Quoted tails
------------
``top_level(text)`` cuts at the first quote/forward marker; extraction only
ever sees the top-level body (the detector still sees everything).

Excerpts
--------
``safe_excerpt`` bounds evidence to 120 chars and never carries URLs, long
digit runs or account-detail lines into outputs.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

MAX_AMOUNT_MINOR = 100_000_000
EXCERPT_CHARS = 120
MAX_TOKEN_CHARS = 30
CURRENCY_EXP = {"JPY": 0, "USD": 2, "EUR": 2}

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def norm(s: str) -> str:
    return _CTRL_RE.sub("", unicodedata.normalize("NFKC", s or ""))


def _dedup(seq: Iterable[str]) -> List[str]:
    out: List[str] = []
    for x in seq:
        if x not in out:
            out.append(x)
    return out


# ------------------------------------------------------------------ excerpts
_URL_RE = re.compile(r"(?:https?://|www\.)\S+|\b[a-z0-9-]+\.[a-z0-9.-]+/\S*", re.I)
_LONG_DIGITS_RE = re.compile(r"\d{7,}")
_ACCOUNT_RE = re.compile(
    r"口座番号|振込先口座|\baccount\s*(?:no\b|number|#)|\bacct\b|\biban\b|\bswift\b|\brouting\b|"
    r"\bsort\s+code\b|普通預金|当座預金|支店名|\b(?:普通|当座)\s*\d", re.I)


def safe_excerpt(line: str, limit: int = EXCERPT_CHARS) -> str:
    """Bounded evidence text. URLs → ``[link]``, ≥7-digit runs → ``[number]``;
    a line that carries account details is withheld entirely."""
    s = norm(line).replace("\n", " ").strip()
    if _ACCOUNT_RE.search(s):
        return "[account details withheld]"
    s = _URL_RE.sub("[link]", s)
    s = _LONG_DIGITS_RE.sub("[number]", s)
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


# ---------------------------------------------------------------- top level
_CUT_RES = (
    re.compile(r"^-{2,}\s*original message\s*-{2,}$", re.I),
    re.compile(r"^-{2,}\s*forwarded message\s*-{2,}$", re.I),
    re.compile(r"^begin forwarded message:?$", re.I),
    re.compile(r"転送メッセージ|転送されたメッセージ"),
    re.compile(r"^>"),
)
_ATTRIB_RE = re.compile(r"(?:wrote:|書きました[:：]?|のメッセージ[:：]?)$", re.I)


def top_level(text: str) -> str:
    """The body above the first quote/forward marker (extraction input only)."""
    lines = (text or "").split("\n")
    for i, ln in enumerate(lines):
        s = ln.strip()
        if any(r.search(s) for r in _CUT_RES):
            cut = i
            if s.startswith(">") and i > 0 and _ATTRIB_RE.search(lines[i - 1].strip()):
                cut = i - 1
            return "\n".join(lines[:cut]).rstrip()
    return "\n".join(lines).rstrip()


# --------------------------------------------------------------------- money
_TOP_LABEL_RE = re.compile(
    r"\b(?:grand\s+total|total\s+due|total\s+amount|amount\s+due|balance\s+due|please\s+pay|"
    r"amount\s+payable|total)\b|"
    r"ご請求金額|ご請求額|今回ご請求額|お支払金額|お支払い金額|請求金額|合計|お引落金額|お引き落とし金額|引落金額",
    re.I)
_EXCLUDE_LABEL_RE = re.compile(
    r"\bsub[\s-]?total\b|小計|\btax(?:es)?\b|\bvat\b|税|\bpoints?\b|\bpts\b|ポイント|"
    r"\bchange\b|\btendered\b|\bcash\b|お預り|お預かり|お釣り|おつり|\bdiscount\b|割引|値引",
    re.I)
# qualifiers that mention tax but do not make a line a tax line
_QUALIFIER_RE = re.compile(r"税込み?|内税|\bincl\.?\s*tax\b|\bincluding\s+tax\b|\btax\s+incl(?:uded|\.)?|"
                           r"\btax\s+included\b|\binc\.\s*tax\b", re.I)

_PRE_RE = re.compile(r"(US\$|¥|\$|€|\bJPY\b|\bUSD\b|\bEUR\b)\s?([-−]?)\s?([0-9][0-9,.]*)", re.I)
_POST_RE = re.compile(r"(?<![0-9,.])([0-9][0-9,.]*)\s?(円|JPY\b|USD\b|EUR\b)", re.I)
_UNMARKED_RE = re.compile(r"\s*[:：]?\s*([-−▲△]?)\s?([0-9][0-9,.]*)")
_UNMARKED_STOP_RE = re.compile(r"\s?(?:[/\-年月日時分:%]|点|個|件|items?\b|pcs\b|kwh\b|days?\b|months?\b)", re.I)
_DOTTED_DATE_RE = re.compile(r"\d{4}\.\d{1,2}\.\d{1,2}")
_CUR_MAP = {"¥": "JPY", "円": "JPY", "jpy": "JPY", "$": "USD", "us$": "USD", "usd": "USD",
            "€": "EUR", "eur": "EUR"}
_NEG_CHARS = "-−▲△"


def to_minor(token: str, currency: str) -> Tuple[Optional[int], Optional[str]]:
    """``"1,280"`` + JPY → (1280, None). Returns (None, "malformed_amount") for
    bad separators / too many decimals."""
    if not token or len(token) > MAX_TOKEN_CHARS:
        return None, "malformed_amount"
    if token.count(".") > 1:
        return None, "malformed_amount"
    intpart, _, frac = token.partition(".")
    if "," in frac:
        return None, "malformed_amount"
    if "," in intpart:
        groups = intpart.split(",")
        if not 1 <= len(groups[0]) <= 3 or any(len(g) != 3 for g in groups[1:]):
            return None, "malformed_amount"
        intpart = "".join(groups)
    if not intpart.isdigit() or (frac and not frac.isdigit()):
        return None, "malformed_amount"
    exp = CURRENCY_EXP.get(currency, 2)
    if exp == 0:
        if frac and set(frac) != {"0"}:
            return None, "malformed_amount"
        frac = ""
    elif len(frac) > exp:
        return None, "malformed_amount"
    try:
        value = Decimal(intpart + ("." + frac if frac else "")) * (Decimal(10) ** exp)
    except InvalidOperation:
        return None, "malformed_amount"
    if value != value.to_integral_value():
        return None, "malformed_amount"
    return int(value), None


def _zone_label(zone: str, pat_classes: Sequence[Tuple[str, "re.Pattern[str]"]],
                mask: Optional["re.Pattern[str]"] = None) -> Tuple[Optional[str], Optional[str]]:
    """Highest-priority label class found in ``zone`` → (class, matched text)."""
    if mask is not None:
        zone = mask.sub(lambda m: " " * len(m.group(0)), zone)
    for cls, pat in pat_classes:
        m = None
        for m in pat.finditer(zone):  # last match of this class in the zone
            pass
        if m is not None:
            return cls, m.group(0)
    return None, None


_MONEY_CLASSES = (("exclude", _EXCLUDE_LABEL_RE), ("top", _TOP_LABEL_RE))


def _line_money_spans(line: str, default_currency: str) -> List[Dict[str, Any]]:
    """Raw candidates on one line: {start, end, token, currency, assumed, negative}."""
    found: Dict[Tuple[int, int], Dict[str, Any]] = {}

    def add(nstart: int, token: str, currency: str, assumed: bool, negative: bool, start: int) -> None:
        stripped = token.rstrip(".,")
        nend = nstart + len(stripped)
        key = (nstart, nend)
        if key in found or not stripped:
            return
        found[key] = {"start": start, "end": nend, "token": stripped, "currency": currency,
                      "assumed": assumed, "negative": negative}

    for m in _PRE_RE.finditer(line):
        cur = _CUR_MAP[m.group(1).lower()]
        neg = bool(m.group(2)) or (m.start() > 0 and line[m.start() - 1] in _NEG_CHARS)
        add(m.start(3), m.group(3), cur, False, neg, m.start())
    for m in _POST_RE.finditer(line):
        cur = _CUR_MAP[m.group(2).lower()]
        neg = m.start() > 0 and line[m.start() - 1] in _NEG_CHARS
        add(m.start(1), m.group(1), cur, False, neg, m.start())
    # unmarked number directly after a top label
    for lm in _TOP_LABEL_RE.finditer(line):
        um = _UNMARKED_RE.match(line, lm.end())
        if not um:
            continue
        token = um.group(2).rstrip(".,")
        after = line[um.start(2) + len(token):]
        if _UNMARKED_STOP_RE.match(after) or _DOTTED_DATE_RE.fullmatch(token):
            continue
        if any(s <= um.start(2) < e for (s, e) in found):
            continue
        # a currency marker right after means _POST_RE already has it
        add(um.start(2), um.group(2), default_currency, True, bool(um.group(1)), um.start(2))
    # drop candidates whose number span lies inside another's
    spans = sorted(found.items(), key=lambda kv: (kv[0][0], -kv[0][1]))
    out: List[Dict[str, Any]] = []
    last_end = -1
    for (ns, ne), c in spans:
        if ns < last_end:
            continue
        out.append(c)
        last_end = ne
    out.sort(key=lambda c: c["start"])
    return out


def find_amounts(text: str, default_currency: str = "JPY",
                 max_minor: int = MAX_AMOUNT_MINOR) -> List[Dict[str, Any]]:
    """All money candidates in ``text`` with label, status and flags."""
    lines = norm(text).split("\n")
    per_line = [_line_money_spans(ln, default_currency) for ln in lines]
    out: List[Dict[str, Any]] = []
    for i, ln in enumerate(lines):
        prev_end = 0
        for j, c in enumerate(per_line[i]):
            cls, label = _zone_label(ln[prev_end:c["start"]], _MONEY_CLASSES, _QUALIFIER_RE)
            if cls is None and j == 0:
                k = i - 1
                while k >= 0 and not lines[k].strip():
                    k -= 1
                if k >= 0 and not per_line[k]:
                    cls, label = _zone_label(lines[k], _MONEY_CLASSES, _QUALIFIER_RE)
            prev_end = c["end"]
            minor, err = to_minor(c["token"], c["currency"])
            flags: List[str] = []
            status = "ok"
            if err:
                status, flags = "malformed", [err]
            else:
                if c["negative"] and minor:
                    minor = -minor
                if minor is not None and minor < 0:
                    flags.append("negative_amount")
                elif minor == 0:
                    flags.append("zero_amount")
                if minor is not None and abs(minor) > max_minor:
                    flags.append("amount_exceeds_max")
            if c["assumed"]:
                flags.append("currency_assumed")
            if cls == "exclude":  # a tax/points line is irrelevant even if malformed
                status = "excluded"
            out.append({
                "amount_minor": minor, "currency": c["currency"], "currency_assumed": c["assumed"],
                "label": label, "label_class": cls, "line_no": i + 1,
                "excerpt": safe_excerpt(ln), "raw": c["token"][:MAX_TOKEN_CHARS],
                "status": status, "flags": flags,
            })
    return out


def pick_amount(cands: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Choose the amount per the label-priority rules (see module doc)."""
    flags: List[str] = []
    if any(c["status"] == "malformed" for c in cands):
        flags.append("malformed_amount")
    valid = [c for c in cands if c["status"] == "ok"]
    top = [c for c in valid if c["label_class"] == "top"]
    top_bad = [c for c in cands if c["status"] == "malformed" and c["label_class"] == "top"]
    chosen: Optional[Dict[str, Any]] = None
    conf: Optional[str] = None
    if top:
        values = {(c["amount_minor"], c["currency"]) for c in top}
        if len(values) == 1:
            chosen = sorted(top, key=lambda c: c["currency_assumed"])[0]
            conf = "high"
        else:
            flags.append("conflicting_totals")
    elif not top_bad:
        unl = [c for c in valid if c["label_class"] is None]
        values = {(c["amount_minor"], c["currency"]) for c in unl}
        if len(values) == 1:
            chosen = sorted(unl, key=lambda c: c["currency_assumed"])[0]
            conf = "medium"
        elif len(values) > 1:
            flags.append("multiple_amounts")
    if chosen is not None:
        flags.extend(chosen["flags"])
    return {
        "amount_minor": chosen["amount_minor"] if chosen else None,
        "currency": chosen["currency"] if chosen else None,
        "currency_assumed": bool(chosen and chosen["currency_assumed"]),
        "confidence": conf,
        "label": chosen["label"] if chosen else None,
        "excerpt": chosen["excerpt"] if chosen else None,
        "line_no": chosen["line_no"] if chosen else None,
        "flags": _dedup(flags),
        "candidates": cands,
    }


def format_money(amount_minor: Optional[int], currency: Optional[str]) -> str:
    """``(6420, "JPY")`` → ``"¥6,420"``; unknown → ``"?"``."""
    if amount_minor is None:
        return "?"
    exp = CURRENCY_EXP.get(currency or "", 2)
    sign = "-" if amount_minor < 0 else ""
    q = Decimal(abs(amount_minor)) / (Decimal(10) ** exp)
    num = f"{q:,.{exp}f}"
    sym = {"JPY": "¥", "USD": "$", "EUR": "€"}.get(currency or "")
    return f"{sign}{sym}{num}" if sym else f"{sign}{num} {currency or '(currency?)'}"


def parse_amount(text: str, default_currency: str = "JPY",
                 max_minor: int = MAX_AMOUNT_MINOR) -> Dict[str, Any]:
    return pick_amount(find_amounts(text, default_currency, max_minor))


# --------------------------------------------------------------------- dates
_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8,
           "sep": 9, "oct": 10, "nov": 11, "dec": 12}
_MON = (r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|"
        r"sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
_ORD = r"(?:st|nd|rd|th)?"

# (kind, regex). Order = priority when spans overlap (earlier wins).
_DATE_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("ymd", re.compile(r"(?<!\d)(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)")),
    ("ymd", re.compile(r"(?<![\d.])(\d{4})([/.])(\d{1,2})\2(\d{1,2})(?![\d])")),
    ("ymd", re.compile(r"(?<!\d)(\d{4})\s?年\s?(\d{1,2})\s?月\s?(\d{1,2})\s?日")),
    ("dmy_name", re.compile(r"(?<!\d)(\d{1,2})" + _ORD + r"\s+" + _MON + r"\b\.?,?\s+(\d{4})(?!\d)", re.I)),
    ("mdy_name", re.compile(r"\b" + _MON + r"\b\.?\s+(\d{1,2})" + _ORD + r",?\s+(\d{4})(?!\d)", re.I)),
    ("num", re.compile(r"(?<![\d/.\-])(\d{1,2})([/.\-])(\d{1,2})\2(\d{4})(?!\d)")),
    ("md_ja", re.compile(r"(?<![\d年])(\d{1,2})\s?月\s?(\d{1,2})\s?日")),
    ("md_name", re.compile(r"\b" + _MON + r"\b\.?\s+(\d{1,2})" + _ORD + r"\b(?![:.,]?\d)", re.I)),
)
_TIME_RE = re.compile(
    r"\s*(?:\([^)\n]{1,8}\))?\s*(?:T|at\b|@|,)?\s*(\d{1,2})(?::(\d{2})|\s?時(?:\s?(\d{1,2})\s?分)?)"
    r"(?!\d)\s?(a\.?m\.?|p\.?m\.?)?", re.I)

ROLE_PRIORITY = ("cancel_by", "renewal", "due", "issued")
DEADLINE_ROLES = frozenset({"cancel_by", "renewal", "due"})
_DATE_CLASSES = (
    ("cancel_by", re.compile(r"\bcancel(?:lation)?\s+(?:by|before|until)\b|\bcancel\s+any\s?time\s+before\b|"
                             r"解約期限|解約締切|キャンセル期限|解約(?:は|を)?.{0,4}まで", re.I)),
    ("renewal", re.compile(r"\brenews?\b|\brenewal\b|\bexpires?\b|\bexpiry\b|\bexpiration\b|"
                           r"\bnext\s+billing\s+date\b|更新日|次回更新|自動更新|有効期限", re.I)),
    ("due", re.compile(r"\bdue\b|\bpayment\s+deadline\b|\bpay\s+by\b|\bwithdrawal\s+date\b|\bdebit\s+date\b|"
                       r"\bdeadline\b|期限|期日|振替日|引落日|引き落とし日|引落予定日", re.I)),
    ("issued", re.compile(r"\bdate\b|\bissued\b|\bpurchased?\b|\bordered\b|日付|発行日|利用日|購入日|取引日|"
                          r"お買上日|お買い上げ日|請求日|ご請求日", re.I)),
)


def _valid_date(y: int, m: int, d: int) -> Optional[date]:
    try:
        return date(y, m, d)
    except ValueError:
        return None


def infer_year(m: int, d: int, ref: date, direction: str) -> Optional[date]:
    """``future``: next occurrence on/after ``ref``. ``nearest``: closest to ``ref``
    (ties → the past one). None when no valid date exists (e.g. 2月30日)."""
    if direction == "future":
        for y in range(ref.year, ref.year + 9):
            dt = _valid_date(y, m, d)
            if dt is not None and dt >= ref:
                return dt
        return None
    best: Optional[date] = None
    for y in range(ref.year - 4, ref.year + 5):
        dt = _valid_date(y, m, d)
        if dt is None:
            continue
        if best is None or abs((dt - ref).days) < abs((best - ref).days) or \
                (abs((dt - ref).days) == abs((best - ref).days) and dt < best):
            best = dt
    return best


def _parse_time(line: str, pos: int) -> Tuple[Optional[str], int, Optional[str]]:
    m = _TIME_RE.match(line, pos)
    if not m:
        return None, pos, None
    hh = int(m.group(1))
    mm = int(m.group(2) or m.group(3) or 0)
    ampm = (m.group(4) or "").lower().replace(".", "")
    if ampm:
        if not 1 <= hh <= 12:
            return None, m.end(), "invalid_time"
        hh = (hh % 12) + (12 if ampm == "pm" else 0)
    if hh > 23 or mm > 59:
        return None, m.end(), "invalid_time"
    return f"{hh:02d}:{mm:02d}", m.end(), None


def _to_date_ref(ref: Any) -> Optional[date]:
    if ref is None:
        return None
    if isinstance(ref, datetime):
        return ref.date()
    if isinstance(ref, date):
        return ref
    try:
        return datetime.fromisoformat(str(ref).replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _line_date_spans(line: str) -> List[Dict[str, Any]]:
    taken: List[Tuple[int, int]] = []
    out: List[Dict[str, Any]] = []
    for kind, pat in _DATE_PATTERNS:
        for m in pat.finditer(line):
            s, e = m.span()
            if any(s < te and ts < e for ts, te in taken):
                continue
            taken.append((s, e))
            g = m.groups()
            y = mo = d = None
            ambiguous = False
            if kind == "ymd":
                nums = [x for x in g if x and x.isdigit()]
                y, mo, d = int(nums[0]), int(nums[1]), int(nums[2])
            elif kind == "dmy_name":
                d, mo, y = int(g[0]), _MONTHS[g[1][:3].lower()], int(g[2])
            elif kind == "mdy_name":
                mo, d, y = _MONTHS[g[0][:3].lower()], int(g[1]), int(g[2])
            elif kind == "num":
                a, b, y = int(g[0]), int(g[2]), int(g[3])
                if a > 12 and b <= 12:
                    d, mo = a, b
                elif b > 12 and a <= 12:
                    mo, d = a, b
                elif a == b:
                    mo = d = a
                else:
                    ambiguous = True
                    mo, d = a, b  # unused
            elif kind == "md_ja":
                mo, d = int(g[0]), int(g[1])
            elif kind == "md_name":
                mo, d = _MONTHS[g[0][:3].lower()], int(g[1])
            out.append({"start": s, "end": e, "kind": kind, "y": y, "m": mo, "d": d,
                        "ambiguous": ambiguous, "raw": m.group(0)})
    out.sort(key=lambda c: c["start"])
    return out


def find_dates(text: str, ref: Any = None, ref_basis: str = "email Date") -> List[Dict[str, Any]]:
    """All date candidates with role, confidence, basis and flags."""
    ref_date = _to_date_ref(ref)
    lines = norm(text).split("\n")
    per_line = [_line_date_spans(ln) for ln in lines]
    out: List[Dict[str, Any]] = []
    for i, ln in enumerate(lines):
        prev_end = 0
        for j, c in enumerate(per_line[i]):
            role, label = _zone_label(ln[prev_end:c["start"]], _DATE_CLASSES)
            if role is None and j == 0:
                k = i - 1
                while k >= 0 and not lines[k].strip():
                    k -= 1
                if k >= 0 and not per_line[k]:
                    role, label = _zone_label(lines[k], _DATE_CLASSES)
            time_s, tend, tflag = _parse_time(ln, c["end"])
            prev_end = max(c["end"], tend)
            flags: List[str] = [tflag] if tflag else []
            value: Optional[date] = None
            conf: Optional[str] = None
            basis = "explicit"
            if c["ambiguous"]:
                flags.append("ambiguous_date")
            elif c["y"] is None:
                direction = "future" if role in DEADLINE_ROLES else "nearest"
                if ref_date is None:
                    flags.append("year_unknown")
                    basis = "year not stated and no reference date"
                else:
                    value = infer_year(c["m"], c["d"], ref_date, direction)
                    if value is None:
                        flags.append("invalid_date")
                    else:
                        conf = "medium"
                        basis = (f"year inferred: {'next occurrence on/after' if direction == 'future' else 'nearest to'}"
                                 f" {ref_date.isoformat()} ({ref_basis})")
            else:
                value = _valid_date(c["y"], c["m"], c["d"])
                if value is None:
                    flags.append("invalid_date")
                else:
                    conf = "high"
            out.append({
                "date": value.isoformat() if value else None,
                "time": time_s if value else None,
                "role": role, "label": label, "confidence": conf, "basis": basis,
                "flags": flags, "line_no": i + 1, "excerpt": safe_excerpt(ln),
                "raw": c["raw"][:40],
            })
    return out


def pick_date(cands: List[Dict[str, Any]], roles: Sequence[Optional[str]]) -> Dict[str, Any]:
    """The single date for ``roles`` (tried in order; ``None`` = unlabeled).
    Several distinct dates for the same role → None + ``conflicting_dates``.
    Flags of rejected candidates of that role are carried."""
    for role in roles:
        same = [c for c in cands if c["role"] == role]
        if not same:
            continue
        flags = _dedup(f for c in same for f in c["flags"])
        valid = [c for c in same if c["date"]]
        dates = {c["date"] for c in valid}
        if len(dates) == 1:
            times = {c["time"] for c in valid if c["time"]}
            chosen = sorted(valid, key=lambda c: (c["confidence"] != "high", c["time"] is None))[0]
            time_s = chosen["time"]
            if len(times) > 1:
                flags.append("conflicting_times")
                time_s = None
            return {"date": chosen["date"], "time": time_s, "role": role, "label": chosen["label"],
                    "confidence": chosen["confidence"], "basis": chosen["basis"],
                    "excerpt": chosen["excerpt"], "line_no": chosen["line_no"], "flags": flags}
        if len(dates) > 1:
            flags.append("conflicting_dates")
        return {"date": None, "time": None, "role": role, "label": None, "confidence": None,
                "basis": None, "excerpt": same[0]["excerpt"], "line_no": same[0]["line_no"],
                "flags": _dedup(flags)}
    return {"date": None, "time": None, "role": None, "label": None, "confidence": None,
            "basis": None, "excerpt": None, "line_no": None, "flags": []}
