""".eml bytes → NormalizedItem (DESIGN §1, §3.2).

- Parsed with ``email`` + ``policy.default``. ``normalize`` NEVER raises for
  bad input: anything wrong becomes ``status="broken"`` with a reason in
  ``errors`` so the pipeline can route the item to review.
- Headers kept: From, To, Subject, Date, Message-ID (+ derived ``date_iso``,
  ``from_addr``, ``from_name``, ``from_domain``). Message-ID is metadata only;
  identity is the content sha256.
- Body: the first inline ``text/plain`` part is preferred. If there is none,
  the first inline ``text/html`` part is split by ``htmltext`` into visible and
  hidden text. When both exist, the plain part is the visible text and the
  HTML part's hidden text is still collected into ``hidden_text`` — detector
  input only, never extraction input. (Small extension of the design's
  "else HTML": hidden HTML payloads alongside a clean plain part are a known
  trick and cost nothing to collect.)
- Caps: at most 50 MIME parts and 10 levels of nesting; exceeding either
  makes the item broken (nothing partially parsed is trusted).
- Charsets: a declared charset that is unknown, or bytes that do not decode
  strictly, make the item broken; text is still decoded with replacement so
  the subject can be shown in review. A missing charset is tried as UTF-8.
  ``shift_jis`` aliases map to ``cp932`` (the real-world superset).
- Attachments → metadata only ``{name, type, size}``. The filename is
  sanitised display text and is never used to build a path.
- Text normalisation: CRLF → LF, NFKC, zero-width/bidi controls stripped
  and counted (``zwc_count``), other C0/C1 controls removed, runs of
  horizontal whitespace collapsed, blank-line runs collapsed.
"""

from __future__ import annotations

import codecs
import email
import email.utils
import hashlib
import re
import unicodedata
from email import policy as email_policy
from email.message import Message
from typing import Dict, List, Optional, Tuple

from .htmltext import split_html
from .models import NormalizedItem

MAX_PARTS = 50
MAX_DEPTH = 10
MAX_HEADER_CHARS = 1000
MAX_FILENAME_CHARS = 200

# zero-width, joiners, bidi embeddings/overrides/isolates, BOM, soft hyphen,
# Mongolian vowel separator, Arabic letter mark, Hangul fillers.
ZW_CHARS = (
    set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2060, 0x2065))
    | set(range(0x2066, 0x206A)) | {0xFEFF, 0x180E, 0x00AD, 0x061C, 0x115F, 0x1160, 0x3164, 0xFFA0}
)
_ZW_TABLE = {cp: None for cp in ZW_CHARS}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_HSPACE_RE = re.compile(r"[ \t  - 　]+")

CHARSET_ALIASES = {"shift_jis": "cp932", "shift-jis": "cp932", "sjis": "cp932", "x-sjis": "cp932",
                   "windows-31j": "cp932", "ms_kanji": "cp932"}

HEADER_FIELDS = (("from", "From"), ("to", "To"), ("subject", "Subject"), ("date", "Date"),
                 ("message_id", "Message-ID"))


class _CapExceeded(Exception):
    pass


def count_zw(s: str) -> int:
    return sum(1 for ch in s if ord(ch) in ZW_CHARS)


def clean_text(s: str, multiline: bool = True) -> Tuple[str, int]:
    """NFKC + strip zero-width/bidi (counted) + strip controls + collapse spaces."""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = unicodedata.normalize("NFKC", s)
    zw = count_zw(s)
    s = s.translate(_ZW_TABLE)
    s = s.replace("\t", " ")
    s = _CTRL_RE.sub("", s)
    if not multiline:
        return _HSPACE_RE.sub(" ", s.replace("\n", " ")).strip(), zw
    lines = [_HSPACE_RE.sub(" ", ln).strip() for ln in s.split("\n")]
    out: List[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip(), zw


def _decode_part(part: Message, errors: List[str]) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception as e:  # noqa: BLE001
        errors.append(f"payload_error:{type(e).__name__}")
        return ""
    if payload is None:
        return ""
    if isinstance(payload, str):  # defensive; decode=True normally yields bytes
        payload = payload.encode("utf-8", "replace")
    declared = None
    try:
        declared = part.get_content_charset()
    except Exception:  # noqa: BLE001
        errors.append("charset_header_error")
    cs = (declared or "utf-8").strip().lower()
    cs = CHARSET_ALIASES.get(cs, cs)
    try:
        codecs.lookup(cs)
    except LookupError:
        errors.append(f"unknown_charset:{cs[:40]}")
        return payload.decode("utf-8", "replace")
    try:
        return payload.decode(cs)
    except UnicodeDecodeError:
        errors.append(f"charset_error:{cs[:40]}")
        return payload.decode(cs, "replace")


def _header(msg: Message, name: str, errors: List[str]) -> Optional[str]:
    try:
        v = msg.get(name)
        if v is None:
            return None
        return str(v)
    except Exception as e:  # noqa: BLE001 — malformed header must not escape
        errors.append(f"header_error:{name.lower()}:{type(e).__name__}")
        return None


def _filename(part: Message) -> Optional[str]:
    try:
        fn = part.get_filename()
    except Exception:  # noqa: BLE001
        return "(unreadable filename)"
    if fn is None:
        return None
    return clean_text(str(fn), multiline=False)[0][:MAX_FILENAME_CHARS]


def _walk(msg: Message) -> Tuple[List[Tuple[Message, int]], int]:
    """Flatten the MIME tree depth-first with caps. Returns (leaves, part_count)."""
    leaves: List[Tuple[Message, int]] = []
    count = 0
    stack: List[Tuple[Message, int]] = [(msg, 0)]
    while stack:
        part, depth = stack.pop()
        count += 1
        if count > MAX_PARTS:
            raise _CapExceeded("part_cap_exceeded")
        if depth > MAX_DEPTH:
            raise _CapExceeded("nesting_cap_exceeded")
        if part.is_multipart():
            children = part.get_payload()
            if isinstance(children, list):
                for child in reversed(children):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
        else:
            leaves.append((part, depth))
    return leaves, count


def normalize(raw: Optional[bytes], ref: Optional[str] = None, sha256: Optional[str] = None,
              size: Optional[int] = None, oversized: bool = False) -> NormalizedItem:
    """Never raises on bad input; returns a NormalizedItem with a status."""
    if sha256 is None:
        sha256 = hashlib.sha256(raw or b"").hexdigest()
    item = NormalizedItem(sha256=sha256, raw_bytes_ref=ref,
                          size=size if size is not None else len(raw or b""))
    if oversized or raw is None:
        item.status = "oversized"
        item.errors.append("oversized: not parsed")
        return item
    errors: List[str] = []
    try:
        msg = email.message_from_bytes(raw, policy=email_policy.default)
    except Exception as e:  # noqa: BLE001
        item.status = "broken"
        item.errors.append(f"parse_error:{type(e).__name__}")
        return item

    try:
        has_headers = bool(msg.keys())
    except Exception:  # noqa: BLE001
        has_headers = False
    if not has_headers:
        errors.append("no_headers")

    zw_total = 0
    headers: Dict[str, Optional[str]] = {}
    for key, name in HEADER_FIELDS:
        v = _header(msg, name, errors)
        if v is not None:
            v, zw = clean_text(v, multiline=False)
            zw_total += zw
            v = v[:MAX_HEADER_CHARS]
        headers[key] = v
    headers["date_iso"] = None
    if headers.get("date"):
        try:
            dt = email.utils.parsedate_to_datetime(headers["date"])
            headers["date_iso"] = dt.isoformat() if dt.tzinfo else None
            if dt.tzinfo is None:
                errors.append("defect:date_without_timezone")
        except (TypeError, ValueError, IndexError, OverflowError):
            errors.append("defect:unparseable_date")
    from_name, from_addr = email.utils.parseaddr(headers.get("from") or "")
    headers["from_name"] = from_name or None
    headers["from_addr"] = from_addr.lower() or None
    headers["from_domain"] = from_addr.rsplit("@", 1)[1].lower() if "@" in from_addr else None
    item.headers = headers
    item.message_id = headers.get("message_id")

    try:
        for d in getattr(msg, "defects", []) or []:
            errors.append(f"defect:{type(d).__name__}")
    except Exception:  # noqa: BLE001
        pass

    plain: Optional[str] = None
    html: Optional[str] = None
    try:
        leaves, item.part_count = _walk(msg)
        for part, _depth in leaves:
            try:
                ctype = part.get_content_type()
                disp = part.get_content_disposition()
            except Exception:  # noqa: BLE001
                ctype, disp = "application/octet-stream", "attachment"
            fname = _filename(part)
            if disp == "attachment" or fname is not None or not ctype.startswith("text/") \
                    or ctype not in ("text/plain", "text/html"):
                try:
                    body = part.get_payload(decode=True) or b""
                except Exception:  # noqa: BLE001
                    body = b""
                item.attach_meta.append({"name": fname, "type": ctype[:100], "size": len(body)})
                continue
            if ctype == "text/plain" and plain is None:
                plain = _decode_part(part, errors)
            elif ctype == "text/html" and html is None:
                html = _decode_part(part, errors)
    except _CapExceeded as e:
        errors.append(str(e))
        plain = html = None
        item.attach_meta = []
    except Exception as e:  # noqa: BLE001
        errors.append(f"mime_error:{type(e).__name__}")

    hidden_parts: List[str] = []
    if html is not None:
        split = split_html(html)
        item.hidden_reasons = split.reasons
        if split.hidden:
            hidden_parts.append(split.hidden)
        if plain is None:
            plain = split.visible
            item.body_source = "text/html"
        else:
            item.body_source = "text/plain"
    elif plain is not None:
        item.body_source = "text/plain"

    if plain is not None:
        item.visible_text, zw = clean_text(plain)
        zw_total += zw
    if hidden_parts:
        item.hidden_text, zw = clean_text("\n".join(hidden_parts))
        zw_total += zw
    item.zwc_count = zw_total
    item.errors = errors
    if any(not e.startswith("defect:") for e in errors):
        item.status = "broken"
    return item
