"""Plain dataclasses shared across the pipeline. All are JSON-serialisable via
``to_dict()`` and rebuildable via ``from_dict()`` (unknown keys are ignored so
older/newer state files still load).

Money is always integer minor units (``amount_minor``) + ISO currency; an
unknown amount is ``None`` — never 0.
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional, Type, TypeVar

T = TypeVar("T", bound="_Serializable")


class _Serializable:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]

    @classmethod
    def from_dict(cls: Type[T], data: Dict[str, Any]) -> T:
        names = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        return cls(**{k: copy.deepcopy(v) for k, v in data.items() if k in names})


@dataclass
class Item(_Serializable):
    """A source file as listed by sources.py (before reading)."""
    name: str
    path: str
    size: int
    oversized: bool = False


@dataclass
class NormalizedItem(_Serializable):
    """Output of mime.normalize(). Identity is ``sha256`` of the raw bytes."""
    sha256: str
    message_id: Optional[str] = None
    headers: Dict[str, Optional[str]] = field(default_factory=dict)
    visible_text: str = ""
    hidden_text: str = ""
    attach_meta: List[Dict[str, Any]] = field(default_factory=list)
    raw_bytes_ref: Optional[str] = None
    zwc_count: int = 0
    status: str = "ok"            # ok | broken | oversized
    errors: List[str] = field(default_factory=list)
    hidden_reasons: Dict[str, int] = field(default_factory=dict)
    body_source: str = "none"     # text/plain | text/html | none
    part_count: int = 0
    size: int = 0


@dataclass
class LedgerEntry(_Serializable):
    id: str
    source_sha: str
    date: Optional[str] = None
    merchant: Optional[str] = None
    amount_minor: Optional[int] = None
    currency: Optional[str] = None
    currency_assumed: bool = False
    category: str = "uncategorized"
    receipt_no: Optional[str] = None
    message_id: Optional[str] = None      # metadata only; identity is source_sha
    status: str = "ok"            # ok | needs_review | duplicate
    flags: List[str] = field(default_factory=list)
    tainted: bool = False
    confidence: Dict[str, str] = field(default_factory=dict)
    evidence: Dict[str, str] = field(default_factory=dict)


@dataclass
class Obligation(_Serializable):
    id: str
    source_sha: str
    kind: str                     # bill | card_statement | renewal
    payee: Optional[str] = None
    amount_minor: Optional[int] = None
    currency: Optional[str] = None
    currency_assumed: bool = False
    due_date: Optional[str] = None
    due_time: Optional[str] = None
    payment_method: str = "unknown"   # unknown | direct_debit | bank_transfer | card | ...
    cancel_by: Optional[str] = None
    status: str = "open"          # open | disputed | needs_review | handled | dismissed
    sender_domain: Optional[str] = None
    message_id: Optional[str] = None      # metadata only; identity is source_sha
    flags: List[str] = field(default_factory=list)
    tainted: bool = False
    confidence: Dict[str, str] = field(default_factory=dict)
    evidence: Dict[str, str] = field(default_factory=dict)


@dataclass
class ApprovalItem(_Serializable):
    id: str
    kind: str                     # pay_bill | review_quarantine | review_duplicate | review_conflict | ...
    title: str                    # plain text; includes action_by for HIGH+ deadline warnings
    reason: str
    ref_id: Optional[str] = None
    source_sha: Optional[str] = None
    severity: str = "INFO"
    action_by: Optional[str] = None
    status: str = "pending"       # pending | handled | dismissed | needs_follow_up
    created_at: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    key: Optional[str] = None     # stable identity (kind:target) — the A-NNNN id is reused for it
    why: List[str] = field(default_factory=list)          # rule ids / flags / policy reasons
    evidence: Dict[str, Any] = field(default_factory=dict)  # {record_ids, item_sha}
    risk: str = "INFO"            # INFO | MEDIUM | HIGH | CRITICAL


@dataclass
class Proposal(_Serializable):
    id: str
    action: str                   # write_reminder_ics | write_draft_message | record_note | request_payment | ...
    target_id: Optional[str] = None
    args: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    source_sha: Optional[str] = None
    flags: List[str] = field(default_factory=list)       # record policy flags passed to authorize()
