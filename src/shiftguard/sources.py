"""Source listing + capped fetch (DESIGN §1 data flow).

``list_items`` returns ``.eml`` files in INBOX_DIR sorted by name (regular
files only; symlinks are listed but the policy gate resolves realpaths, so a
link pointing outside the inbox is denied at read time).

``fetch`` reads through the dispatcher (``read_item_bytes``, READ_SOURCE), so
the MAX_ITEM_BYTES cap is enforced BEFORE any parsing: an oversized item comes
back with ``data=None, oversized=True`` and is never handed to the parser.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

from . import tools
from .models import Item


def list_items(inbox_dir: str, max_item_bytes: int = 0) -> List[Item]:
    try:
        names = sorted(os.listdir(inbox_dir))
    except FileNotFoundError:
        return []
    out: List[Item] = []
    for name in names:
        if not name.lower().endswith(".eml") or name.startswith("."):
            continue
        path = os.path.join(inbox_dir, name)
        try:
            st = os.stat(path)
        except OSError:
            continue
        if not os.path.isfile(path):
            continue
        out.append(Item(name=name, path=path, size=st.st_size,
                        oversized=bool(max_item_bytes) and st.st_size > max_item_bytes))
    return out


def fetch(item: Item, ctx) -> Dict[str, Any]:
    """Returns the read_item_bytes result: {path, size, sha256, oversized, data}."""
    res = tools.run("read_item_bytes", {"path": item.path}, ctx)
    item.size = res["size"]
    item.oversized = res["oversized"]
    return res
