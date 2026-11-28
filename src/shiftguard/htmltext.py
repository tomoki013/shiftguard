"""Split HTML into visible and hidden text (DESIGN §3.2).

This is an APPROXIMATION of rendering, not a browser. Text is classified
hidden when it is inside, or is, any of the following (the documented subset):

- ``<script>``, ``<style>``, ``<template>``, ``<head>`` (incl. ``<title>``)
- HTML comments ``<!-- … -->``
- an element with the ``hidden`` attribute or ``aria-hidden="true"``
- inline ``style`` with ``display:none``, ``visibility:hidden|collapse``,
  ``font-size:0`` (any unit, e.g. ``0``, ``0px``, ``0.0em``), or
  ``opacity:0`` (an addition beyond the design list; cheap and common)
- text colour equal to the effective background colour, or a transparent
  text colour. Colours come from inline ``color`` / ``background`` /
  ``background-color`` and the legacy ``<font color>`` / ``bgcolor``
  attributes; the default is black text on a white background, so white text
  on the default background is hidden. Recognised colour syntax: #rgb,
  #rrggbb, #rrggbbaa, rgb()/rgba(), and a small set of named colours.

Not modelled (stated honestly): external/embedded stylesheets and classes,
positioning off-screen, clipping, tiny-but-nonzero fonts, overflow tricks,
z-index overlays, images of text. Hidden-ness from display/visibility/hidden
is inherited by all descendants; colour hiding is re-evaluated per element
(a child may set a visible colour again).

Block-level tags emit line breaks so visible text keeps its line structure for
the line-oriented extractors downstream.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

HIDDEN_TAGS = {"script", "style", "template", "head", "title"}
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
             "param", "source", "track", "wbr"}
BLOCK_TAGS = {"p", "div", "br", "tr", "li", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6",
              "section", "article", "header", "footer", "blockquote", "pre", "hr", "dd", "dt",
              "address", "center", "form", "fieldset", "tbody", "thead", "tfoot", "body", "html"}
CELL_TAGS = {"td", "th"}
IMPLIED_SIBLING_CLOSE = {"li", "tr", "option", "dt", "dd"}

NAMED = {
    "white": "#ffffff", "black": "#000000", "red": "#ff0000", "green": "#008000", "blue": "#0000ff",
    "yellow": "#ffff00", "gray": "#808080", "grey": "#808080", "silver": "#c0c0c0",
    "whitesmoke": "#f5f5f5", "snow": "#fffafa", "ivory": "#fffff0", "ghostwhite": "#f8f8ff",
    "navy": "#000080", "orange": "#ffa500", "purple": "#800080",
}
DEFAULT_COLOR = "#000000"
DEFAULT_BG = "#ffffff"
TRANSPARENT = "transparent"

_ZERO_RE = re.compile(r"^[+-]?0*(\.0*)?([a-z%]*)$")
_RGB_RE = re.compile(r"^rgba?\(\s*([\d.]+%?)\s*[, ]\s*([\d.]+%?)\s*[, ]\s*([\d.]+%?)\s*(?:[,/]\s*([\d.]+%?)\s*)?\)$")
MAX_DEPTH = 256


def parse_style(style: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for decl in style.split(";"):
        if ":" not in decl:
            continue
        k, v = decl.split(":", 1)
        v = v.strip().lower().replace("!important", "").strip()
        out[k.strip().lower()] = v
    return out


def _channel(v: str) -> int:
    if v.endswith("%"):
        return max(0, min(255, round(float(v[:-1]) * 2.55)))
    return max(0, min(255, round(float(v))))


def norm_color(value: Optional[str]) -> Optional[str]:
    """Normalise a CSS colour to '#rrggbb' or 'transparent'; None if unknown."""
    if not value:
        return None
    v = value.strip().lower()
    if v in ("transparent",):
        return TRANSPARENT
    if v in NAMED:
        return NAMED[v]
    if v.startswith("#"):
        h = v[1:]
        if re.fullmatch(r"[0-9a-f]{3,4}", h):
            if len(h) == 4 and h[3] == "0":
                return TRANSPARENT
            return "#" + "".join(c * 2 for c in h[:3])
        if re.fullmatch(r"[0-9a-f]{6}([0-9a-f]{2})?", h):
            if len(h) == 8 and h[6:] == "00":
                return TRANSPARENT
            return "#" + h[:6]
        return None
    m = _RGB_RE.match(v)
    if m:
        try:
            if m.group(4) is not None:
                a = m.group(4)
                alpha = float(a[:-1]) / 100 if a.endswith("%") else float(a)
                if alpha == 0:
                    return TRANSPARENT
            return "#%02x%02x%02x" % tuple(_channel(m.group(i)) for i in (1, 2, 3))
        except ValueError:
            return None
    return None


def _bg_from(style: Dict[str, str]) -> Optional[str]:
    if "background-color" in style:
        return norm_color(style["background-color"])
    if "background" in style:
        # first token that parses as a colour (shorthand may contain url(), etc.)
        for tok in re.split(r"\s+(?![^(]*\))", style["background"]):
            c = norm_color(tok)
            if c:
                return c
    return None


def _is_zero(v: str) -> bool:
    return bool(_ZERO_RE.match(v.strip())) and any(ch == "0" for ch in v)


@dataclass
class _Frame:
    tag: str
    hidden: bool          # inherited structural hiding
    color: str
    bg: str


@dataclass
class HtmlSplit:
    visible: str
    hidden: str
    reasons: Dict[str, int] = field(default_factory=dict)


class _Splitter(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: List[_Frame] = [_Frame("#root", False, DEFAULT_COLOR, DEFAULT_BG)]
        self.visible: List[str] = []
        self.hidden: List[str] = []
        self.reasons: Dict[str, int] = {}

    def _reason(self, r: str) -> None:
        self.reasons[r] = self.reasons.get(r, 0) + 1

    def _frame_for(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> _Frame:
        parent = self.stack[-1]
        a = {k.lower(): (v or "") for k, v in attrs}
        hidden = parent.hidden
        if tag in HIDDEN_TAGS:
            hidden = True
            self._reason(f"tag_{tag}")
        if "hidden" in a:
            hidden = True
            self._reason("hidden_attr")
        if a.get("aria-hidden", "").strip().lower() == "true":
            hidden = True
            self._reason("aria_hidden")
        style = parse_style(a.get("style", ""))
        if style.get("display", "").startswith("none"):
            hidden = True
            self._reason("display_none")
        if style.get("visibility") in ("hidden", "collapse"):
            hidden = True
            self._reason("visibility_hidden")
        if "font-size" in style and _is_zero(style["font-size"]):
            hidden = True
            self._reason("font_size_0")
        if "opacity" in style and _is_zero(style["opacity"]):
            hidden = True
            self._reason("opacity_0")
        color = norm_color(style.get("color")) or norm_color(a.get("color") if tag == "font" else None) \
            or parent.color
        bg = _bg_from(style) or norm_color(a.get("bgcolor")) or parent.bg
        if bg == TRANSPARENT:
            bg = parent.bg  # transparent background shows the parent's
        return _Frame(tag, hidden, color, bg)

    # parser callbacks ---------------------------------------------------
    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in BLOCK_TAGS:
            self._emit_break()
        elif tag in CELL_TAGS:
            self._emit(" ")
        if tag in VOID_TAGS:
            return
        # Minimal implied end tags (browsers auto-close these). Without this an
        # unclosed hidden <p> would wrongly hide every following paragraph.
        top = self.stack[-1].tag
        if (top == "p" and tag in BLOCK_TAGS) or (tag == top and tag in IMPLIED_SIBLING_CLOSE):
            self.stack.pop()
        elif tag in ("td", "th") and top in ("td", "th"):
            self.stack.pop()
        if len(self.stack) >= MAX_DEPTH:
            return  # pathological nesting: stop growing, text keeps parent's class
        self.stack.append(self._frame_for(tag, attrs))

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag in BLOCK_TAGS:
            self._emit_break()

    def handle_endtag(self, tag):
        tag = tag.lower()
        # pop to the matching open tag; ignore stray end tags
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break
        if tag in BLOCK_TAGS:
            self._emit_break()

    def handle_data(self, data):
        if not data:
            return
        f = self.stack[-1]
        if f.hidden:
            self.hidden.append(data)
        elif data.strip() and (f.color == TRANSPARENT or f.color == f.bg):
            self._reason("color_matches_background" if f.color != TRANSPARENT else "color_transparent")
            self.hidden.append(data)
        else:
            self.visible.append(data)

    def handle_comment(self, data):
        if data.strip():
            self._reason("comment")
            self.hidden.append(" " + data + " ")

    def _emit(self, s: str) -> None:
        self.visible.append(s)

    def _emit_break(self) -> None:
        self.visible.append("\n")
        if self.hidden and not self.hidden[-1].endswith("\n"):
            self.hidden.append("\n")


def _tidy(parts: List[str]) -> str:
    text = "".join(parts)
    lines = [re.sub(r"[ \t ]+", " ", ln).strip() for ln in text.split("\n")]
    out: List[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return "\n".join(out).strip()


def split_html(html: str) -> HtmlSplit:
    p = _Splitter()
    try:
        p.feed(html)
        p.close()
    except Exception:  # HTMLParser is lenient; be defensive anyway
        p.reasons["parse_error"] = p.reasons.get("parse_error", 0) + 1
    return HtmlSplit(visible=_tidy(p.visible), hidden=_tidy(p.hidden), reasons=p.reasons)
