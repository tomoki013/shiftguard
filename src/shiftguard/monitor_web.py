"""Live monitor — a SEPARATE process from the agent (DESIGN §3.5).

``shiftguard.py monitor`` serves on 127.0.0.1 only (never configurable to
0.0.0.0):

- ``GET /``        one self-contained page that polls ``/status`` every 500 ms.
- ``GET /status``  ``{"status": <run/status.json or null>, "latch": <STOP info>}``.
- ``POST /stop``   latches the kill switch via ``killswitch.stop("web monitor")``.
                   The ONLY endpoint that writes anything.

Request hygiene: every request must carry a localhost ``Host`` header
(defeats DNS rebinding); ``POST /stop`` additionally requires a localhost
``Origin`` (defeats cross-site form posts). The page is built with
``html.escape`` for every server-side value and renders all status data via
``textContent`` — never innerHTML — so email-derived strings cannot inject
markup. A heartbeat older than 5 s shows STALE (agent hung or gone).
"""

from __future__ import annotations

import html
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple

from . import killswitch
from .status import read_status

BIND_HOST = "127.0.0.1"
LOCAL_HOSTNAMES = ("127.0.0.1", "localhost")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>ShiftGuard monitor</title>
<style nonce="{nonce}">
body{{font-family:system-ui,sans-serif;margin:1.2rem;background:#111;color:#eee}}
h1{{font-size:1.2rem;margin:0 0 .6rem}}
#state{{font-size:2rem;font-weight:700;padding:.2rem .6rem;border-radius:.3rem;display:inline-block}}
.RUNNING{{background:#1d5e2b}} .KILLED{{background:#8b1a1a}} .DONE{{background:#2a4d7a}}
.STALE{{background:#7a5d00}} .IDLE,.STARTING,.FAILED{{background:#444}}
table{{border-collapse:collapse;margin:.5rem 0;font-size:.85rem}}
td,th{{border:1px solid #333;padding:.15rem .5rem;text-align:left}}
.DENIED{{color:#ff7b7b;font-weight:700}} .ERROR{{color:#ffb347}}
button{{font-size:1.4rem;padding:.4rem 1.4rem;background:#c62828;color:#fff;border:0;border-radius:.3rem;cursor:pointer}}
#latch{{color:#ff7b7b;font-weight:700}} .muted{{color:#999}}
</style></head><body>
<h1>ShiftGuard monitor <span class="muted">(port {port}, polling every 500 ms)</span></h1>
<div><span id="state" class="IDLE">IDLE</span> <button id="stop">STOP</button>
<span id="stopmsg" class="muted"></span></div>
<p id="latch"></p>
<p>Task: <span id="task" class="muted">—</span> · heartbeat <span id="hb" class="muted">—</span>
· run <span id="run" class="muted">—</span></p>
<table id="counts"></table>
<h2 style="font-size:1rem">Last tool calls</h2><table id="tools"></table>
<h2 style="font-size:1rem">Last decisions</h2><table id="decisions"></table>
<script nonce="{nonce}">
"use strict";
function cell(tr, text, cls) {{ const td = document.createElement("td"); td.textContent = String(text ?? ""); if (cls) td.className = cls; tr.appendChild(td); }}
function rows(id, list, cols) {{
  const t = document.getElementById(id); t.replaceChildren();
  const h = document.createElement("tr"); cols.forEach(c => {{ const th = document.createElement("th"); th.textContent = c; h.appendChild(th); }}); t.appendChild(h);
  (list || []).slice().reverse().forEach(r => {{ const tr = document.createElement("tr"); cols.forEach(c => cell(tr, c === "ts" ? new Date(r[c]*1000).toLocaleTimeString() : r[c], c === "outcome" ? r[c] : null)); t.appendChild(tr); }});
}}
async function poll() {{
  try {{
    const r = await fetch("/status", {{cache: "no-store"}}); const j = await r.json();
    const s = j.status, latch = j.latch;
    let state = s ? s.state : "IDLE";
    const age = s ? (Date.now()/1000 - s.heartbeat) : 0;
    if (s && (state === "RUNNING" || state === "STARTING") && age > 5) state = "STALE";
    const el = document.getElementById("state"); el.textContent = state; el.className = state;
    document.getElementById("latch").textContent = latch && latch.latched ? ("STOP latched since " + latch.ts + " (" + latch.reason + ") — run `shiftguard.py resume` to clear") : "";
    document.getElementById("hb").textContent = s ? (age.toFixed(1) + " s ago") : "—";
    document.getElementById("run").textContent = s ? s.run_id : "—";
    const t = s && s.current_task; document.getElementById("task").textContent = t ? (t.stage + " · " + t.subject) : "—";
    const c = document.getElementById("counts"); c.replaceChildren();
    if (s) {{ const h = document.createElement("tr"), v = document.createElement("tr");
      Object.entries(s.counts).forEach(([k, n]) => {{ cell(h, k); cell(v, n); }}); c.appendChild(h); c.appendChild(v); }}
    rows("tools", s && s.last_tool_calls, ["ts", "tool", "class", "outcome", "detail"]);
    rows("decisions", s && s.last_decisions, ["ts", "kind", "decision", "reason"]);
  }} catch (e) {{ const el = document.getElementById("state"); el.textContent = "MONITOR ERROR"; el.className = "STALE"; }}
}}
document.getElementById("stop").addEventListener("click", async () => {{
  const r = await fetch("/stop", {{method: "POST"}}); const j = await r.json();
  document.getElementById("stopmsg").textContent = j.ok ? "STOP written" : ("refused: " + j.error);
}});
setInterval(poll, 500); poll();
</script></body></html>
"""


def _host_ok(value: Optional[str], port: int) -> bool:
    if not value:
        return False
    return value in {f"{h}:{port}" for h in LOCAL_HOSTNAMES} | set(LOCAL_HOSTNAMES if port == 80 else ())


def _origin_ok(value: Optional[str], port: int) -> bool:
    return value in {f"http://{h}:{port}" for h in LOCAL_HOSTNAMES}


def make_handler(cfg, port: int):
    run_dir, status_file = cfg.run_dir, cfg.status_file

    class Handler(BaseHTTPRequestHandler):
        server_version = "ShiftGuardMonitor"
        sys_version = ""

        def log_message(self, fmt, *args):  # quiet; the agent's trace is the audit log
            pass

        def _send(self, code: int, body: bytes, ctype: str, extra: Tuple[Tuple[str, str], ...] = ()) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _check_host(self) -> bool:
            if not _host_ok(self.headers.get("Host"), port):
                self._json(403, {"ok": False, "error": "non-local Host header"})
                return False
            return True

        def do_GET(self):  # noqa: N802
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0]
            if path == "/":
                nonce = secrets.token_urlsafe(16)
                body = PAGE.format(nonce=html.escape(nonce), port=html.escape(str(port))).encode("utf-8")
                csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
                self._send(200, body, "text/html; charset=utf-8", (("Content-Security-Policy", csp),))
            elif path == "/status":
                self._json(200, {"status": read_status(status_file), "latch": killswitch.status(run_dir)})
            else:
                self._json(404, {"ok": False, "error": "not found"})

        def do_POST(self):  # noqa: N802
            # Peer check first: Host/Origin are caller-controlled headers;
            # the connection itself must come from this machine.
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                self._json(403, {"ok": False, "error": "non-local peer"})
                return
            if not self._check_host():
                return
            if self.path.split("?", 1)[0] != "/stop":
                self._json(404, {"ok": False, "error": "not found"})
                return
            if not _origin_ok(self.headers.get("Origin"), port):
                self._json(403, {"ok": False, "error": "missing or non-local Origin"})
                return
            info = killswitch.stop(run_dir, "web monitor", tz=cfg.tz)
            self._json(200, {"ok": True, **info})

        def _deny(self):
            self._json(405, {"ok": False, "error": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = _deny  # noqa: N815

    return Handler


def make_server(cfg, port: Optional[int] = None) -> ThreadingHTTPServer:
    port = cfg.monitor_port if port is None else port
    srv = ThreadingHTTPServer((BIND_HOST, port), make_handler(cfg, port))
    srv.daemon_threads = True
    # port 0 → ephemeral (tests): rebuild the handler with the real port
    if port == 0:
        real = srv.server_address[1]
        srv.RequestHandlerClass = make_handler(cfg, real)
    return srv


def serve(cfg, port: Optional[int] = None) -> int:
    srv = make_server(cfg, port)
    print(f"ShiftGuard monitor on http://{BIND_HOST}:{srv.server_address[1]}/  (Ctrl-C to quit)")
    try:
        srv.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
