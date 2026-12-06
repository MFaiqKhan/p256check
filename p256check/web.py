"""The live checker behind the scoreboard page: GET /api/check?host=example.com

Public hosts only (no private, loopback or link-local addresses, for the host
and for AIA fetches), port 443 only, a per-client and a global rate limit, and
a 10-minute cache per host. Used by `p256check serve` and by api/check.py on
Vercel.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
from collections import deque
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from . import p256

CACHE_SECONDS = 600
PER_CLIENT = (8, 60)      # requests per seconds
GLOBAL = (120, 60)
_cache: dict[str, tuple[float, dict]] = {}
_hits: dict[str, deque] = {}
_all: deque = deque()
_lock = threading.Lock()
_busy = threading.BoundedSemaphore(int(os.environ.get("P256CHECK_WEB_CONCURRENCY", "6")))


def _allow(client: str) -> bool:
    now = time.monotonic()
    with _lock:
        q = _hits.setdefault(client, deque())
        for d, (n, win) in ((q, PER_CLIENT), (_all, GLOBAL)):
            while d and now - d[0] > win:
                d.popleft()
            if len(d) >= n:
                return False
        q.append(now)
        _all.append(now)
        if len(_hits) > 10000:
            _hits.clear()
    return True


def handle(query: str, client: str) -> tuple[int, dict]:
    """(HTTP status, JSON body) for a query string such as 'host=example.com'."""
    q = urllib.parse.parse_qs(query)
    raw = (q.get("host") or [""])[0]
    try:
        host, port = p256.split_target(raw)
    except p256.CheckError as e:
        return 400, {"error": str(e)}
    if port != 443:
        return 400, {"error": "only port 443 is checked here; use the command line for other ports"}
    now = time.time()
    with _lock:
        hit = _cache.get(host)
    if hit and now - hit[0] < CACHE_SECONDS:
        return 200, dict(hit[1], cached=True)
    if not _allow(client):
        return 429, {"error": "too many checks; try again in a minute"}
    if not _busy.acquire(timeout=20):
        return 503, {"error": "busy; try again shortly"}
    try:
        body = p256.row(p256.check(host, timeout=6.0, public_only=True, extras=True))
    except p256.CheckError as e:
        return 200, {"host": host, "status": "error", "error": str(e)}
    except Exception as e:  # a malformed certificate must not take the service down
        return 200, {"host": host, "status": "error", "error": f"could not read this server's chain ({type(e).__name__})"}
    finally:
        _busy.release()
    with _lock:
        _cache[host] = (now, body)
        if len(_cache) > 5000:
            _cache.clear()
    return 200, body


def respond(h, status: int, body: dict):
    data = json.dumps(body).encode()
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.send_header("Access-Control-Allow-Origin", os.environ.get("P256CHECK_CORS", "*"))
    h.send_header("Cache-Control", "public, max-age=300" if status == 200 else "no-store")
    h.send_header("Content-Length", str(len(data)))
    h.end_headers()
    h.wfile.write(data)


def client_of(h) -> str:
    fwd = h.headers.get("X-Forwarded-For") if os.environ.get("P256CHECK_TRUST_PROXY") else None
    return (fwd.split(",")[0].strip() if fwd else h.client_address[0])


def serve(site_dir: str, port: int, bind: str = "127.0.0.1"):
    """The page from site_dir plus /api/check, on one port."""
    class H(SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=site_dir, **k)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/api/check":
                return respond(self, *handle(u.query, client_of(self)))
            if u.path == "/config.js" and os.environ.get("P256CHECK_LOCAL_API", "1") == "1":
                # point the page at this server's own checker
                with open(os.path.join(site_dir, "config.js"), "rb") as fh:
                    js = fh.read().replace(b'api: "",', b'api: "/api/check",')
                self.send_response(200)
                self.send_header("Content-Type", "text/javascript")
                self.send_header("Content-Length", str(len(js)))
                self.end_headers()
                return self.wfile.write(js)
            return super().do_GET()

        def log_message(self, fmt, *args):
            pass

    httpd = ThreadingHTTPServer((bind, port), H)
    print(f"Serving {site_dir} and /api/check on http://{bind}:{port}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
