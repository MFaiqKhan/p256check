"""Vercel Python function: GET /api/check?host=example.com (see p256check/web.py)."""
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from p256check import web  # noqa: E402

os.environ.setdefault("P256CHECK_TRUST_PROXY", "1")   # Vercel sets X-Forwarded-For


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        web.respond(self, *web.handle(urllib.parse.urlsplit(self.path).query, web.client_of(self)))
