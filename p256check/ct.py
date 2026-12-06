"""Find a domain's host names in Certificate Transparency logs.

A homepage can pass while api., auth. or a regional site sits behind another CDN or CA and
fails. Every publicly trusted certificate is logged (Chrome requires it), so the logs list the
names a domain has certificates for. Two free search services read them: crt.sh (Sectigo) and
Cert Spotter (SSLMate). Only certificates still valid now count; wildcards become the parent
name.

The domain you ask about is sent to these services; nothing else is.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import __version__

UA = {"User-Agent": f"p256check/{__version__} (+https://github.com/MFaiqKhan/p256check)"}
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class CTError(Exception):
    pass


def _get(url: str, timeout: float, headers=None, tries=1):
    """GET JSON; retries (with a growing pause) on a gateway error or timeout, never on 429."""
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={**UA, **(headers or {})}),
                                        timeout=timeout) as r:
                return json.loads(r.read(64 * 1024 * 1024).decode("utf-8", "replace"))
        except Exception as e:    # urllib raises many kinds; all mean "this source did not answer"
            code = getattr(e, "code", None)
            err = CTError(f"{urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', None) or e}")
            if code == 429 or attempt == tries - 1 or (code is not None and code < 500):
                raise err
            time.sleep(3 * (attempt + 1))


def _valid(not_after: str | None, now: datetime) -> bool:
    if not not_after:
        return True
    try:
        d = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)) > now


def from_crtsh(domain: str, timeout=60.0) -> list[str]:
    now = datetime.now(timezone.utc)
    q = urllib.parse.quote(f"%.{domain}")
    rows = _get(f"https://crt.sh/?q={q}&output=json&exclude=expired", timeout, tries=3)
    names = []
    for r in rows if isinstance(rows, list) else []:
        if _valid(r.get("not_after"), now):
            names += (r.get("name_value") or "").split("\n") + [r.get("common_name") or ""]
    return names


def from_certspotter(domain: str, timeout=30.0, pages: int | None = None) -> list[str]:
    """Cert Spotter pages its answer (100 certificates a page); a page that fails after the first keeps
    what came before. Anonymous use allows about 10 requests an hour and every page is one, so only 5
    pages are read without CERTSPOTTER_API_KEY (a free account), 30 with it."""
    now = datetime.now(timezone.utc)
    key = os.environ.get("CERTSPOTTER_API_KEY")
    names, after = [], None
    for page in range(pages or (30 if key else 5)):
        url = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
               "&include_subdomains=true&expand=dns_names" + (f"&after={after}" if after else ""))
        try:
            rows = _get(url, timeout, {"Authorization": f"Bearer {key}"} if key else None, tries=2)
        except CTError:
            if page == 0:
                raise
            break
        if not isinstance(rows, list) or not rows:
            break
        for r in rows:
            if _valid(r.get("not_after"), now):
                names += r.get("dns_names") or []
        after = rows[-1].get("id")
    return names


def clean(names, domain: str) -> list[str]:
    """Host names under `domain` (wildcards become the parent name), apex and www first."""
    domain = domain.lower().rstrip(".")
    out = set()
    for n in names:
        n = n.strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if not n or not (n == domain or n.endswith("." + domain)) or len(n) > 253:
            continue
        if all(_LABEL.match(p) for p in n.split(".")):
            out.add(n)
    first = [h for h in (domain, "www." + domain) if h in out]
    return first + sorted(out - set(first), key=lambda h: (h.count("."), h))


def subdomains(domain: str, source: str = "auto", timeout=60.0) -> tuple[list[str], str]:
    """(host names, the sources that answered). 'auto' asks both services at once and joins the lists:
    neither is complete on its own (crt.sh returns a different, capped subset from one query to the
    next). Raises CTError when no source answers."""
    from concurrent.futures import ThreadPoolExecutor
    order = {"auto": ("certspotter", "crt.sh"), "crt.sh": ("crt.sh",), "certspotter": ("certspotter",)}[source]

    def one(s):
        try:
            return s, (from_crtsh(domain, timeout) if s == "crt.sh" else from_certspotter(domain, min(timeout, 30)))
        except CTError as e:
            return s, e
    with ThreadPoolExecutor(len(order)) as ex:
        got = list(ex.map(one, order))
    names = [n for _, r in got if not isinstance(r, CTError) for n in r]
    ok = [s for s, r in got if not isinstance(r, CTError)]
    if not ok:
        raise CTError("no Certificate Transparency search answered: " + "; ".join(str(r) for _, r in got))
    failed = [f"{s} did not answer ({str(r).split(': ', 1)[-1]}), so the list may be incomplete"
              for s, r in got if isinstance(r, CTError)]
    return clean(names, domain), " + ".join(ok) + "".join(f"; {f}" for f in failed)
