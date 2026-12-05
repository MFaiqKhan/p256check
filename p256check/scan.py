"""Walk a path and send every file to the right layer."""
from __future__ import annotations

import os
import re
import time

from . import artifacts, binary, deps, source
from .lexer import SLASH_COMMENT, HASH_COMMENT
from .model import Finding, merge

SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".idea", ".vscode",
             ".gradle", ".next", "dist-newstyle"}
VENDOR_DIRS = {"node_modules", "vendor", "site-packages", ".venv", "venv", "env", "third_party", "target",
               "build", "dist", "bower_components", "Pods"}
CODE_EXT = source.CODE
CERT_EXT = {"pem", "crt", "cer", "key", "pub", "csr", "der", "p7b"}
MAX_TEXT = 4 * 1024 * 1024
MAX_BIN = 512 * 1024 * 1024


def _ext(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def scan_bytes(label: str, data: bytes, depth: int = 0, opts=None) -> list[Finding]:
    """Scan one file's bytes. `label` is the path shown in the report."""
    found = _scan_bytes(label, data, depth, opts)
    if source.context_of(label) == "test":
        for f in found:
            if f.context == "code":
                f.context = "test"
    return found


def _scan_bytes(label: str, data: bytes, depth: int = 0, opts=None) -> list[Finding]:
    opts = opts or {}
    name = label.rsplit("/", 1)[-1]
    ext = _ext(name)
    out: list[Finding] = []
    head = data[:8]

    kind = binary.binary_kind(head)
    if kind == "Mach-O/Java" and ext == "class":
        return binary.scan_class(label, data)
    if kind:
        return binary.scan_binary(label, data) if opts.get("binaries", True) else []
    if head[:4] == b"PK\x03\x04" or label.lower().endswith((".tgz", ".tar.gz", ".tar")):
        if depth >= 2 or not opts.get("archives", True):
            return []
        for member, blob in binary.iter_archive(label, data):
            out += scan_bytes(member, blob, depth + 1, opts)
        return out
    if ext in ("der", "cer", "crt") and data[:1] == b"\x30":
        return artifacts.scan_der(label, data)
    if len(data) > MAX_TEXT or b"\x00" in data[:4096]:
        return []
    if b"-----BEGIN " in data:
        out += artifacts.scan_pem(label, data)
    text = data.decode("utf-8", "replace")
    if deps.is_lockfile(name):
        out += deps.scan_lockfile(label, text)
        if name.lower() in ("package.json", "pyproject.toml", "cargo.toml", "build.gradle", "build.gradle.kts",
                            "pom.xml") or name.endswith(".csproj"):
            pass
        return out
    if ext in CODE_EXT:
        out += source.scan_source(label, text, ext)
    elif ext == "pub" or name in ("authorized_keys", "known_hosts") or "ssh-" in text[:2000]:
        out += artifacts.scan_ssh_pubkeys(label, text)
    if (name in artifacts.CONFIG_NAMES or ext in artifacts.CONFIG_EXT or name.endswith("_config")
            or re.match(r"(?:sshd?_config|.*\.conf)$", name)):
        out += artifacts.scan_config(label, text)
    return out


def scan_path(root: str, opts=None, progress=None) -> tuple[list[Finding], dict]:
    opts = opts or {}
    t0 = time.time()
    stats = {"files": 0, "bytes": 0, "skipped_vendor_dirs": 0, "errors": 0}
    findings: list[Finding] = []
    root = os.path.abspath(root)

    def rel(p):
        r = os.path.relpath(p, root) if os.path.isdir(root) else os.path.basename(p)
        return r.replace(os.sep, "/")

    def one(p):
        try:
            size = os.path.getsize(p)
            if size == 0 or size > MAX_BIN:
                return
            with open(p, "rb") as fh:
                data = fh.read()
        except OSError:
            stats["errors"] += 1
            return
        stats["files"] += 1
        stats["bytes"] += len(data)
        found = scan_bytes(rel(p), data, 0, opts)
        if "/" in rel(p):
            parts = rel(p).split("/")
            if any(x in VENDOR_DIRS for x in parts[:-1]):
                for f in found:
                    if f.context == "code":
                        f.context = "vendored"
        findings.extend(found)
        if progress:
            progress(stats["files"])

    if os.path.isfile(root):
        one(root)
    else:
        for d, dirs, files in os.walk(root):
            keep = []
            for x in sorted(dirs):
                if x in SKIP_DIRS:
                    continue
                if x in VENDOR_DIRS and not opts.get("vendored"):
                    stats["skipped_vendor_dirs"] += 1
                    continue
                keep.append(x)
            dirs[:] = keep
            for f in sorted(files):
                p = os.path.join(d, f)
                if os.path.islink(p):
                    continue
                one(p)
    stats["seconds"] = round(time.time() - t0, 2)
    return merge(findings), stats
