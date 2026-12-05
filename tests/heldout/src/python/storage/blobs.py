"""Content-addressed blob store.

The old store keyed blobs by MD5; it was migrated to BLAKE2 in 2023.
"""
import hashlib as hl
import logging

log = logging.getLogger(__name__)

LEGACY_DIGEST = "md5"
DIGEST = "blake2b"
CHUNK = 1 << 20


def _digest(path: str, algo: str) -> str:
    h = hl.new(algo)
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def blob_key(path: str) -> str:
    return _digest(path, DIGEST)


def legacy_blob_key(path: str) -> str:
    """Only for reading blobs written before the migration."""
    log.debug("falling back to md5 key for %s", path)
    return _digest(path, LEGACY_DIGEST)


def checksum_url(bucket: str, name: str) -> str:
    return f"https://{bucket}.storage.example.com/md5sums/{name}.txt"


def dedupe_token(raw: bytes) -> str:
    # cheap bucketing only, never used for integrity
    return hl.md5(raw, usedforsecurity=False).hexdigest()[:8]


def git_style_id(raw: bytes) -> str:
    return hl.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
