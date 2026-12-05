"""Blank out comments (keep line breaks and string literals) and list string literals.

One alternation regex per language (first match wins, like a lexer): good
enough that "RSA" in a comment or a URL like http://x/md5 inside a string does
not count as code. Python triple-quoted strings (docstrings) are blanked too.
"""
from __future__ import annotations

import re

HASH_COMMENT = {"py", "rb", "sh", "bash", "zsh", "yaml", "yml", "toml", "conf", "cfg", "ini",
                "pl", "r", "properties", "env", "nginx"}
SLASH_COMMENT = {"c", "h", "cc", "cpp", "cxx", "hpp", "hh", "java", "kt", "kts", "scala", "js", "mjs",
                 "cjs", "jsx", "ts", "tsx", "go", "rs", "cs", "swift", "php", "dart", "groovy", "gradle",
                 "m", "mm"}
SINGLE_QUOTE_STRINGS = {"py", "rb", "sh", "bash", "zsh", "js", "mjs", "cjs", "jsx", "ts", "tsx", "php",
                        "yaml", "yml", "toml", "pl", "dart", "groovy", "gradle", "r", "scala"}
BACKTICK_STRINGS = {"js", "mjs", "cjs", "jsx", "ts", "tsx", "go"}

_DQ = r'"(?:[^"\\\n]|\\.)*(?:"|(?=\n)|\Z)'
_SQ = r"'(?:[^'\\\n]|\\.)*(?:'|(?=\n)|\Z)"
_CACHE: dict = {}


def _tokenizer(ext: str):
    if ext in _CACHE:
        return _CACHE[ext]
    parts = []
    if ext == "py":
        parts.append(r'(?P<doc>"""[\s\S]*?(?:"""|\Z)' + r"|'''[\s\S]*?(?:'''|\Z))")
    if ext in SLASH_COMMENT:
        parts.append(r"(?P<lc>//[^\n]*)")
        parts.append(r"(?P<bc>/\*[\s\S]*?(?:\*/|\Z))")
    if ext in HASH_COMMENT or ext == "php":
        parts.append(r"(?P<hc>#[^\n]*)")
    parts.append(f"(?P<dq>{_DQ})")
    if ext in SINGLE_QUOTE_STRINGS:
        parts.append(f"(?P<sq>{_SQ})")
    else:
        parts.append(r"(?P<ch>'(?:\\.|[^'\\\n])')")   # char literal; Rust lifetimes ('a) are left alone
    if ext in BACKTICK_STRINGS:
        parts.append(r"(?P<bt>`[^`]*(?:`|\Z))")
    rx = re.compile("|".join(parts))
    _CACHE[ext] = rx
    return rx


_NOT_NL = re.compile(r"[^\n]")


def strip(text: str, ext: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Return (code_with_comments_blanked, [(start, end, literal_content)])."""
    out, strings, last = [], [], 0
    for m in _tokenizer(ext).finditer(text):
        kind = m.lastgroup
        if kind in ("doc", "lc", "bc", "hc"):
            out.append(text[last:m.start()])
            out.append(_NOT_NL.sub(" ", m.group(0)))
            last = m.end()
        elif kind in ("dq", "sq", "bt"):
            seg = m.group(0)
            closed = 1 if len(seg) > 1 and seg[-1] == seg[0] else 0
            strings.append((m.start() + 1, m.end() - closed, seg[1:len(seg) - closed]))
    out.append(text[last:])
    return "".join(out), strings


def line_starts(text: str) -> list[int]:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def line_of(starts: list[int], pos: int) -> int:
    import bisect
    return bisect.bisect_right(starts, pos)
