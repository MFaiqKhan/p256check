"""The Finding record and how findings are ranked."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

from . import catalog as C

from .profiles import NOW, SUSPECT, HIGH, MEDIUM, READY, INFO, PRIORITY_ORDER, rank  # noqa: F401

LAYERS = ("dependency", "source", "artifact", "config", "binary", "network")


@dataclass
class Finding:
    family: str
    layer: str
    path: str
    line: int | None = None
    param: str | None = None
    role: str | None = None
    evidence: str = ""
    confidence: str = "high"        # high | medium | low
    context: str = "code"           # code | test | vendored | library-capability
    note: str | None = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.role is None:
            self.role = C.default_role(self.family)

    @property
    def status(self) -> str:
        return C.status_of(self.family)

    @property
    def priority(self) -> str:
        return rank(self)[0]

    @property
    def why(self) -> str:
        return rank(self)[1]

    def key(self):
        return (self.path, self.line, self.family)

    def to_dict(self):
        d = asdict(self)
        d["status"] = self.status
        d["priority"] = self.priority
        d["why"] = self.why
        if not d["extra"]:
            d.pop("extra")
        return d


def merge(findings: list[Finding]) -> list[Finding]:
    """One finding per (path, line, family); keep the most specific role and param."""
    out: dict = {}
    for f in findings:
        k = f.key()
        old = out.get(k)
        if old is not None and old.param and f.param and old.param != f.param:
            k = k + (f.param,)          # two parameter sets on one line (e.g. two hybrid groups)
            old = out.get(k)
        if old is None:
            out[k] = f
            continue
        if old.role == C.UNKNOWN and f.role != C.UNKNOWN:
            old.role = f.role
        if not old.param and f.param:
            old.param = f.param
        if old.confidence != "high" and f.confidence == "high":
            old.confidence = "high"
            old.evidence = f.evidence or old.evidence
        if f.note and not old.note:
            old.note = f.note
    return sorted(out.values(), key=lambda f: (PRIORITY_ORDER.index(f.priority), f.path, f.line or 0))
