"""CycloneDX 1.6 CBOM output: one cryptographic-asset component per algorithm
(family + parameter), with every place it was seen as an evidence occurrence;
crypto libraries become library components with a purl."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from . import __version__
from . import catalog as C

_FUNC = {C.KEX: ["keygen", "encapsulate", "decapsulate"], C.SIG: ["sign", "verify"],
         C.HASH: ["digest"], C.CIPHER: ["encrypt", "decrypt"], C.UNKNOWN: ["keygen"]}
_PURL = {"npm": "npm", "pypi": "pypi", "go": "golang", "cargo": "cargo", "maven": "maven", "gem": "gem",
         "composer": "composer", "nuget": "nuget"}


def _purl(eco, name, version):
    t = _PURL.get(eco, eco)
    if eco == "maven" and ":" in name:
        g, a = name.split(":", 1)
        name = f"{g}/{a}"
    v = f"@{version}" if version else ""
    return f"pkg:{t}/{name}{v}"


def _level(family, param):
    if param in C.PQ_LEVEL:
        return C.PQ_LEVEL[param]
    if C.status_of(family) == C.VULNERABLE:
        return 0
    if family == "HYBRID-KEM":
        return 3 if param and ("768" in param or "761" in param) else 5
    return None


def build(findings, target: str, stats: dict) -> dict:
    comps, libs = {}, {}
    for f in findings:
        if f.family == "LIB":
            e = f.extra or {}
            if e.get("package"):
                key = (e["ecosystem"], e["package"], e.get("version"))
                if key not in libs:
                    libs[key] = {"type": "library", "bom-ref": f"lib:{e['ecosystem']}:{e['package']}",
                                 "name": e["package"], "purl": _purl(*key),
                                 "properties": [{"name": "p256check:note", "value": f.note or ""}]}
                    if e.get("version"):
                        libs[key]["version"] = e["version"]
            continue
        key = (f.family, f.param or "")
        if key not in comps:
            name = f.param if f.param and f.family in ("ML-KEM", "ML-DSA", "SLH-DSA", "HYBRID-KEM") else (
                f"{f.family}-{f.param}" if f.param else f.family)
            props = {"primitive": C.primitive_of(f.family)}
            if f.param:
                props["parameterSetIdentifier"] = f.param
                if f.family in ("ECC", "ECDSA", "ECDH", "EdDSA", "X25519", "X448"):
                    props["curve"] = f.param
            lvl = _level(f.family, f.param)
            if lvl is not None:
                props["nistQuantumSecurityLevel"] = lvl
            comps[key] = {
                "type": "cryptographic-asset", "bom-ref": f"crypto:{f.family}:{f.param or 'any'}",
                "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "evidence": {"occurrences": []},
                "properties": [], "_roles": set(), "_status": f.status, "_prio": set()}
        c = comps[key]
        occ = {"location": f.path}
        if f.line:
            occ["line"] = f.line
        ctx = f"{f.layer}; {f.role}; {f.context}" + (f"; {f.note}" if f.note else "")
        occ["additionalContext"] = (ctx + (f"; {f.evidence}" if f.evidence else ""))[:400]
        c["evidence"]["occurrences"].append(occ)
        c["_roles"].add(f.role)
        c["_prio"].add(f.priority)
    out_comps = []
    for c in comps.values():
        roles = c.pop("_roles")
        funcs = sorted({x for r in roles for x in _FUNC.get(r, ["other"])})
        c["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] = funcs
        c["properties"] = [{"name": "p256check:status", "value": c.pop("_status")},
                           {"name": "p256check:priority",
                            "value": ",".join(sorted(c.pop("_prio")))}]
        out_comps.append(c)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "p256check", "version": __version__}]},
                     "component": {"type": "application", "name": target, "bom-ref": "target"},
                     "properties": [{"name": f"p256check:{k}", "value": str(v)} for k, v in stats.items()]},
        "components": out_comps + list(libs.values()),
    }
