"""Análise de composição de software: dependências -> CVEs (OSV.dev)."""
import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict, List, Optional

from .core import Component, Finding, purl

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


def parse_dependencies(path: str, text: str) -> List[Component]:
    base = os.path.basename(path)
    deps: List[Component] = []
    try:
        if re.match(r"requirements.*\.txt$", base):
            for line in text.splitlines():
                m = re.match(
                    r"^\s*([A-Za-z0-9_.\-]+)(\[.*?\])?\s*==\s*([A-Za-z0-9_.\-+]+)", line)
                if m:
                    deps.append(Component("PyPI", m.group(1), m.group(3), path))
        elif base == "package-lock.json":
            data = json.loads(text)
            for key, val in (data.get("packages") or {}).items():
                if key and "node_modules/" in key and val.get("version"):
                    deps.append(Component("npm", key.split("node_modules/")[-1],
                                          val["version"], path))
            if not data.get("packages"):
                for name, val in (data.get("dependencies") or {}).items():
                    if val.get("version"):
                        deps.append(Component("npm", name, val["version"], path))
        elif base == "package.json":
            data = json.loads(text)
            for sect in ("dependencies", "devDependencies"):
                for name, ver in (data.get(sect) or {}).items():
                    v = str(ver).lstrip("^~=v ")
                    if re.match(r"^\d+\.\d+\.\d+$", v):
                        deps.append(Component("npm", name, v, path))
        elif base == "go.mod":
            for m in re.finditer(
                    r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v([\w.\-+]+)", text, re.M):
                deps.append(Component("Go", m.group(1), m.group(2), path))
        elif base == "Cargo.lock":
            for m in re.finditer(r'name = "([^"]+)"\s+version = "([^"]+)"', text):
                deps.append(Component("crates.io", m.group(1), m.group(2), path))
        elif base == "Gemfile.lock":
            for m in re.finditer(r"^\s{4}([\w.\-]+) \(([\d][\w.\-]*)\)", text, re.M):
                deps.append(Component("RubyGems", m.group(1), m.group(2), path))
    except (ValueError, AttributeError, TypeError):
        pass
    return deps


def http_json(url: str, payload: Optional[dict] = None, timeout: int = 30) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json",
                                 "User-Agent": "labscan/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _severity(v: dict) -> str:
    sev = (v.get("database_specific") or {}).get("severity")
    if sev:
        return {"MODERATE": "MEDIUM"}.get(str(sev).upper(), str(sev).upper())
    return "MEDIUM"


def _fixed(v: dict, name: str) -> str:
    for aff in v.get("affected", []):
        if aff.get("package", {}).get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    return ev["fixed"]
    return ""


def scan_components(components: List[Component], notes: List[str]) -> List[Finding]:
    out: List[Finding] = []
    uniq = sorted(set(components), key=lambda c: (c.ecosystem, c.name, c.version))
    cache: Dict[str, dict] = {}
    for start in range(0, len(uniq), 500):
        chunk = uniq[start:start + 500]
        queries = [{"package": {"name": c.name, "ecosystem": c.ecosystem},
                    "version": c.version} for c in chunk]
        try:
            res = http_json(OSV_BATCH, {"queries": queries})
        except (urllib.error.URLError, OSError, ValueError) as exc:
            notes.append(f"Falha ao consultar OSV.dev ({exc}); dependências não verificadas.")
            return out
        for c, r in zip(chunk, res.get("results", [])):
            for vuln in r.get("vulns", []) or []:
                vid = vuln["id"]
                if vid not in cache:
                    try:
                        cache[vid] = http_json(OSV_VULN + vid)
                    except (urllib.error.URLError, OSError, ValueError):
                        cache[vid] = {"id": vid}
                v = cache[vid]
                fixed = _fixed(v, c.name)
                aliases = ", ".join(a for a in v.get("aliases", []) if a.startswith("CVE-"))
                has_sev = bool((v.get("database_specific") or {}).get("severity"))
                summary = (v.get("summary") or "Vulnerabilidade conhecida na dependência.")[:200]
                if not has_sev:
                    summary += " (severidade não informada pela fonte; assumida MEDIUM)"
                out.append(Finding(
                    "SCA", _severity(v),
                    f"{c.name} {c.version}: {vid}" + (f" ({aliases})" if aliases else ""),
                    c.source, 0, "CWE-1395", summary,
                    f"Atualize para {fixed} ou superior." if fixed
                    else "Verifique o aviso em https://osv.dev/" + vid,
                    rule_id="SCA", vuln_id=vid, ref=purl(c)))
    return out
