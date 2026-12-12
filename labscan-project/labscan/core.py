"""Tipos e utilidades compartilhadas."""
import datetime
import math
import os
import re
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterator, List, Optional

SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist",
             "build", ".tox", ".mypy_cache", "target", "vendor", ".idea"}
MAX_FILE_SIZE = 1_000_000  # 1 MB


@dataclass
class Finding:
    module: str
    severity: str
    title: str
    file: str
    line: int
    cwe: str
    detail: str
    recommendation: str
    rule_id: str = ""
    vuln_id: str = ""
    ref: str = ""  # purl do componente afetado (SCA)


@dataclass(frozen=True)
class Component:
    ecosystem: str  # nome OSV: PyPI, npm, Go, crates.io, RubyGems, Debian:12, Alpine:v3.18
    name: str
    version: str
    source: str = ""


def purl(c: Component) -> str:
    """Package URL (https://github.com/package-url/purl-spec)."""
    q = lambda s, safe="": urllib.parse.quote(s, safe=safe)  # noqa: E731
    v = q(c.version, "+.~-_")
    eco = c.ecosystem
    if eco == "PyPI":
        return f"pkg:pypi/{q(re.sub(r'[-_.]+', '-', c.name).lower(), '-')}@{v}"
    if eco == "npm":
        if c.name.startswith("@") and "/" in c.name:
            scope, rest = c.name[1:].split("/", 1)
            return f"pkg:npm/%40{q(scope)}/{q(rest)}@{v}"
        return f"pkg:npm/{q(c.name)}@{v}"
    if eco == "Go":
        return f"pkg:golang/{q(c.name, '/')}@{v}"
    if eco == "crates.io":
        return f"pkg:cargo/{q(c.name)}@{v}"
    if eco == "RubyGems":
        return f"pkg:gem/{q(c.name)}@{v}"
    if eco.startswith("Debian:"):
        return f"pkg:deb/debian/{q(c.name)}@{v}?distro=debian-{eco.split(':', 1)[1]}"
    if eco.startswith("Alpine:"):
        return f"pkg:apk/alpine/{q(c.name)}@{v}?distro=alpine-{eco.split(':v', 1)[-1]}"
    return f"pkg:generic/{q(c.name)}@{v}"


def sort_findings(findings: List[Finding]) -> None:
    findings.sort(key=lambda f: (-SEV_ORDER.get(f.severity, 0), f.file, f.line))


@dataclass
class ScanResult:
    kind: str  # "path" | "image"
    target: str
    findings: List[Finding] = field(default_factory=list)
    components: List[Component] = field(default_factory=list)
    nfiles: int = 0
    offline: bool = False
    notes: List[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    started: str = field(
        default_factory=lambda: datetime.datetime.now().isoformat(timespec="seconds"))

    def counts(self) -> Dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    def to_dict(self) -> dict:
        comps = {}
        for c in self.components:
            comps[purl(c)] = {"name": c.name, "version": c.version,
                              "ecosystem": c.ecosystem, "purl": purl(c), "source": c.source}
        return {
            "kind": self.kind, "target": self.target, "started": self.started,
            "offline": self.offline, "nfiles": self.nfiles, "notes": self.notes,
            "meta": self.meta,
            "summary": {"counts": self.counts(), "total": len(self.findings),
                        "components": len(comps)},
            "findings": [asdict(f) for f in self.findings],
            "components": sorted(comps.values(), key=lambda x: (x["ecosystem"], x["name"])),
        }


def walk_files(root: str) -> Iterator[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def read_text(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return None
        with open(path, "rb") as f:
            raw = f.read()
        if b"\x00" in raw[:2048]:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def mask(s: str) -> str:
    return s if len(s) <= 8 else s[:4] + "…" + s[-2:]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())
