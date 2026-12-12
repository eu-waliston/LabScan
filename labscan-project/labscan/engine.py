"""Orquestração da varredura de diretórios/arquivos."""
import os
from typing import List, Optional

from . import sca
from .core import ScanResult, sort_findings, walk_files, read_text
from .rules import Rule, builtin_rules
from .scanners import scan_config, scan_sast, scan_secrets


def scan_path(target: str, offline: bool = False,
              rules: Optional[List[Rule]] = None) -> ScanResult:
    rules = rules if rules is not None else builtin_rules()
    res = ScanResult(kind="path", target=os.path.abspath(target), offline=offline)
    comps = set()
    for path in walk_files(target):
        res.nfiles += 1
        text = read_text(path)
        res.findings += scan_config(path, text)
        if text is None:
            continue
        comps.update(sca.parse_dependencies(path, text))
        res.findings += scan_sast(path, text, rules)
        res.findings += scan_secrets(path, text)
    res.components = sorted(comps, key=lambda c: (c.ecosystem, c.name, c.version))
    if comps and not offline:
        res.findings += sca.scan_components(res.components, res.notes)
    elif comps:
        res.notes.append(f"Modo offline: {len(comps)} dependências não verificadas.")
    res.meta["rules"] = len(rules)
    sort_findings(res.findings)
    return res
