"""Scanners locais: SAST (regras), segredos e configuração."""
import os
import re
import stat
from typing import List, Optional

from .core import Finding, entropy, mask
from .rules import Rule


def scan_sast(path: str, text: str, rules: List[Rule]) -> List[Finding]:
    ext = os.path.splitext(path)[1].lower()
    active = [r for r in rules if "*" in r.extensions or ext in r.extensions]
    if not active:
        return []
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:  # limita custo de regex em arquivos minificados
            continue
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*", "/*")) and ext != ".php":
            continue
        for r in active:
            if r.regex.search(line):
                out.append(Finding("SAST", r.severity, r.title, path, i, r.cwe,
                                   stripped[:160], r.recommendation, rule_id=r.id))
    return out


SECRET_PATTERNS = [
    ("SEC-001", re.compile(r"AKIA[0-9A-Z]{16}"), "CRITICAL", "Chave de acesso AWS"),
    ("SEC-002", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
     "CRITICAL", "Chave privada"),
    ("SEC-003", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "CRITICAL", "Token do GitHub"),
    ("SEC-004", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "HIGH", "Token do Slack"),
    ("SEC-005", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "HIGH", "Chave de API Google"),
    ("SEC-006", re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "CRITICAL", "Chave secreta Stripe"),
    ("SEC-007", re.compile(
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
     "MEDIUM", "JWT embutido no código"),
]
GENERIC_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|auth)\w*\s*[:=]\s*"
    r"[\"']([^\"'\s]{8,})[\"']")
PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|your[_-]|xxx|<.*>|\$\{|%\(|placeholder|dummy|test|\*{3,})")


def scan_secrets(path: str, text: str) -> List[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for rid, rx, sev, name in SECRET_PATTERNS:
            m = rx.search(line)
            if m:
                out.append(Finding("SEGREDOS", sev, f"{name} exposto", path, i, "CWE-798",
                                   f"Trecho: {mask(m.group(0))}",
                                   "Revogue a credencial e use um cofre de segredos.",
                                   rule_id=rid))
        m = GENERIC_SECRET.search(line)
        if m and not PLACEHOLDER.search(m.group(2)) and entropy(m.group(2)) > 2.5:
            out.append(Finding("SEGREDOS", "HIGH", "Credencial possivelmente hardcoded", path,
                               i, "CWE-798", f"{m.group(1)} = {mask(m.group(2))}",
                               "Mova para variável de ambiente/cofre de segredos.",
                               rule_id="SEC-100"))
    return out


def dockerfile_findings(path: str, text: str) -> List[Finding]:
    out, has_user = [], False
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if re.match(r"(?i)USER\s+(?!root\b)\S+", s):
            has_user = True
        if re.match(r"(?i)FROM\s+\S+:latest\b", s) or re.match(r"(?i)FROM\s+[^:\s@]+\s*$", s):
            out.append(Finding("CONFIG", "LOW", "Imagem base sem versão fixa", path, i,
                               "CWE-1104", s, "Fixe a tag (ou digest) da imagem.",
                               rule_id="CFG-010"))
        if re.match(r"(?i)ADD\s+https?://", s):
            out.append(Finding("CONFIG", "MEDIUM", "ADD com URL remota", path, i, "CWE-494",
                               s, "Use curl com verificação de hash.", rule_id="CFG-011"))
        if re.search(r"curl[^|]*\|\s*(sudo\s+)?(ba)?sh", s):
            out.append(Finding("CONFIG", "HIGH", "curl | sh no build", path, i, "CWE-494", s,
                               "Baixe, verifique checksum e só então execute.",
                               rule_id="CFG-012"))
        if re.match(r"(?i)ENV\s+\w*(PASSWORD|SECRET|TOKEN|KEY)\w*\s*=?\s*\S+", s):
            out.append(Finding("CONFIG", "HIGH", "Segredo em ENV do Dockerfile", path, i,
                               "CWE-798", s[:80], "Use secrets do build/runtime.",
                               rule_id="CFG-013"))
    if not has_user:
        out.append(Finding("CONFIG", "MEDIUM", "Container roda como root", path, 1, "CWE-250",
                           "Nenhuma instrução USER não-root.",
                           "Adicione USER com usuário sem privilégios.", rule_id="CFG-014"))
    return out


def scan_config(path: str, text: Optional[str]) -> List[Finding]:
    out = []
    base = os.path.basename(path)
    if base == ".env" or (base.startswith(".env.") and "example" not in base):
        out.append(Finding("CONFIG", "MEDIUM", "Arquivo .env presente no projeto", path, 1,
                           "CWE-540", "Arquivos .env costumam conter segredos.",
                           "Adicione ao .gitignore e não versione.", rule_id="CFG-001"))
    try:
        mode = os.stat(path).st_mode
        if os.name == "posix":
            if mode & stat.S_IWOTH:
                out.append(Finding("CONFIG", "MEDIUM", "Arquivo gravável por qualquer usuário",
                                   path, 0, "CWE-732", f"Permissões: {oct(mode & 0o777)}",
                                   "chmod o-w.", rule_id="CFG-002"))
            if (base.startswith(("id_rsa", "id_ed25519")) or base.endswith(".pem")) \
                    and mode & 0o077:
                out.append(Finding("CONFIG", "HIGH", "Chave privada com permissões abertas",
                                   path, 0, "CWE-732", f"Permissões: {oct(mode & 0o777)}",
                                   "chmod 600.", rule_id="CFG-003"))
    except OSError:
        pass
    if text and (base == "Dockerfile" or base.startswith("Dockerfile.")
                 or base.endswith(".dockerfile")):
        out += dockerfile_findings(path, text)
    return out
