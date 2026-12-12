"""Regras SAST: embutidas + plugins em YAML.

Formato de uma regra YAML (veja rules/example.yml):

    - id: ACME-001
      title: Uso de função proibida
      pattern: 'legacy_crypto\\('      # regex (use aspas simples!)
      extensions: [".py", ".js"]      # ou ["*"] para qualquer arquivo de texto
      severity: HIGH                  # INFO | LOW | MEDIUM | HIGH | CRITICAL
      cwe: CWE-327
      recommendation: Use a API nova.
      enabled: true                   # false desativa (inclusive regra embutida de mesmo id)

Se o PyYAML estiver instalado ele é usado; caso contrário, um parser mínimo
(subconjunto de YAML: lista de mapeamentos com valores simples) entra em ação.
"""
import json
import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .core import SEV_ORDER


@dataclass
class Rule:
    id: str
    pattern: str
    regex: "re.Pattern"
    extensions: frozenset
    severity: str
    cwe: str
    title: str
    recommendation: str
    source: str = "builtin"


_PY = {".py"}
_JS = {".js", ".ts", ".jsx", ".tsx", ".mjs"}
_C = {".c", ".h", ".cpp", ".cc"}

# (id, regex, extensões, severidade, CWE, título, recomendação)
_BUILTIN = [
    ("PY-001", r"\beval\s*\(", _PY, "HIGH", "CWE-95", "Uso de eval()",
     "Evite eval; use ast.literal_eval ou parsers dedicados."),
    ("PY-002", r"\bexec\s*\(", _PY, "HIGH", "CWE-95", "Uso de exec()",
     "Evite execução dinâmica de código."),
    ("PY-003", r"subprocess\.\w+\([^)]*shell\s*=\s*True", _PY, "HIGH", "CWE-78",
     "subprocess com shell=True (injeção de comando)",
     "Passe uma lista de argumentos e use shell=False."),
    ("PY-004", r"\bos\.(system|popen)\s*\(", _PY, "HIGH", "CWE-78",
     "Execução de comando via os.system/popen", "Use subprocess.run com lista de argumentos."),
    ("PY-005", r"\bpickle\.loads?\s*\(", _PY, "HIGH", "CWE-502",
     "Desserialização insegura (pickle)", "Nunca desserialize dados não confiáveis; use JSON."),
    ("PY-006", r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader)", _PY,
     "HIGH", "CWE-502", "yaml.load sem SafeLoader", "Use yaml.safe_load."),
    ("PY-007", r"hashlib\.(md5|sha1)\s*\(", _PY, "MEDIUM", "CWE-328",
     "Hash fraco (MD5/SHA-1)", "Use SHA-256+ (ou argon2/bcrypt para senhas)."),
    ("PY-008", r"verify\s*=\s*False", _PY, "MEDIUM", "CWE-295",
     "Verificação de certificado TLS desativada", "Remova verify=False."),
    ("PY-009", r"\bDEBUG\s*=\s*True", _PY, "MEDIUM", "CWE-489",
     "Modo debug habilitado", "Desative DEBUG em produção."),
    ("PY-010", r"\.execute\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))", _PY, "HIGH",
     "CWE-89", "Possível SQL Injection (query montada por concatenação)",
     "Use queries parametrizadas."),
    ("PY-011", r"\bassert\s+.*(auth|permission|is_admin)", _PY, "LOW", "CWE-617",
     "assert usado para controle de acesso (removido com -O)", "Use verificações explícitas."),
    ("JS-001", r"\beval\s*\(", _JS, "HIGH", "CWE-95", "Uso de eval()",
     "Evite eval/new Function com dados externos."),
    ("JS-002", r"\.innerHTML\s*=|document\.write\s*\(", _JS | {".html"}, "MEDIUM", "CWE-79",
     "Possível XSS (innerHTML/document.write)", "Use textContent ou sanitização (DOMPurify)."),
    ("JS-003", r"dangerouslySetInnerHTML", {".js", ".jsx", ".tsx"}, "MEDIUM", "CWE-79",
     "dangerouslySetInnerHTML (XSS)", "Sanitize o HTML antes de renderizar."),
    ("JS-004", r"\bexec(Sync)?\s*\(\s*`[^`]*\$\{", _JS, "HIGH", "CWE-78",
     "Injeção de comando (child_process.exec com template)",
     "Use execFile/spawn com argumentos separados."),
    ("JS-005", r"rejectUnauthorized\s*:\s*false", _JS, "MEDIUM", "CWE-295",
     "Validação TLS desativada", "Remova rejectUnauthorized: false."),
    ("JS-006", r"Math\.random\(\)", _JS, "LOW", "CWE-338",
     "Math.random não é criptograficamente seguro",
     "Use crypto.randomBytes/getRandomValues para tokens."),
    ("PHP-001", r"\b(eval|system|shell_exec|passthru|exec)\s*\(", {".php"}, "HIGH", "CWE-78",
     "Execução de código/comando", "Evite; valide e escape entradas."),
    ("PHP-002", r"unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", {".php"}, "CRITICAL",
     "CWE-502", "unserialize() de entrada do usuário", "Use json_decode."),
    ("PHP-003", r"(mysql_query|mysqli_query|->query)\s*\([^;]*\$_(GET|POST|REQUEST)", {".php"},
     "CRITICAL", "CWE-89", "SQL Injection (entrada direta na query)",
     "Use prepared statements (PDO)."),
    ("PHP-004", r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)", {".php"},
     "CRITICAL", "CWE-98", "Inclusão de arquivo controlada pelo usuário (LFI/RFI)",
     "Use lista permitida de arquivos."),
    ("JAVA-001", r"Runtime\.getRuntime\(\)\.exec", {".java"}, "HIGH", "CWE-78",
     "Execução de comando", "Use ProcessBuilder com argumentos validados."),
    ("JAVA-002", r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"", {".java"}, "MEDIUM",
     "CWE-328", "Hash fraco", "Use SHA-256 ou superior."),
    ("JAVA-003", r"new\s+ObjectInputStream", {".java"}, "HIGH", "CWE-502",
     "Desserialização Java nativa", "Use filtros de desserialização / JSON."),
    ("JAVA-004", r"Statement\s+\w+\s*=.*createStatement|executeQuery\([^)]*\+", {".java"},
     "HIGH", "CWE-89", "Possível SQL Injection", "Use PreparedStatement."),
    ("C-001", r"\bgets\s*\(", _C, "CRITICAL", "CWE-242",
     "gets() é inseguro (buffer overflow)", "Use fgets."),
    ("C-002", r"\b(strcpy|strcat|sprintf|vsprintf)\s*\(", _C, "HIGH", "CWE-120",
     "Função sem verificação de limite (buffer overflow)",
     "Use strncpy/strlcpy/snprintf com tamanhos."),
    ("C-003", r"\bsystem\s*\(", {".c", ".cpp", ".cc"}, "MEDIUM", "CWE-78",
     "Chamada system()", "Evite shell; use exec* com argumentos."),
    ("C-004", r"printf\s*\(\s*[a-zA-Z_]\w*\s*\)", {".c", ".cpp", ".cc"}, "MEDIUM", "CWE-134",
     "Possível format string", 'Use printf("%s", var).'),
    ("GO-001", r"InsecureSkipVerify\s*:\s*true", {".go"}, "MEDIUM", "CWE-295",
     "Validação TLS desativada", "Remova InsecureSkipVerify."),
    ("GO-002", r"exec\.Command\(\s*\"(sh|bash)\"\s*,\s*\"-c\"", {".go"}, "HIGH", "CWE-78",
     "Comando via shell", "Passe argumentos diretamente."),
    ("RB-001", r"\b(eval|instance_eval|class_eval)\s*\(|`[^`]*#\{", {".rb"}, "HIGH", "CWE-95",
     "Execução dinâmica de código/comando", "Evite interpolação em comandos."),
    ("RB-002", r"Marshal\.load|YAML\.load\(", {".rb"}, "HIGH", "CWE-502",
     "Desserialização insegura", "Use YAML.safe_load / JSON."),
]


def builtin_rules() -> List[Rule]:
    return [Rule(i, p, re.compile(p), frozenset(e), s, c, t, r)
            for i, p, e, s, c, t, r in _BUILTIN]


# ---------------------------------------------------------------- YAML mínimo
_KEY = re.compile(r"^([A-Za-z_][\w-]*)\s*:(?:\s+(.*))?$")


def _strip_comment(s: str) -> str:
    quote = None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote and not (quote == '"' and s[i - 1] == "\\"):
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _split_inline(s: str) -> List[str]:
    parts, cur, quote = [], [], None
    for ch in s:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def _scalar(v: str):
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        try:
            return json.loads(v)
        except ValueError:
            return v[1:-1]
    if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(p) for p in _split_inline(v[1:-1])]
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def mini_yaml(text: str) -> List[dict]:
    items: List[dict] = []
    cur: Optional[dict] = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw)
        s = line.strip()
        if not s or s in ("---", "..."):
            continue
        if s == "-" or s.startswith("- "):
            cur = {}
            items.append(cur)
            s = s[1:].strip()
            if not s:
                continue
        m = _KEY.match(s)
        if not m:
            raise ValueError(f"linha {n}: sintaxe YAML não suportada: {raw.strip()!r}")
        key, val = m.group(1), m.group(2)
        if cur is None:
            if key == "rules" and val is None:
                continue
            raise ValueError(f"linha {n}: esperado item de lista ('- id: ...')")
        cur[key] = _scalar(val) if val is not None else None
    return items


def _parse_yaml(text: str) -> List[dict]:
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        if isinstance(data, dict):
            data = data.get("rules", [])
        return data or []
    except ImportError:
        return mini_yaml(text)


def _build_rule(d: dict, source: str) -> Rule:
    if not isinstance(d, dict):
        raise ValueError("regra deve ser um mapeamento")
    for k in ("id", "pattern", "title"):
        if not d.get(k):
            raise ValueError(f"campo obrigatório ausente: {k}")
    rid = str(d["id"])
    sev = str(d.get("severity") or "MEDIUM").upper()
    if sev not in SEV_ORDER:
        raise ValueError(f"[{rid}] severidade inválida: {sev}")
    exts = d.get("extensions") or ["*"]
    if isinstance(exts, str):
        exts = [exts]
    exts = [str(e).lower() for e in exts]
    if any(e != "*" and not e.startswith(".") for e in exts):
        raise ValueError(f"[{rid}] extensões devem começar com '.' (ou ser '*')")
    try:
        rx = re.compile(str(d["pattern"]))
    except re.error as exc:
        raise ValueError(f"[{rid}] regex inválida: {exc}")
    return Rule(rid, str(d["pattern"]), rx, frozenset(exts), sev,
                str(d.get("cwe") or ""), str(d["title"]),
                str(d.get("recommendation") or ""), source)


def load_yaml_rules(paths: List[str]) -> Tuple[List[Rule], List[str], List[str]]:
    """Retorna (regras, ids_desativados, avisos)."""
    files: List[str] = []
    warnings: List[str] = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(os.path.join(p, f) for f in os.listdir(p)
                            if f.lower().endswith((".yml", ".yaml")))
        elif os.path.isfile(p):
            files.append(p)
        else:
            warnings.append(f"caminho de regras não encontrado: {p}")
    rules: List[Rule] = []
    disabled: List[str] = []
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                items = _parse_yaml(fh.read())
        except (OSError, ValueError) as exc:
            warnings.append(f"{f}: {exc}")
            continue
        for d in items:
            try:
                if isinstance(d, dict) and d.get("enabled") is False:
                    disabled.append(str(d.get("id")))
                    continue
                rules.append(_build_rule(d, f))
            except ValueError as exc:
                warnings.append(f"{f}: {exc}")
    return rules, disabled, warnings


def load_rules(extra_paths: Optional[List[str]] = None,
               disabled: Optional[List[str]] = None) -> Tuple[List[Rule], List[str]]:
    """Mescla regras embutidas com plugins YAML (mesmo id = substitui)."""
    merged: Dict[str, Rule] = {r.id: r for r in builtin_rules()}
    off = set(disabled or [])
    warnings: List[str] = []
    if extra_paths:
        custom, yaml_off, warnings = load_yaml_rules(extra_paths)
        off.update(yaml_off)
        for r in custom:
            merged[r.id] = r
    return [r for r in merged.values() if r.id not in off], warnings
