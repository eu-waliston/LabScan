"""Varredura de imagens Docker/OCI (formato `docker save`).

A imagem NUNCA é executada: apenas o tar exportado é lido (camadas, manifesto
e configuração). Analisa pacotes do SO (dpkg/apk), dependências de aplicação
(Python, Node, lockfiles), segredos em arquivos sensíveis e a configuração
da imagem (usuário root, variáveis com segredos, portas, etc.).
"""
import json
import os
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile
from typing import Dict, List, Optional, Tuple

from . import sca
from .core import Component, Finding, ScanResult, mask, sort_findings
from .scanners import scan_config, scan_secrets, PLACEHOLDER

LOCK_NAMES = {"requirements.txt", "package-lock.json", "go.mod", "Cargo.lock", "Gemfile.lock"}
SECRET_FILES = re.compile(
    r"(^|/)(\.env(\..+)?|\.npmrc|\.pypirc|\.git-credentials|\.netrc|id_rsa|id_ed25519|"
    r".*\.pem|.*\.key|credentials)$")
SKIP_SECRET_DIRS = ("etc/ssl/", "usr/share/", "usr/lib/ssl/", "etc/pki/")
DISTINFO = re.compile(
    r"(?:^|/)(?:site|dist)-packages/([A-Za-z0-9_.]+)-([0-9][A-Za-z0-9_.+!]*)\.dist-info/METADATA$")
NODEPKG = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/@][^/]*)/package\.json$")
MAX_SMALL = 1_000_000
MAX_DB = 30_000_000
MAX_TOTAL = 400_000_000


def export_image(ref: str, tmpdir: str) -> str:
    """Retorna o caminho de um tar `docker save`. Aceita arquivo .tar ou nome de imagem."""
    if os.path.isfile(ref):
        return ref
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$", ref):
        raise ValueError("Referência de imagem inválida.")
    for tool in ("docker", "podman"):
        exe = shutil.which(tool)
        if exe:
            out = os.path.join(tmpdir, "image.tar")
            r = subprocess.run([exe, "save", "-o", out, ref], capture_output=True,
                               text=True, timeout=900)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip()[:300] or f"{tool} save falhou")
            return out
    raise RuntimeError("docker/podman não encontrado. Exporte com "
                       "'docker save IMAGEM -o imagem.tar' e informe o .tar.")


def _classify(name: str, size: int) -> Optional[str]:
    base = posixpath.basename(name)
    if name in ("var/lib/dpkg/status", "lib/apk/db/installed"):
        return "data" if size <= MAX_DB else None
    if name.startswith("var/lib/dpkg/status.d/") and not name.endswith(".md5sums"):
        return "data" if size <= MAX_SMALL else None
    if name in ("etc/os-release", "usr/lib/os-release"):
        return "data" if size <= MAX_SMALL else None
    if DISTINFO.search(name):
        return "meta"
    if NODEPKG.search(name) and size <= 200_000:
        return "data"
    if size > MAX_SMALL:
        return None
    if base in LOCK_NAMES and not name.startswith(("usr/", "proc/", "sys/")) \
            and "node_modules/" not in name and "site-packages" not in name:
        return "data"
    if SECRET_FILES.search(name) and not name.startswith(SKIP_SECRET_DIRS):
        return "data"
    return None


def _remove_prefix(files: Dict[str, bytes], prefix: str) -> None:
    for k in [k for k in files if k.startswith(prefix)]:
        del files[k]


def _process_layer(layer: tarfile.TarFile, files: Dict[str, bytes], budget: List[int]) -> None:
    for m in layer:
        name = re.sub(r"^(\./)+", "", m.name).lstrip("/")
        base, d = posixpath.basename(name), posixpath.dirname(name)
        if base == ".wh..wh..opq":
            _remove_prefix(files, d + "/" if d else "")
            continue
        if base.startswith(".wh."):
            target = posixpath.join(d, base[4:])
            files.pop(target, None)
            _remove_prefix(files, target + "/")
            continue
        if not m.isfile():
            continue
        kind = _classify(name, m.size)
        if kind is None:
            continue
        if kind == "meta":
            files[name] = b""
        elif budget[0] + m.size <= MAX_TOTAL:
            fobj = layer.extractfile(m)
            if fobj:
                files[name] = fobj.read()
                budget[0] += m.size


def _read_manifest(tf: tarfile.TarFile) -> Tuple[dict, List[str]]:
    def read_json(member: str) -> dict:
        f = tf.extractfile(member)
        if f is None:
            raise ValueError(f"{member} ausente no tar")
        return json.loads(f.read().decode("utf-8"))

    names = set(tf.getnames())
    if "manifest.json" in names:
        mf = read_json("manifest.json")[0]
        return read_json(mf["Config"]), mf["Layers"]
    if "index.json" in names:  # OCI layout
        idx = read_json("index.json")
        digest = idx["manifests"][0]["digest"].replace(":", "/")
        man = read_json("blobs/" + digest)
        cfg = read_json("blobs/" + man["config"]["digest"].replace(":", "/"))
        return cfg, ["blobs/" + layer["digest"].replace(":", "/") for layer in man["layers"]]
    raise ValueError("Tar não parece ser uma imagem (sem manifest.json/index.json).")


def _parse_os_release(data: bytes) -> Dict[str, str]:
    out = {}
    for line in data.decode("utf-8", "replace").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def _dpkg_components(text: str, eco: str, source: str) -> List[Component]:
    comps = []
    for block in re.split(r"\n\s*\n", text):
        f = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith((" ", "\t")):
                k, v = line.split(":", 1)
                f[k.strip()] = v.strip()
        if "Package" not in f or "Version" not in f:
            continue
        status = f.get("Status", "install ok installed")
        if "installed" not in status or "not-installed" in status:
            continue
        name, version = f["Package"], f["Version"]
        src = f.get("Source")
        if src:  # "nome (versao)" -> usa o pacote-fonte, como a base do OSV
            m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?", src)
            if m:
                name = m.group(1)
                version = m.group(2) or version
        comps.append(Component(eco, name, version, source))
    return comps


def _apk_components(text: str, eco: str, source: str) -> List[Component]:
    comps = []
    for block in re.split(r"\n\s*\n", text):
        f = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                f[line[0]] = line[2:]
        if "P" in f and "V" in f:
            comps.append(Component(eco, f.get("o") or f["P"], f["V"], source))
    return comps


def scan_image(ref: str, offline: bool = False) -> ScanResult:
    label = os.path.basename(ref) if os.path.isfile(ref) else ref
    res = ScanResult(kind="image", target=label, offline=offline)
    with tempfile.TemporaryDirectory(prefix="labscan-") as tmp:
        tar_path = export_image(ref, tmp)
        with tarfile.open(tar_path, "r:*") as tf:
            config, layers = _read_manifest(tf)
            files: Dict[str, bytes] = {}
            budget = [0]
            for lname in layers:
                lf = tf.extractfile(lname)
                if lf is None:
                    continue
                with tarfile.open(fileobj=lf, mode="r:*") as layer:
                    _process_layer(layer, files, budget)
    res.nfiles = len(files)
    res.meta["layers"] = len(layers)
    res.meta["architecture"] = config.get("architecture", "")

    # --- Sistema operacional e pacotes
    osr = {}
    for p in ("etc/os-release", "usr/lib/os-release"):
        if p in files:
            osr = _parse_os_release(files[p])
            break
    distro, ver = osr.get("ID", ""), osr.get("VERSION_ID", "")
    res.meta["os"] = f"{osr.get('PRETTY_NAME') or distro or 'desconhecido'}"
    eco = ""
    if distro == "debian" and ver:
        eco = f"Debian:{ver.split('.')[0]}"
    elif distro == "alpine" and ver:
        eco = "Alpine:v" + ".".join(ver.split(".")[:2])
    comps: List[Component] = []
    dpkg = [p for p in files if p == "var/lib/dpkg/status" or p.startswith("var/lib/dpkg/status.d/")]
    apk = "lib/apk/db/installed" in files
    if (dpkg or apk) and not eco:
        res.notes.append(
            f"Distribuição '{distro or 'desconhecida'}' sem suporte a CVEs de pacotes do SO "
            "(suportado: Debian, Alpine). Apenas dependências de aplicação foram analisadas.")
    if eco:
        for p in dpkg:
            comps += _dpkg_components(files[p].decode("utf-8", "replace"), eco, f"{label}:/{p}")
        if apk:
            comps += _apk_components(files["lib/apk/db/installed"].decode("utf-8", "replace"),
                                     eco, f"{label}:/lib/apk/db/installed")

    # --- Dependências de aplicação e arquivos sensíveis
    for path, data in sorted(files.items()):
        loc = f"{label}:/{path}"
        m = DISTINFO.search(path)
        if m:
            comps.append(Component("PyPI", m.group(1).replace("_", "-"), m.group(2), loc))
            continue
        if NODEPKG.search(path):
            try:
                pj = json.loads(data.decode("utf-8", "replace"))
                if pj.get("name") and re.match(r"^\d+\.\d+\.\d+", str(pj.get("version", ""))):
                    comps.append(Component("npm", pj["name"], pj["version"], loc))
            except ValueError:
                pass
            continue
        text = data.decode("utf-8", "replace")
        if posixpath.basename(path) in LOCK_NAMES:
            comps += [Component(c.ecosystem, c.name, c.version, loc)
                      for c in sca.parse_dependencies(path, text)]
        else:
            res.findings += scan_config(loc, text)
            res.findings += scan_secrets(loc, text)

    # --- Configuração da imagem
    cfg = config.get("config") or {}
    user = str(cfg.get("User") or "")
    if user in ("", "0", "root") or user.startswith(("root:", "0:")):
        res.findings.append(Finding(
            "CONFIG", "MEDIUM", "Imagem executa como root", label, 0, "CWE-250",
            f"USER = {user or '(não definido)'}", "Defina USER com um usuário sem privilégios.",
            rule_id="IMG-001"))
    for env in cfg.get("Env") or []:
        k, _, v = env.partition("=")
        if re.search(r"(?i)(password|secret|token|api[_-]?key)", k) and v \
                and not PLACEHOLDER.search(v):
            res.findings.append(Finding(
                "SEGREDOS", "HIGH", "Segredo em variável de ambiente da imagem", label, 0,
                "CWE-798", f"{k}={mask(v)}", "Injete segredos em runtime (secrets/orquestrador).",
                rule_id="IMG-002"))
    for port in (cfg.get("ExposedPorts") or {}):
        if port.split("/")[0] in ("22", "23", "3389"):
            res.findings.append(Finding(
                "CONFIG", "MEDIUM", f"Porta administrativa exposta ({port})", label, 0,
                "CWE-284", port, "Evite expor SSH/Telnet/RDP em contêineres.", rule_id="IMG-003"))
    if not cfg.get("Healthcheck"):
        res.findings.append(Finding(
            "CONFIG", "INFO", "Sem HEALTHCHECK definido", label, 0, "CWE-693", "",
            "Adicione HEALTHCHECK para detectar contêineres degradados.", rule_id="IMG-004"))
    for h in config.get("history") or []:
        cmd = h.get("created_by", "")
        if re.search(r"curl[^|]*\|\s*(sudo\s+)?(ba)?sh", cmd):
            res.findings.append(Finding(
                "CONFIG", "HIGH", "curl | sh em camada da imagem", label, 0, "CWE-494",
                cmd[:160], "Verifique checksums antes de executar scripts remotos.",
                rule_id="IMG-005"))

    res.components = sorted(set(comps), key=lambda c: (c.ecosystem, c.name, c.version))
    if res.components and not offline:
        res.findings += sca.scan_components(res.components, res.notes)
    elif res.components:
        res.notes.append(f"Modo offline: {len(res.components)} componentes não verificados.")
    sort_findings(res.findings)
    return res
