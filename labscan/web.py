"""Dashboard web local (somente biblioteca padrão).

Segurança:
  * escuta apenas em 127.0.0.1 por padrão;
  * toda a API exige um token aleatório (impresso ao iniciar);
  * valida o cabeçalho Host (contra DNS rebinding);
  * análises de diretório só são permitidas dentro de --root;
  * CSP com nonce, sem scripts de terceiros; conteúdo escapado no navegador.
"""
import glob
import hmac
import json
import os
import re
import secrets
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Optional
from urllib.parse import urlparse

from . import __version__
from .docker_scan import scan_image
from .engine import scan_path
from .report import render_html
from .rules import Rule
from .sbom import build_cyclonedx

ID_RE = re.compile(r"^[0-9a-f]{12}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")
MAX_BODY = 65536


class Store:
    def __init__(self, data_dir: str):
        self.dir = os.path.join(data_dir, "scans")
        os.makedirs(self.dir, exist_ok=True)
        self.lock = threading.Lock()
        self.jobs: Dict[str, dict] = {}
        for f in glob.glob(os.path.join(self.dir, "*.json")):
            try:
                with open(f, encoding="utf-8") as fh:
                    job = json.load(fh)
                if ID_RE.match(str(job.get("id", ""))):
                    self.jobs[job["id"]] = job
            except (OSError, ValueError):
                pass

    def _save(self, job: dict) -> None:
        tmp = os.path.join(self.dir, job["id"] + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(job, fh, ensure_ascii=False)
        os.replace(tmp, os.path.join(self.dir, job["id"] + ".json"))

    def create(self, kind: str, target: str, offline: bool) -> str:
        import datetime
        jid = uuid.uuid4().hex[:12]
        with self.lock:
            self.jobs[jid] = {"id": jid, "status": "running", "kind": kind, "target": target,
                              "offline": offline, "error": "", "data": None,
                              "started": datetime.datetime.now().isoformat(timespec="seconds")}
        return jid

    def finish(self, jid: str, data: Optional[dict], error: str = "") -> None:
        with self.lock:
            job = self.jobs[jid]
            job.update(status="error" if error else "done", data=data, error=error)
            self._save(job)

    def get(self, jid: str) -> Optional[dict]:
        with self.lock:
            return self.jobs.get(jid)

    def delete(self, jid: str) -> bool:
        with self.lock:
            if jid not in self.jobs:
                return False
            del self.jobs[jid]
        try:
            os.remove(os.path.join(self.dir, jid + ".json"))
        except OSError:
            pass
        return True

    def summaries(self) -> List[dict]:
        with self.lock:
            out = [{"id": j["id"], "status": j["status"], "kind": j["kind"],
                    "target": j["target"], "started": j["started"],
                    "total": (j["data"] or {}).get("summary", {}).get("total", 0)}
                   for j in self.jobs.values()]
        return sorted(out, key=lambda s: s["started"], reverse=True)


def _inside(root: str, path: str) -> bool:
    real = os.path.realpath(path)
    return real == root or real.startswith(root + os.sep)


class Handler(BaseHTTPRequestHandler):
    server_version = "LabScan/" + __version__

    def log_message(self, *args):  # silencioso
        pass

    # ----- helpers
    @property
    def ctx(self):
        return self.server.ctx  # type: ignore[attr-defined]

    def _headers(self, code: int, ctype: str, length: int, extra: Optional[dict] = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode()
        self._headers(code, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        h = (self.headers.get("Host") or "").strip().lower()
        name = h if h.endswith("]") else h.rsplit(":", 1)[0]
        return name in self.ctx.allowed_hosts

    def _authed(self) -> bool:
        tok = self.headers.get("X-LabScan-Token", "")
        return hmac.compare_digest(tok.encode(), self.ctx.token.encode())

    def _page(self) -> None:
        nonce = secrets.token_urlsafe(16)
        body = self.ctx.page.replace("__NONCE__", nonce).encode()
        csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; "
               "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
               "frame-ancestors 'none'" % (nonce, nonce))
        self._headers(200, "text/html; charset=utf-8", len(body),
                      {"Content-Security-Policy": csp, "X-Frame-Options": "DENY"})
        self.wfile.write(body)

    # ----- rotas
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "Host não permitido"})
        path = urlparse(self.path).path
        if path == "/":
            return self._page()
        if not self._authed():
            return self._json(401, {"error": "Token inválido"})
        if path == "/api/scans":
            return self._json(200, self.ctx.store.summaries())
        m = re.fullmatch(r"/api/scans/([0-9a-f]{12})(?:/(sbom|html))?", path)
        if not m:
            return self._json(404, {"error": "Não encontrado"})
        job = self.ctx.store.get(m.group(1))
        if not job:
            return self._json(404, {"error": "Análise não encontrada"})
        what = m.group(2)
        if what is None:
            return self._json(200, job)
        if not job.get("data"):
            return self._json(409, {"error": "Análise ainda não concluída"})
        if what == "sbom":
            return self._json(200, build_cyclonedx(job["data"]))
        body = render_html(job["data"]).encode()
        self._headers(200, "text/html; charset=utf-8", len(body))
        self.wfile.write(body)

    def do_DELETE(self):
        if not self._host_ok():
            return self._json(403, {"error": "Host não permitido"})
        if not self._authed():
            return self._json(401, {"error": "Token inválido"})
        m = re.fullmatch(r"/api/scans/([0-9a-f]{12})", urlparse(self.path).path)
        if m and self.ctx.store.delete(m.group(1)):
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "Não encontrado"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "Host não permitido"})
        if not self._authed():
            return self._json(401, {"error": "Token inválido"})
        if urlparse(self.path).path != "/api/scan":
            return self._json(404, {"error": "Não encontrado"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= MAX_BODY:
                raise ValueError
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            kind, target = req["kind"], req["target"]
            offline = bool(req.get("offline", False))
            if kind not in ("path", "image") or not isinstance(target, str) \
                    or not 0 < len(target) <= 1024:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "Requisição inválida"})
        root = self.ctx.root
        if kind == "path":
            if not os.path.exists(target) or not _inside(root, target):
                return self._json(400, {"error": f"Alvo inexistente ou fora de {root}"})
        elif os.path.exists(target):
            if not os.path.isfile(target) or not _inside(root, target):
                return self._json(400, {"error": f"Arquivo .tar inválido ou fora de {root}"})
        elif not IMAGE_RE.match(target):
            return self._json(400, {"error": "Referência de imagem inválida"})
        jid = self.ctx.store.create(kind, target, offline)
        threading.Thread(target=self._run, args=(jid, kind, target, offline),
                         daemon=True).start()
        return self._json(202, {"id": jid})

    def _run(self, jid: str, kind: str, target: str, offline: bool) -> None:
        try:
            res = scan_image(target, offline) if kind == "image" \
                else scan_path(target, offline, self.ctx.rules)
            self.ctx.store.finish(jid, res.to_dict())
        except Exception as exc:  # noqa: BLE001 - reporta qualquer falha ao usuário
            self.ctx.store.finish(jid, None, str(exc)[:500])


def make_server(host: str = "127.0.0.1", port: int = 8765, root: Optional[str] = None,
                data_dir: Optional[str] = None, rules: Optional[List[Rule]] = None,
                allow_hosts: Optional[List[str]] = None) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), Handler)
    allowed = {"localhost", "127.0.0.1", "[::1]", host.lower()} | \
        {h.lower() for h in (allow_hosts or [])}
    srv.ctx = SimpleNamespace(  # type: ignore[attr-defined]
        token=secrets.token_urlsafe(24),
        store=Store(data_dir or os.path.join(os.path.expanduser("~"), ".labscan")),
        root=os.path.realpath(root or os.getcwd()),
        rules=rules,
        allowed_hosts=allowed,
        page=(Path(__file__).with_name("dashboard.html")).read_text(encoding="utf-8"),
    )
    return srv
