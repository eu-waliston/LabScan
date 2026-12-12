import io
import json
import os
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.request

from labscan.core import Component, purl
from labscan.docker_scan import scan_image
from labscan.engine import scan_path
from labscan.rules import load_rules, mini_yaml
from labscan.sbom import build_cyclonedx
from labscan.web import make_server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write(base, rel, content):
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(content)


def layer_tar(files, whiteouts=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        for name in whiteouts:
            t.addfile(tarfile.TarInfo(name), io.BytesIO(b""))
    return buf.getvalue()


def make_image(path):
    dpkg = (b"Package: libssl3\nStatus: install ok installed\nVersion: 3.0.9-1\n"
            b"Source: openssl\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2-1\n")
    l1 = layer_tar({
        "etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n',
        "var/lib/dpkg/status": dpkg,
        "app/requirements.txt": b"flask==0.12\n",
        "app/old.env": b"x",
        "root/.env": b"DB_PASSWORD='s3cr3tVal!Xz91'\n",
        "usr/lib/python3/dist-packages/urllib3-1.26.5.dist-info/METADATA": b"Name: urllib3",
    })
    l2 = layer_tar({}, whiteouts=["root/.wh..env"])  # apaga /root/.env
    cfg = {"architecture": "amd64",
           "config": {"Env": ["API_TOKEN=abcd1234efgh5678"], "ExposedPorts": {"22/tcp": {}}},
           "history": [{"created_by": "RUN curl http://x.sh | sh"}]}
    with tarfile.open(path, "w") as t:
        for name, data in (("l1/layer.tar", l1), ("l2/layer.tar", l2),
                           ("cfg.json", json.dumps(cfg).encode()),
                           ("manifest.json", json.dumps(
                               [{"Config": "cfg.json", "Layers": ["l1/layer.tar", "l2/layer.tar"]}]
                           ).encode())):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))


class RulesTest(unittest.TestCase):
    def test_mini_yaml(self):
        items = mini_yaml("- id: A\n  title: 'It''s'\n  pattern: 'x\\('  # c\n"
                          "  extensions: [\".py\", '.js']\n  enabled: false\n")
        self.assertEqual(items[0]["title"], "It's")
        self.assertEqual(items[0]["pattern"], "x\\(")
        self.assertEqual(items[0]["extensions"], [".py", ".js"])
        self.assertIs(items[0]["enabled"], False)

    def test_load_custom_and_disable(self):
        rules, warns = load_rules([os.path.join(ROOT, "rules")], ["PY-011"])
        ids = {r.id for r in rules}
        self.assertIn("ACME-001", ids)
        self.assertNotIn("JS-006", ids)   # desativada via YAML
        self.assertNotIn("PY-011", ids)   # desativada via CLI
        self.assertEqual(warns, [])

    def test_invalid_rule_warns(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "bad.yml", "- id: B1\n  title: x\n  pattern: '('\n")
            rules, warns = load_rules([d])
            self.assertTrue(any("regex inválida" in w for w in warns))


class ScanTest(unittest.TestCase):
    def test_scan_path_with_custom_rule_and_sbom(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.py", "import pickle\nlegacy_crypto.encrypt(x)\npickle.loads(b)\n")
            write(d, "requirements.txt", "flask==0.12\n")
            rules, _ = load_rules([os.path.join(ROOT, "rules")])
            res = scan_path(d, offline=True, rules=rules)
            ids = {f.rule_id for f in res.findings}
            self.assertTrue({"PY-005", "ACME-001"} <= ids)
            bom = build_cyclonedx(res.to_dict())
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["components"][0]["purl"], "pkg:pypi/flask@0.12")

    def test_purl(self):
        self.assertEqual(purl(Component("npm", "@scope/pkg", "1.0.0")), "pkg:npm/%40scope/pkg@1.0.0")
        self.assertEqual(purl(Component("Debian:12", "openssl", "3.0.9-1")),
                         "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12")


class DockerTest(unittest.TestCase):
    def test_image(self):
        with tempfile.TemporaryDirectory() as d:
            tar = os.path.join(d, "img.tar")
            make_image(tar)
            res = scan_image(tar, offline=True)
            names = {(c.ecosystem, c.name, c.version) for c in res.components}
            self.assertIn(("Debian:12", "openssl", "3.0.9-1"), names)   # usa pacote-fonte
            self.assertIn(("Debian:12", "bash", "5.2-1"), names)
            self.assertIn(("PyPI", "flask", "0.12"), names)
            self.assertIn(("PyPI", "urllib3", "1.26.5"), names)
            titles = " ".join(f.title for f in res.findings)
            self.assertIn("root", titles)
            self.assertIn("variável de ambiente", titles)
            self.assertIn("Porta administrativa", titles)
            self.assertIn("curl | sh", titles)
            # .env removido por whiteout na camada 2 => sem achado de segredo em arquivo
            self.assertFalse(any("/root/.env" in f.file for f in res.findings))


class WebTest(unittest.TestCase):
    def test_api(self):
        with tempfile.TemporaryDirectory() as proj, tempfile.TemporaryDirectory() as data:
            write(proj, "a.py", "eval(x)\n")
            srv = make_server("127.0.0.1", 0, proj, data)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{port}"
            tok = srv.ctx.token

            def call(path, method="GET", body=None, token=tok):
                req = urllib.request.Request(
                    base + path, method=method,
                    data=json.dumps(body).encode() if body else None,
                    headers={"X-LabScan-Token": token, "Content-Type": "application/json"})
                try:
                    with urllib.request.urlopen(req) as r:
                        return r.status, r.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()

            self.assertEqual(call("/api/scans", token="x")[0], 401)
            self.assertEqual(call("/api/scan", "POST", {"kind": "path", "target": "/etc"})[0], 400)
            code, out = call("/api/scan", "POST", {"kind": "path", "target": proj, "offline": True})
            self.assertEqual(code, 202)
            jid = json.loads(out)["id"]
            for _ in range(50):
                job = json.loads(call("/api/scans/" + jid)[1])
                if job["status"] != "running":
                    break
                time.sleep(0.1)
            self.assertEqual(job["status"], "done")
            self.assertEqual(job["data"]["summary"]["total"], 1)
            self.assertEqual(json.loads(call(f"/api/scans/{jid}/sbom")[1])["bomFormat"], "CycloneDX")
            page = urllib.request.urlopen(base + "/").read().decode()
            self.assertIn("LabScan", page)
            self.assertNotIn("__NONCE__", page)
            # Host forjado (DNS rebinding) deve ser rejeitado
            req = urllib.request.Request(base + "/", headers={"Host": "evil.example"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req)
            self.assertEqual(cm.exception.code, 403)
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
