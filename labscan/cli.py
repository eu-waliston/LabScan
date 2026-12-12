"""Interface de linha de comando do LabScan."""
import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .core import SEV_ORDER, ScanResult
from .docker_scan import scan_image
from .engine import scan_path
from .report import print_console, render_html
from .rules import load_rules
from .sbom import build_cyclonedx

COMMANDS = {"scan", "image", "serve", "rules"}


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--offline", action="store_true", help="não consulta a OSV.dev")
    p.add_argument("--json", metavar="ARQ", help="salva relatório JSON")
    p.add_argument("--html", metavar="ARQ", help="salva relatório HTML")
    p.add_argument("--sbom", metavar="ARQ", help="salva SBOM CycloneDX 1.5 (JSON)")
    p.add_argument("--min-severity", default="LOW", type=str.upper, choices=list(SEV_ORDER),
                   help="severidade mínima exibida (padrão: LOW)")
    p.add_argument("--fail-on", type=str.upper, choices=list(SEV_ORDER),
                   help="código de saída 1 se houver achado >= severidade (CI)")
    return p


def _rules_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rules", action="append", default=[], metavar="CAMINHO",
                   help="arquivo/diretório com regras YAML (repetível)")
    p.add_argument("--disable-rule", action="append", default=[], metavar="ID",
                   help="desativa uma regra pelo id (repetível)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="labscan", description="LabScan - scanner de "
                                "vulnerabilidades para laboratório (uso defensivo).")
    p.add_argument("--version", action="version", version="labscan " + __version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", parents=[_common()], help="analisa um diretório ou arquivo")
    s.add_argument("target")
    _rules_args(s)

    i = sub.add_parser("image", parents=[_common()],
                       help="analisa uma imagem Docker (nome ou .tar de 'docker save')")
    i.add_argument("image")

    w = sub.add_parser("serve", help="inicia o dashboard web local")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--root", default=os.getcwd(),
                   help="diretório raiz permitido para análises (padrão: diretório atual)")
    w.add_argument("--data-dir", default=None, help="onde guardar o histórico (~/.labscan)")
    w.add_argument("--allow-host", action="append", default=[],
                   help="nome de host adicional aceito no cabeçalho Host")
    _rules_args(w)

    r = sub.add_parser("rules", help="lista/valida as regras carregadas")
    _rules_args(r)
    return p


def _finish(result: ScanResult, args) -> int:
    result.findings = [f for f in result.findings
                       if SEV_ORDER[f.severity] >= SEV_ORDER[args.min_severity]]
    data = result.to_dict()
    print_console(data)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(data))
    if args.sbom:
        with open(args.sbom, "w", encoding="utf-8") as fh:
            json.dump(build_cyclonedx(data), fh, indent=2, ensure_ascii=False)
    if args.fail_on and any(SEV_ORDER[f.severity] >= SEV_ORDER[args.fail_on]
                            for f in result.findings):
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "scan")  # compatibilidade: `labscan CAMINHO`
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0

    rules = None
    if args.cmd in ("scan", "serve", "rules"):
        rules, warns = load_rules(args.rules, args.disable_rule)
        for w in warns:
            print(f"[!] regras: {w}", file=sys.stderr)

    if args.cmd == "rules":
        for r in sorted(rules, key=lambda x: x.id):
            print(f"{r.id:<10} {r.severity:<8} {r.cwe:<8} {r.title}  [{r.source}]")
        print(f"\n{len(rules)} regras ativas.")
        return 0

    if args.cmd == "scan":
        if not os.path.exists(args.target):
            print("Alvo não encontrado.", file=sys.stderr)
            return 2
        return _finish(scan_path(args.target, args.offline, rules), args)

    if args.cmd == "image":
        try:
            return _finish(scan_image(args.image, args.offline), args)
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "serve":
        from .web import make_server
        srv = make_server(args.host, args.port, args.root, args.data_dir, rules,
                          args.allow_host)
        host = "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print("[!] Atenção: servidor exposto fora do loopback. Use apenas em rede "
                  "confiável e proteja o token.", file=sys.stderr)
        print(f"LabScan dashboard (raiz de análise: {srv.ctx.root})")
        print(f"Abra: http://{host}:{srv.server_address[1]}/?token={srv.ctx.token}")
        print("Ctrl+C para encerrar.")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nEncerrado.")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
