"""Relatórios: console, HTML e JSON (a partir de ScanResult.to_dict())."""
import html
import sys

from .core import SEVERITIES

COLORS = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626", "MEDIUM": "#d97706",
          "LOW": "#0891b2", "INFO": "#6b7280"}


def print_console(data: dict) -> None:
    ansi = {"CRITICAL": "\033[1;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m",
            "LOW": "\033[36m", "INFO": "\033[37m"}
    use_color = sys.stdout.isatty()
    for f in data["findings"]:
        tag = f"[{f['severity']}]"
        if use_color:
            tag = f"{ansi.get(f['severity'], '')}{tag}\033[0m"
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        rid = f" {f['rule_id']}" if f.get("rule_id") else ""
        print(f"{tag} {f['module']}{rid} | {f['title']}\n    {loc}  ({f['cwe']})\n"
              f"    > {f['detail']}\n    ✔ {f['recommendation']}\n")
    for n in data.get("notes", []):
        print(f"[i] {n}", file=sys.stderr)
    s = data["summary"]
    print("=" * 60)
    print(f"Alvo: {data['target']} ({data['kind']})")
    print(f"Arquivos: {data['nfiles']} | Componentes: {s['components']} | "
          f"Achados: {s['total']}")
    print(" | ".join(f"{k}: {s['counts'][k]}" for k in SEVERITIES))


def render_html(data: dict) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td><span class='b' style='background:{COLORS[f['severity']]}'>"
        f"{f['severity']}</span></td><td>{e(f['module'])}</td><td>{e(f['title'])}</td>"
        f"<td><code>{e(f['file'])}{':' + str(f['line']) if f['line'] else ''}</code></td>"
        f"<td>{e(f['cwe'])}</td><td><code>{e(f['detail'])}</code></td>"
        f"<td>{e(f['recommendation'])}</td></tr>" for f in data["findings"])
    counts = data["summary"]["counts"]
    cards = "".join(f"<div class='c'><b style='color:{COLORS[s]}'>{counts[s]}</b><br>{s}</div>"
                    for s in SEVERITIES)
    return f"""<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<title>LabScan - Relatório</title><style>
body{{font:14px system-ui;margin:2rem;color:#111}}h1{{margin:0}}
.c{{display:inline-block;padding:.8rem 1.2rem;margin:.5rem .5rem .5rem 0;border:1px solid #ddd;
border-radius:8px;text-align:center;font-size:12px}}.c b{{font-size:24px}}
table{{border-collapse:collapse;width:100%}}th,td{{border-bottom:1px solid #eee;padding:6px 8px;
text-align:left;vertical-align:top}}th{{background:#f5f5f5}}
.b{{color:#fff;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}}
code{{font-size:12px;word-break:break-all}}</style>
<h1>LabScan – Relatório de vulnerabilidades</h1>
<p>Alvo: <code>{e(data['target'])}</code> ({e(data['kind'])})<br>
Data: {e(data['started'])} | Arquivos: {data['nfiles']} |
Componentes: {data['summary']['components']}</p>
{cards}
<table><tr><th>Sev.</th><th>Módulo</th><th>Achado</th><th>Local</th><th>CWE</th>
<th>Evidência</th><th>Correção</th></tr>{rows}</table></html>"""
