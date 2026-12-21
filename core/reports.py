"""Relatórios JSON e HTML padronizados."""
from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .events import Evento, agora
from .history import Execucao

ESTILO = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1f2328; }
h1, h2 { border-bottom: 1px solid #d0d7de; padding-bottom: .3rem; }
table { border-collapse: collapse; width: 100%; margin-bottom: 2rem; }
th, td { border: 1px solid #d0d7de; padding: .35rem .6rem; text-align: left; font-size: .9rem; }
th { background: #f6f8fa; }
.sev-alerta { color: #cf222e; font-weight: 600; }
.sev-suspeito { color: #9a6700; font-weight: 600; }
.resumo span { margin-right: 1.5rem; }
"""


def montar_relatorio(titulo: str, eventos: list[Evento], execucoes: list[Execucao]) -> dict:
    return {
        "titulo": titulo,
        "gerado_em": agora(),
        "resumo": {
            "eventos": len(eventos),
            "execucoes": len(execucoes),
            "suspeitos": sum(1 for e in eventos if e.severidade != "info"),
        },
        "eventos": [asdict(evento) for evento in eventos],
        "execucoes": [asdict(execucao) for execucao in execucoes],
    }


def renderizar_html(dados: dict) -> str:
    linhas_eventos = "\n".join(
        "<tr>"
        f"<td>{html.escape(e['quando'])}</td>"
        f"<td>{html.escape(e['tipo'])}</td>"
        f"<td>{html.escape(e['modulo'])}</td>"
        f"<td>{html.escape(e['alvo'])}</td>"
        f"<td class=\"sev-{html.escape(e['severidade'])}\">{html.escape(e['severidade'])}</td>"
        "</tr>"
        for e in dados["eventos"]
    )
    linhas_execucoes = "\n".join(
        "<tr>"
        f"<td>{html.escape(x['id'])}</td>"
        f"<td>{html.escape(x['modulo'])}</td>"
        f"<td>{html.escape(x['alvo'])}</td>"
        f"<td>{html.escape(x['resultado'])}</td>"
        f"<td>{html.escape(x['inicio'])}</td>"
        "</tr>"
        for x in dados["execucoes"]
    )
    resumo = dados["resumo"]
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>{html.escape(dados['titulo'])}</title>
<style>{ESTILO}</style>
</head>
<body>
<h1>{html.escape(dados['titulo'])}</h1>
<p class="resumo">
<span>gerado em {html.escape(dados['gerado_em'])}</span>
<span>{resumo['eventos']} evento(s)</span>
<span>{resumo['execucoes']} execução(ões)</span>
<span>{resumo['suspeitos']} suspeito(s)/alerta(s)</span>
</p>

<h2>Eventos</h2>
<table>
<thead><tr><th>Quando</th><th>Tipo</th><th>Módulo</th><th>Alvo</th><th>Severidade</th></tr></thead>
<tbody>
{linhas_eventos}
</tbody>
</table>

<h2>Execuções</h2>
<table>
<thead><tr><th>ID</th><th>Módulo</th><th>Alvo</th><th>Resultado</th><th>Início</th></tr></thead>
<tbody>
{linhas_execucoes}
</tbody>
</table>
</body>
</html>
"""


def gerar_relatorio(
    titulo: str,
    eventos: list[Evento],
    execucoes: list[Execucao],
    destino: str | Path,
) -> tuple[Path, Path]:
    dados = montar_relatorio(titulo, eventos, execucoes)
    pasta = Path(destino)
    pasta.mkdir(parents=True, exist_ok=True)
    base = pasta / f"relatorio-{datetime.now():%Y%m%d-%H%M%S}"
    json_path = base.with_suffix(".json")
    html_path = base.with_suffix(".html")
    json_path.write_text(json.dumps(dados, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    html_path.write_text(renderizar_html(dados), encoding="utf-8")
    return json_path, html_path
