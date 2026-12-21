#!/usr/bin/env python3
"""Dashboard web somente leitura do cyber-lab.

Escuta apenas em 127.0.0.1, sem escrita e sem rede externa:
- /                     página com eventos e execuções
- /api/eventos.json     eventos em JSONL
- /api/historico.json   execuções registradas

Uso: python3 cyberlab.py dashboard --porta 8081
"""
from __future__ import annotations

import hmac
import html
import json
import os
import sys
import urllib.parse
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.config import Config  # noqa: E402
from core.events import EventManager  # noqa: E402
from core.history import Historico  # noqa: E402

ESTILO = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1f2328; }
h1, h2 { border-bottom: 1px solid #d0d7de; padding-bottom: .3rem; }
table { border-collapse: collapse; width: 100%; margin-bottom: 2rem; }
th, td { border: 1px solid #d0d7de; padding: .35rem .6rem; text-align: left; font-size: .9rem; }
th { background: #f6f8fa; }
.sev-alerta { color: #cf222e; font-weight: 600; }
.sev-suspeito { color: #9a6700; font-weight: 600; }
"""


def pagina(eventos, execucoes) -> str:
    linhas_eventos = "\n".join(
        "<tr>"
        f"<td>{html.escape(e.quando)}</td>"
        f"<td>{html.escape(e.tipo)}</td>"
        f"<td>{html.escape(e.modulo)}</td>"
        f"<td>{html.escape(e.alvo)}</td>"
        f"<td class=\"sev-{html.escape(e.severidade)}\">{html.escape(e.severidade)}</td>"
        "</tr>"
        for e in eventos
    ) or '<tr><td colspan="5">nenhum evento</td></tr>'
    linhas_execucoes = "\n".join(
        "<tr>"
        f"<td>{html.escape(x.id)}</td>"
        f"<td>{html.escape(x.modulo)}</td>"
        f"<td>{html.escape(x.alvo)}</td>"
        f"<td>{html.escape(x.resultado)}</td>"
        f"<td>{html.escape(x.inicio)}</td>"
        "</tr>"
        for x in execucoes
    ) or '<tr><td colspan="5">nenhuma execução</td></tr>'
    return f"""<!doctype html>
<html lang="pt-BR">
<head><meta charset="utf-8"><title>cyber-lab</title><style>{ESTILO}</style></head>
<body>
<h1>cyber-lab · dashboard</h1>
<p>somente leitura · <a href="/api/eventos.json">eventos.json</a> · <a href="/api/historico.json">historico.json</a></p>

<h2>Últimos eventos</h2>
<table>
<thead><tr><th>Quando</th><th>Tipo</th><th>Módulo</th><th>Alvo</th><th>Severidade</th></tr></thead>
<tbody>
{linhas_eventos}
</tbody>
</table>

<h2>Últimas execuções</h2>
<table>
<thead><tr><th>ID</th><th>Módulo</th><th>Alvo</th><th>Resultado</th><th>Início</th></tr></thead>
<tbody>
{linhas_execucoes}
</tbody>
</table>
</body>
</html>
"""


def criar_servidor(host: str, porta: int, config: Config, token: str | None = None) -> ThreadingHTTPServer:
    eventos_path = config.resolver(config.eventos)
    historico_path = config.resolver(config.historico)
    if token is None:
        token = os.environ.get("CYBERLAB_DASHBOARD_TOKEN", config.dashboard_token)

    class Handler(BaseHTTPRequestHandler):
        def _autorizado(self) -> bool:
            if not token:
                return True
            cabecalho = self.headers.get("Authorization", "")
            if cabecalho.startswith("Bearer ") and hmac.compare_digest(cabecalho[7:], token):
                return True
            parametros = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            enviado = (parametros.get("token") or [""])[0]
            return bool(enviado) and hmac.compare_digest(enviado, token)

        def do_GET(self):  # noqa: N802 (nome exigido pela stdlib)
            if not self._autorizado():
                self._responder(
                    401,
                    "text/plain; charset=utf-8",
                    b"nao autorizado",
                    {"WWW-Authenticate": 'Bearer realm="cyber-lab"'},
                )
                return
            caminho = urllib.parse.urlparse(self.path).path
            if caminho in ("/", "/index.html"):
                eventos = EventManager.carregar(eventos_path).eventos[-50:]
                execucoes = Historico(historico_path).listar(ultimas=20)
                corpo = pagina(eventos, execucoes).encode("utf-8")
                self._responder(200, "text/html; charset=utf-8", corpo)
            elif caminho == "/api/eventos.json":
                dados = [asdict(e) for e in EventManager.carregar(eventos_path).eventos]
                self._responder(200, "application/json; charset=utf-8", json.dumps(dados, ensure_ascii=False).encode("utf-8"))
            elif caminho == "/api/historico.json":
                dados = [asdict(x) for x in Historico(historico_path).listar()]
                self._responder(200, "application/json; charset=utf-8", json.dumps(dados, ensure_ascii=False).encode("utf-8"))
            else:
                self._responder(404, "text/plain; charset=utf-8", b"nao encontrado")

        def _responder(self, codigo: int, tipo: str, corpo: bytes, cabecalhos: dict | None = None) -> None:
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(corpo)))
            for chave, valor in (cabecalhos or {}).items():
                self.send_header(chave, valor)
            self.end_headers()
            self.wfile.write(corpo)

        def log_message(self, formato, *args):  # silencia o ruído no console
            pass

    return ThreadingHTTPServer((host, porta), Handler)


def main() -> int:
    config = Config.carregar()
    servidor = criar_servidor("127.0.0.1", config.dashboard_porta, config)
    print(f"dashboard em http://127.0.0.1:{config.dashboard_porta} (Ctrl+C para parar)")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        servidor.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
