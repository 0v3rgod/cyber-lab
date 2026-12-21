#!/usr/bin/env python3
"""CLI do cyber-lab (Etapa 1: configuração, escopo e eventos).

Exemplos:
    python3 cyberlab.py config --json
    python3 cyberlab.py escopo 127.0.0.1
    python3 cyberlab.py escopo 8.8.8.8            # negado
    python3 cyberlab.py escopo 8.8.8.8 --autorizado
    python3 cyberlab.py eventos --tipo tarefa.fim
"""
from __future__ import annotations

import argparse
import json
import sys

from core.config import Config
from core.events import EventManager
from core.scope import ForaDeEscopo, verificar


def main() -> int:
    parser = argparse.ArgumentParser(prog="cyberlab", description="Núcleo do cyber-lab: escopo, configuração e eventos.")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_config = sub.add_parser("config", help="mostra a configuração efetiva")
    p_config.add_argument("--json", action="store_true", help="saída em JSON")

    p_escopo = sub.add_parser("escopo", help="verifica se um alvo está no escopo autorizado")
    p_escopo.add_argument("alvo")
    p_escopo.add_argument("--autorizado", action="store_true", help="confirma autorização para alvo fora do lab")

    p_eventos = sub.add_parser("eventos", help="lista eventos salvos em JSONL")
    p_eventos.add_argument("--arquivo", default=None, help="arquivo de eventos (padrão: o da configuração)")
    p_eventos.add_argument("--tipo", default=None)
    p_eventos.add_argument("--modulo", default=None)

    args = parser.parse_args()
    config = Config.carregar()

    if args.comando == "config":
        if args.json:
            print(json.dumps(config.para_dict(), ensure_ascii=False, indent=2))
        else:
            for chave, valor in config.para_dict().items():
                print(f"{chave}: {valor}")
        return 0

    if args.comando == "escopo":
        try:
            decisao = verificar(args.alvo, config.redes_escopo(), args.autorizado)
        except (ForaDeEscopo, ValueError) as exc:
            print(f"negado: {exc}", file=sys.stderr)
            return 2
        print(f"ok: {decisao.alvo} ({decisao.ip}) - {decisao.motivo}")
        return 0

    caminho = config.resolver(args.arquivo or config.eventos)
    gerenciador = EventManager.carregar(caminho)
    eventos = gerenciador.filtrar(tipo=args.tipo, modulo=args.modulo)
    if not eventos:
        print(f"nenhum evento em {caminho}")
        return 0
    for evento in eventos:
        linha = {"quando": evento.quando, "tipo": evento.tipo, "modulo": evento.modulo, "alvo": evento.alvo}
        linha.update(evento.dados)
        print(json.dumps(linha, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
