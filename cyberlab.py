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
from core.engine import Contexto, Engine
from core.events import EventManager
from core.history import Historico
from core.portas import PORTAS_COMUNS, parse_portas
from core.reports import gerar_relatorio
from core.scope import ForaDeEscopo, verificar
from dashboard.app import criar_servidor as criar_dashboard
from integrations.nmap.nmap_xml import importar as importar_nmap
from integrations.notifications.ntfy import enviar as enviar_ntfy
from integrations.suricata.eve import importar as importar_suricata
from modules.attack_simulator.simulador import simular_conexao, simular_forca_bruta, simular_reconhecimento
from modules.network_mapper.mapper import comparar, mapear
from modules.siem import correlacionar_e_alertar
from modules.vulnerability.assessment import avaliar_mapa, emitir_achados, resumo


def _tarefa_mapper(host: str, portas: list[int], config: Config, gerenciador: EventManager):
    def tarefa(ctx: Contexto) -> dict:
        return mapear([host], portas, timeout=config.timeout_padrao, workers=config.workers, eventos=gerenciador)

    return tarefa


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

    p_historico = sub.add_parser("historico", help="lista execuções registradas")
    p_historico.add_argument("--modulo", default=None)
    p_historico.add_argument("--alvo", default=None)
    p_historico.add_argument("--ultimas", type=int, default=None)

    p_relatorio = sub.add_parser("relatorio", help="gera relatório JSON + HTML dos eventos e execuções")
    p_relatorio.add_argument("--titulo", default="Relatório cyber-lab")

    p_mapper = sub.add_parser("mapper", help="mapeia hosts, portas e serviços da rede local")
    p_mapper.add_argument("--hosts", default="127.0.0.1", help="hosts separados por vírgula")
    p_mapper.add_argument("--ports", default=None, help="portas: '22,80,443' ou '1-1024' (padrão: comuns + 2222)")
    p_mapper.add_argument("--salvar", default=None, help="arquivo do mapa (padrão: o da configuração)")

    p_importar = sub.add_parser("importar", help="importa resultados de ferramentas externas")
    p_importar.add_argument("origem", choices=["nmap", "suricata"])
    p_importar.add_argument("arquivo")

    p_siem = sub.add_parser("siem", help="correlaciona eventos suspeitos e notifica (ntfy)")
    p_siem.add_argument("--janela", type=float, default=5.0, help="janela de correlação em minutos (padrão: 5)")
    p_siem.add_argument("--ntfy", default=None, help="URL do tópico ntfy, ex.: https://ntfy.sh/meu-topico")
    p_siem.add_argument("--enviar", action="store_true", help="envia de verdade (padrão: dry-run)")

    p_dashboard = sub.add_parser("dashboard", help="serve o dashboard somente leitura em 127.0.0.1")
    p_dashboard.add_argument("--porta", type=int, default=None, help="porta (padrão: a da configuração)")

    p_simular = sub.add_parser("simular", help="roda cenários controlados no laboratório")
    p_simular.add_argument("--cenario", choices=["forca_bruta", "reconhecimento", "conexao", "todos"], default="todos")
    p_simular.add_argument("--host", default="127.0.0.1")
    p_simular.add_argument("--ports", default="2222,8000")

    p_avaliar = sub.add_parser("avaliar", help="avalia riscos dos serviços encontrados")
    p_avaliar.add_argument("--hosts", default="127.0.0.1")
    p_avaliar.add_argument("--ports", default=None, help="portas: '22,80,443' ou '1-1024' (padrão: comuns + 2222)")
    p_avaliar.add_argument("--mapa", default=None, help="usa um mapa salvo em JSON em vez de escanear")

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

    if args.comando == "historico":
        execucoes = Historico(config.resolver(config.historico)).listar(
            modulo=args.modulo, alvo=args.alvo, ultimas=args.ultimas
        )
        if not execucoes:
            print(f"nenhuma execução em {config.resolver(config.historico)}")
            return 0
        for execucao in execucoes:
            print(f"{execucao.id}  {execucao.modulo:<12} {execucao.alvo:<16} {execucao.resultado:<8} {execucao.inicio}")
        return 0

    if args.comando == "relatorio":
        lista_eventos = EventManager.carregar(config.resolver(config.eventos)).eventos
        execucoes = Historico(config.resolver(config.historico)).listar()
        json_path, html_path = gerar_relatorio(args.titulo, lista_eventos, execucoes, config.resolver(config.relatorios))
        print(f"json: {json_path}")
        print(f"html: {html_path}")
        return 0

    if args.comando == "mapper":
        try:
            portas = parse_portas(args.ports) if args.ports else sorted(set(PORTAS_COMUNS) | {2222})
        except ValueError as exc:
            parser.error(str(exc))
        hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
        eventos = EventManager(config.resolver(config.eventos))
        engine = Engine(config, eventos, historico=Historico(config.resolver(config.historico)))
        mapa: dict = {}
        for host in hosts:
            resultado = engine.executar("mapper", host, _tarefa_mapper(host, portas, config, eventos))
            if resultado.ok:
                mapa.update(resultado.valor)
        destino = config.resolver(args.salvar or config.mapa)
        anterior = json.loads(destino.read_text(encoding="utf-8")) if destino.is_file() else {}
        diferencas = comparar(anterior, mapa)
        if diferencas["novos_hosts"]:
            eventos.emitir(
                "mapper.novo_host",
                "network_mapper",
                ",".join(diferencas["novos_hosts"]),
                severidade="suspeito",
                hosts=diferencas["novos_hosts"],
            )
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(json.dumps(mapa, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for host, servicos in mapa.items():
            print(f"{host}: {len(servicos)} porta(s) aberta(s)")
            for porta, servico in servicos.items():
                banner = f"  {servico['banner']}" if servico["banner"] else ""
                print(f"  {int(porta):>5}/tcp {servico['nome']}{banner}")
        if diferencas["novos_hosts"]:
            print(f"novos hosts: {', '.join(diferencas['novos_hosts'])}")
        if diferencas["novas_portas"]:
            print(f"novas portas: {diferencas['novas_portas']}")
        print(f"mapa salvo em {destino}")
        return 0

    if args.comando == "importar":
        eventos = EventManager(config.resolver(config.eventos))
        if args.origem == "nmap":
            hosts = importar_nmap(args.arquivo, eventos)
            print(f"{len(hosts)} host(s) importado(s) do nmap")
        else:
            alertas = importar_suricata(args.arquivo, eventos)
            print(f"{len(alertas)} alerta(s) importado(s) do Suricata")
        return 0

    if args.comando == "siem":
        eventos = EventManager.carregar(config.resolver(config.eventos))

        def notificar(mensagem: str) -> None:
            if not args.ntfy:
                return
            if not args.enviar:
                print(f"[dry-run] POST {args.ntfy} -> {mensagem}")
                return
            print(f"ntfy: HTTP {enviar_ntfy(args.ntfy, mensagem)}")

        correlacionados = correlacionar_e_alertar(eventos, args.janela * 60, notificar)
        if not correlacionados:
            print("nenhuma correlação encontrada")
        for item in correlacionados:
            print(f"alerta: {item['alvo']} -> {', '.join(item['tipos'])} ({item['total']} eventos)")
        return 0

    if args.comando == "dashboard":
        porta = args.porta or config.dashboard_porta
        servidor = criar_dashboard("127.0.0.1", porta, config)
        print(f"dashboard em http://127.0.0.1:{porta} (Ctrl+C para parar)")
        try:
            servidor.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            servidor.server_close()
        return 0

    if args.comando == "simular":
        try:
            portas = parse_portas(args.ports)
        except ValueError as exc:
            parser.error(str(exc))
        eventos = EventManager(config.resolver(config.eventos))
        engine = Engine(config, eventos, historico=Historico(config.resolver(config.historico)))
        cenarios = ["forca_bruta", "reconhecimento", "conexao"] if args.cenario == "todos" else [args.cenario]
        for cenario in cenarios:
            if cenario == "forca_bruta":
                resultado = engine.executar("simulador", args.host, lambda ctx: simular_forca_bruta())
                valores = [resultado.valor] if resultado.ok else []
            elif cenario == "reconhecimento":
                resultado = engine.executar(
                    "simulador", args.host,
                    lambda ctx: simular_reconhecimento(args.host, portas, config.timeout_padrao),
                )
                valores = [resultado.valor] if resultado.ok else []
            else:
                resultado = engine.executar(
                    "simulador", args.host,
                    lambda ctx: [simular_conexao(args.host, porta, config.timeout_padrao) for porta in portas],
                )
                valores = resultado.valor if resultado.ok else []
            for item in valores:
                marca = "detectado" if item.detectado else "não detectado"
                print(f"{item.cenario:<14} {marca:<14} detector: {item.detector:<15} {item.detalhes}")
                eventos.emitir(
                    "simulador.cenario",
                    "simulador",
                    args.host,
                    cenario=item.cenario,
                    detectado=item.detectado,
                    detector=item.detector,
                )
            if not resultado.ok:
                print(f"{cenario}: falhou ({resultado.erro})")
        return 0

    if args.comando == "avaliar":
        eventos = EventManager(config.resolver(config.eventos))
        if args.mapa:
            caminho_mapa = config.resolver(args.mapa)
            if not caminho_mapa.is_file():
                parser.error(f"mapa não encontrado: {caminho_mapa}")
            mapa = json.loads(caminho_mapa.read_text(encoding="utf-8"))
        else:
            try:
                portas = parse_portas(args.ports) if args.ports else sorted(set(PORTAS_COMUNS) | {2222})
            except ValueError as exc:
                parser.error(str(exc))
            hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
            engine = Engine(config, eventos, historico=Historico(config.resolver(config.historico)))
            mapa = {}
            for host in hosts:
                resultado = engine.executar("avaliador", host, _tarefa_mapper(host, portas, config, eventos))
                if resultado.ok:
                    mapa.update(resultado.valor)
        achados = avaliar_mapa(mapa)
        for achado in achados:
            print(f"[{achado.severidade.upper():<7}] {achado.host}:{achado.porta:<5} {achado.titulo} -> {achado.recomendacao}")
        emitir_achados(achados, eventos)
        contagem = resumo(achados)
        print(f"{contagem['alerta']} alerta(s), {contagem['suspeito']} suspeito(s), {contagem['info']} info")
        return 0

    caminho = config.resolver(args.arquivo or config.eventos)
    gerenciador = EventManager.carregar(caminho)
    lista = gerenciador.filtrar(tipo=args.tipo, modulo=args.modulo)
    if not lista:
        print(f"nenhum evento em {caminho}")
        return 0
    for evento in lista:
        linha = {"quando": evento.quando, "tipo": evento.tipo, "modulo": evento.modulo, "alvo": evento.alvo}
        linha.update(evento.dados)
        print(json.dumps(linha, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
