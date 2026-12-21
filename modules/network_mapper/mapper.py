"""Network mapper: descobre hosts, portas e serviços da rede local.

Uso típico (via CLI, que aplica escopo e registra eventos/histórico):
    python3 cyberlab.py mapper --hosts 127.0.0.1 --ports 1-10000
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

from core.events import EventManager


@dataclass
class Servico:
    porta: int
    nome: str = "desconhecido"
    banner: str = ""


def nome_servico(porta: int) -> str:
    try:
        return socket.getservbyport(porta, "tcp")
    except OSError:
        return "desconhecido"


def escanear_host(host: str, portas: list[int], timeout: float = 0.3, workers: int = 100) -> dict[int, Servico]:
    """Conexões TCP em paralelo; devolve só as portas abertas, com banner quando houver."""

    def checar(porta: int) -> Servico | None:
        try:
            with socket.create_connection((host, porta), timeout=timeout) as sock:
                sock.settimeout(timeout)
                try:
                    dados = sock.recv(256)
                except OSError:
                    dados = b""
        except OSError:
            return None
        banner = dados.decode("utf-8", "replace").splitlines()[0].strip()[:100] if dados else ""
        return Servico(porta=porta, nome=nome_servico(porta), banner=banner)

    abertos: dict[int, Servico] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futuros = [pool.submit(checar, porta) for porta in portas]
        for futuro in as_completed(futuros):
            servico = futuro.result()
            if servico:
                abertos[servico.porta] = servico
    return dict(sorted(abertos.items()))


def mapear(
    hosts: list[str],
    portas: list[int],
    timeout: float = 0.3,
    workers: int = 100,
    eventos: EventManager | None = None,
) -> dict[str, dict[str, dict]]:
    mapa: dict[str, dict[str, dict]] = {}
    for host in hosts:
        servicos = escanear_host(host, portas, timeout=timeout, workers=workers)
        mapa[host] = {str(porta): asdict(servico) for porta, servico in servicos.items()}
        if eventos:
            eventos.emitir("mapper.host", "network_mapper", host, portas=sorted(servicos), total=len(servicos))
    return mapa


def comparar(anterior: dict, atual: dict) -> dict:
    """Diferenças entre dois mapas: hosts novos/que sumiram e portas novas por host."""
    novas_portas = {}
    for host, portas in atual.items():
        novas = sorted(set(portas) - set(anterior.get(host, {})))
        if novas:
            novas_portas[host] = novas
    return {
        "novos_hosts": sorted(set(atual) - set(anterior)),
        "sumiram": sorted(set(anterior) - set(atual)),
        "novas_portas": novas_portas,
    }
