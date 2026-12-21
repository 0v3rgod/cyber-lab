"""Attack simulator: cenários controlados que exercitam as defesas do lab.

Tudo roda contra o próprio laboratório (127.0.0.1) ou gera logs sintéticos:
nada é enviado para fora. O objetivo é provar que as ferramentas defensivas
detectam cada comportamento.
"""
from __future__ import annotations

import socket
from dataclasses import dataclass, field

from modules.log_monitor.monitor import analisar


@dataclass
class Resultado:
    cenario: str
    detectado: bool
    detector: str = ""
    detalhes: dict = field(default_factory=dict)


def falhas_de_forca_bruta(usuario: str = "root", ip: str = "203.0.113.10", tentativas: int = 6) -> list[str]:
    """Linhas de log sintéticas com uma rajada de falhas (nada toca a rede)."""
    return [
        f"Dec 21 03:0{i}:00 lab sshd[1]: Failed password for {usuario} from {ip} port {5000 + i} ssh2"
        for i in range(tentativas)
    ]


def simular_forca_bruta(limite: int = 5, janela_s: float = 300.0) -> Resultado:
    stats, alertas = analisar(falhas_de_forca_bruta(), limite, janela_s)
    return Resultado(
        cenario="forca_bruta",
        detectado=any("força bruta" in alerta for alerta in alertas),
        detector="log_monitor",
        detalhes={"falhas": sum(st.falhas for st in stats.values()), "alertas": alertas},
    )


def simular_reconhecimento(host: str, portas: list[int], timeout: float = 0.3) -> Resultado:
    from modules.network_mapper.mapper import escanear_host

    servicos = escanear_host(host, portas, timeout=timeout)
    return Resultado(
        cenario="reconhecimento",
        detectado=bool(servicos),
        detector="network_mapper",
        detalhes={"portas": sorted(servicos), "servicos": {p: s.nome for p, s in servicos.items()}},
    )


def simular_conexao(host: str, porta: int, timeout: float = 0.3) -> Resultado:
    try:
        with socket.create_connection((host, porta), timeout=timeout):
            conectou = True
    except OSError:
        conectou = False
    return Resultado(
        cenario="conexao",
        detectado=conectou,
        detector=".",
        detalhes={"host": host, "porta": porta},
    )
