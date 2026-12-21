"""Escopo e autorização compartilhados por scanners, simuladores e módulos.

Todo alvo passa por aqui: nada de cada ferramenta inventar a sua validação.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

Ip = ipaddress.IPv4Address | ipaddress.IPv6Address
Redes = tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


class ForaDeEscopo(PermissionError):
    """O alvo não está no escopo autorizado do laboratório."""


@dataclass(frozen=True)
class Decisao:
    alvo: str
    ip: str
    autorizado: bool
    motivo: str


def resolver(alvo: str) -> str:
    """Resolve o alvo uma única vez (IPv4, como o resto do toolkit)."""
    try:
        return socket.gethostbyname(alvo)
    except socket.gaierror as exc:
        raise ValueError(f"não foi possível resolver {alvo!r}") from exc


def dentro_do_escopo(ip: Ip, redes: Redes) -> bool:
    return any(ip in rede for rede in redes if rede.version == ip.version)


def verificar(alvo: str, redes: Redes, autorizado: bool = False) -> Decisao:
    """Decide se o alvo pode ser usado.

    Dentro das redes do laboratório: sempre permitido.
    Fora delas: só com autorizado=True (e isso fica registrado em quem chama).
    """
    ip_txt = resolver(alvo)
    ip = ipaddress.ip_address(ip_txt)
    if dentro_do_escopo(ip, redes):
        return Decisao(alvo=alvo, ip=ip_txt, autorizado=True, motivo="dentro do escopo do laboratório")
    if autorizado:
        return Decisao(alvo=alvo, ip=ip_txt, autorizado=True, motivo="fora do escopo, mas com autorização explícita")
    lista = ", ".join(str(rede) for rede in redes)
    raise ForaDeEscopo(
        f"{alvo} ({ip_txt}) está fora do escopo ({lista}); "
        "use autorizado=True somente com permissão por escrito"
    )
