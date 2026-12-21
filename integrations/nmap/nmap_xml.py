"""Importa a saída XML do nmap (`nmap -oX arquivo.xml`) para o modelo de eventos."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from core.events import EventManager


def ler_xml(caminho: str | Path) -> list[dict]:
    raiz = ET.parse(caminho).getroot()
    hosts = []
    for host in raiz.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        endereco = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                endereco = addr.get("addr", "")
                break
        nomes = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
        portas = []
        for porta in host.findall("ports/port"):
            servico = porta.find("service")
            estado = porta.find("state")
            portas.append(
                {
                    "porta": int(porta.get("portid", "0")),
                    "protocolo": porta.get("protocol", ""),
                    "estado": estado.get("state", "") if estado is not None else "",
                    "servico": servico.get("name", "") if servico is not None else "",
                    "produto": servico.get("product", "") if servico is not None else "",
                    "versao": servico.get("version", "") if servico is not None else "",
                }
            )
        hosts.append({"ip": endereco, "hostnames": nomes, "portas": portas})
    return hosts


def importar(caminho: str | Path, eventos: EventManager | None = None) -> list[dict]:
    hosts = ler_xml(caminho)
    if eventos:
        for host in hosts:
            abertas = [p for p in host["portas"] if p["estado"] == "open"]
            eventos.emitir(
                "nmap.host",
                "integracao.nmap",
                host["ip"],
                hostnames=host["hostnames"],
                portas_abertas=len(abertas),
            )
            for porta in abertas:
                descricao = " ".join(x for x in (porta["servico"], porta["produto"], porta["versao"]) if x)
                eventos.emitir(
                    "nmap.servico",
                    "integracao.nmap",
                    host["ip"],
                    porta=porta["porta"],
                    servico=descricao or "desconhecido",
                )
    return hosts
