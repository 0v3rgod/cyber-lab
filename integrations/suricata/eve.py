"""Importa alertas do `eve.json` do Suricata para o modelo de eventos."""
from __future__ import annotations

import json
from pathlib import Path

from core.events import EventManager

# O Suricata usa severidade 1 (mais grave) a 4.
SEVERIDADE_POR_NIVEL = {1: "alerta", 2: "alerta", 3: "suspeito"}


def severidade(nivel: int | None) -> str:
    if nivel is None:
        return "info"
    return SEVERIDADE_POR_NIVEL.get(nivel, "info")


def ler_eve(caminho: str | Path) -> list[dict]:
    alertas = []
    for linha in Path(caminho).read_text(encoding="utf-8").splitlines():
        linha = linha.strip()
        if not linha:
            continue
        dados = json.loads(linha)
        if dados.get("event_type") != "alert":
            continue
        alerta = dados.get("alert", {})
        alertas.append(
            {
                "quando": dados.get("timestamp", ""),
                "origem": dados.get("src_ip", ""),
                "destino": dados.get("dest_ip", ""),
                "porta_destino": dados.get("dest_port"),
                "assinatura": alerta.get("signature", ""),
                "sid": alerta.get("signature_id"),
                "severidade_suricata": alerta.get("severity"),
            }
        )
    return alertas


def importar(caminho: str | Path, eventos: EventManager | None = None) -> list[dict]:
    alertas = ler_eve(caminho)
    if eventos:
        for alerta in alertas:
            eventos.emitir(
                "suricata.alerta",
                "integracao.suricata",
                alerta["origem"],
                severidade=severidade(alerta["severidade_suricata"]),
                assinatura=alerta["assinatura"],
                sid=alerta["sid"],
                destino=alerta["destino"],
                porta=alerta["porta_destino"],
            )
    return alertas
