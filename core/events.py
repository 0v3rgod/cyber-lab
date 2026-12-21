"""Event manager: fila central de eventos com persistência em JSONL."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Evento:
    tipo: str
    modulo: str
    alvo: str = ""
    dados: dict = field(default_factory=dict)
    quando: str = field(default_factory=agora)


class EventManager:
    def __init__(self, arquivo: str | Path | None = None, guardar_em_memoria: bool = True):
        self.arquivo = Path(arquivo) if arquivo else None
        self._guardar = guardar_em_memoria
        self._eventos: list[Evento] = []
        if self.arquivo:
            self.arquivo.parent.mkdir(parents=True, exist_ok=True)

    def emitir(self, tipo: str, modulo: str, alvo: str = "", **dados) -> Evento:
        evento = Evento(tipo=tipo, modulo=modulo, alvo=alvo, dados=dados)
        if self._guardar:
            self._eventos.append(evento)
        if self.arquivo:
            with self.arquivo.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(evento), ensure_ascii=False) + "\n")
        return evento

    @property
    def eventos(self) -> list[Evento]:
        return list(self._eventos)

    def filtrar(self, tipo: str | None = None, modulo: str | None = None, alvo: str | None = None) -> list[Evento]:
        return [
            e
            for e in self._eventos
            if (tipo is None or e.tipo == tipo)
            and (modulo is None or e.modulo == modulo)
            and (alvo is None or e.alvo == alvo)
        ]

    def indicadores(self, alvo: str | None = None) -> dict[str, int]:
        """Contagem por tipo de evento (base para correlação nas próximas etapas)."""
        contagem: dict[str, int] = {}
        for evento in self._eventos:
            if alvo is not None and evento.alvo != alvo:
                continue
            contagem[evento.tipo] = contagem.get(evento.tipo, 0) + 1
        return contagem

    @classmethod
    def carregar(cls, arquivo: str | Path) -> "EventManager":
        gerenciador = cls(arquivo=None)
        caminho = Path(arquivo)
        if not caminho.is_file():
            return gerenciador
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if linha:
                gerenciador._eventos.append(Evento(**json.loads(linha)))
        return gerenciador
