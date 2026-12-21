"""Event manager: fila central de eventos com persistência em JSONL."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


SEVERIDADES = ("info", "suspeito", "alerta")


@dataclass
class Evento:
    tipo: str
    modulo: str
    alvo: str = ""
    severidade: str = "info"
    dados: dict = field(default_factory=dict)
    quando: str = field(default_factory=agora)


def _ts(quando: str) -> datetime:
    return datetime.fromisoformat(quando)


class EventManager:
    def __init__(self, arquivo: str | Path | None = None, guardar_em_memoria: bool = True):
        self.arquivo = Path(arquivo) if arquivo else None
        self._guardar = guardar_em_memoria
        self._eventos: list[Evento] = []
        if self.arquivo:
            self.arquivo.parent.mkdir(parents=True, exist_ok=True)

    def emitir(
        self,
        tipo: str,
        modulo: str,
        alvo: str = "",
        severidade: str = "info",
        quando: str | None = None,
        **dados,
    ) -> Evento:
        if severidade not in SEVERIDADES:
            raise ValueError(f"severidade inválida: {severidade!r} (use {SEVERIDADES})")
        evento = Evento(tipo=tipo, modulo=modulo, alvo=alvo, severidade=severidade, dados=dados, quando=quando or agora())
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
        """Contagem por tipo de evento (base para correlação)."""
        contagem: dict[str, int] = {}
        for evento in self._eventos:
            if alvo is not None and evento.alvo != alvo:
                continue
            contagem[evento.tipo] = contagem.get(evento.tipo, 0) + 1
        return contagem

    def correlacionar(self, janela_s: float = 300.0) -> list[dict]:
        """Alvos com >= 2 tipos distintos de evento suspeito dentro da janela."""
        por_alvo: dict[str, list[Evento]] = {}
        for evento in self._eventos:
            if evento.severidade in ("suspeito", "alerta"):
                por_alvo.setdefault(evento.alvo, []).append(evento)

        resultados = []
        for alvo, eventos in por_alvo.items():
            eventos.sort(key=lambda e: e.quando)
            inicio = 0
            melhor_total = 0
            melhores_tipos: list[str] = []
            for fim, evento in enumerate(eventos):
                while (_ts(evento.quando) - _ts(eventos[inicio].quando)).total_seconds() > janela_s:
                    inicio += 1
                tipos = sorted({e.tipo for e in eventos[inicio : fim + 1]})
                if len(tipos) > len(melhores_tipos):
                    melhores_tipos = tipos
                    melhor_total = fim - inicio + 1
            if len(melhores_tipos) >= 2:
                resultados.append({"alvo": alvo, "tipos": melhores_tipos, "total": melhor_total})
        return resultados

    @classmethod
    def carregar(cls, arquivo: str | Path) -> "EventManager":
        caminho = Path(arquivo)
        gerenciador = cls(arquivo=caminho)
        if not caminho.is_file():
            return gerenciador
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if linha:
                gerenciador._eventos.append(Evento(**json.loads(linha)))
        return gerenciador
