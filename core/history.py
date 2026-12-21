"""Histórico de execuções do cyber-lab (JSONL)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def novo_id() -> str:
    carimbo = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{carimbo}-{uuid4().hex[:6]}"


@dataclass
class Execucao:
    id: str
    inicio: str
    fim: str
    modulo: str
    alvo: str
    ip: str
    autorizado: bool
    resultado: str  # ok | erro | timeout | negado
    parametros: dict = field(default_factory=dict)
    detalhes: dict = field(default_factory=dict)


class Historico:
    def __init__(self, arquivo: str | Path):
        self.arquivo = Path(arquivo)
        self.arquivo.parent.mkdir(parents=True, exist_ok=True)

    def registrar(self, execucao: Execucao) -> None:
        with self.arquivo.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(execucao), ensure_ascii=False) + "\n")

    def listar(
        self,
        modulo: str | None = None,
        alvo: str | None = None,
        ultimas: int | None = None,
    ) -> list[Execucao]:
        if not self.arquivo.is_file():
            return []
        execucoes = [
            Execucao(**json.loads(linha))
            for linha in self.arquivo.read_text(encoding="utf-8").splitlines()
            if linha.strip()
        ]
        if modulo is not None:
            execucoes = [e for e in execucoes if e.modulo == modulo]
        if alvo is not None:
            execucoes = [e for e in execucoes if e.alvo == alvo]
        if ultimas is not None:
            execucoes = execucoes[-ultimas:]
        return execucoes
