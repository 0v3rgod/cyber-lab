"""Configuração central do cyber-lab.

Precedência (o último vence):
1. config/default.json
2. config/local.json (opcional, não versionado)
3. arquivo indicado pela variável CYBERLAB_CONFIG
4. arquivo passado em Config.carregar(arquivo)
"""
from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
DIR_CONFIG = RAIZ / "config"
PADRAO = DIR_CONFIG / "default.json"
LOCAL = DIR_CONFIG / "local.json"

ESCOPO_PADRAO = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]


@dataclass
class Config:
    escopo: list[str] = field(default_factory=lambda: list(ESCOPO_PADRAO))
    timeout_padrao: float = 0.5
    limite_tarefa: float = 60.0
    workers: int = 100
    saida: str = "out"
    log: str = "out/cyberlab.log"
    eventos: str = "out/eventos.jsonl"
    historico: str = "out/historico.jsonl"
    relatorios: str = "out/relatorios"
    mapa: str = "out/mapa.json"
    dashboard_porta: int = 8081
    dashboard_token: str = ""

    def __post_init__(self) -> None:
        self.redes_escopo()  # valida as redes na hora

    @classmethod
    def carregar(cls, arquivo: str | Path | None = None) -> Config:
        dados: dict = {}
        fontes = [PADRAO]
        if LOCAL.exists():
            fontes.append(LOCAL)
        env = os.environ.get("CYBERLAB_CONFIG")
        if env:
            fontes.append(Path(env))
        if arquivo:
            fontes.append(Path(arquivo))
        for fonte in fontes:
            if Path(fonte).is_file():
                dados.update(json.loads(Path(fonte).read_text(encoding="utf-8")))
        validos = {f.name for f in fields(cls)}
        desconhecidas = set(dados) - validos
        if desconhecidas:
            raise ValueError(f"chaves desconhecidas na configuração: {sorted(desconhecidas)}")
        return cls(**dados)

    def redes_escopo(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(ipaddress.ip_network(rede) for rede in self.escopo)

    def resolver(self, caminho: str | Path) -> Path:
        """Caminho relativo ao projeto (ou absoluto, se já for)."""
        destino = Path(caminho)
        return destino if destino.is_absolute() else RAIZ / destino

    def para_dict(self) -> dict:
        return asdict(self)

    def salvar(self, arquivo: str | Path) -> None:
        caminho = Path(arquivo)
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(json.dumps(self.para_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
