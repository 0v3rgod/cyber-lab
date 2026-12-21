"""Engine: executa tarefas com escopo, limite de tempo, cancelamento e eventos."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import log as log_mod
from .config import Config
from .events import EventManager
from .history import Execucao, Historico, agora, novo_id
from .scope import Decisao, ForaDeEscopo, Redes, verificar


class TarefaCancelada(Exception):
    """A tarefa foi cancelada (timeout ou pedido explícito)."""


@dataclass
class Contexto:
    """O que a tarefa recebe: configuração, eventos e cancelamento cooperativo."""

    nome: str
    alvo: str
    decisao: Decisao
    config: Config
    eventos: EventManager
    log: Any
    _cancelar: threading.Event = field(default_factory=threading.Event)

    def cancelar(self) -> None:
        self._cancelar.set()

    def cancelada(self) -> bool:
        return self._cancelar.is_set()

    def checar_cancelamento(self) -> None:
        if self.cancelada():
            raise TarefaCancelada(f"tarefa {self.nome!r} cancelada")

    def emitir(self, tipo: str, **dados) -> None:
        self.eventos.emitir(tipo, self.nome, self.alvo, **dados)


@dataclass
class Resultado:
    nome: str
    alvo: str
    ip: str
    ok: bool
    duracao: float
    valor: Any = None
    erro: str = ""


class Engine:
    def __init__(
        self,
        config: Config | None = None,
        eventos: EventManager | None = None,
        log=None,
        historico: Historico | None = None,
    ):
        self.config = config or Config.carregar()
        self.eventos = eventos or EventManager()
        self.historico = historico
        self.log = log or log_mod.configurar(arquivo=self.config.resolver(self.config.log))

    def _registrar(
        self,
        nome: str,
        alvo: str,
        ip: str,
        autorizado: bool,
        inicio_iso: str,
        resultado: str,
        parametros: dict,
        detalhes: dict,
    ) -> None:
        if self.historico is None:
            return
        self.historico.registrar(
            Execucao(
                id=novo_id(),
                inicio=inicio_iso,
                fim=agora(),
                modulo=nome,
                alvo=alvo,
                ip=ip,
                autorizado=autorizado,
                resultado=resultado,
                parametros=parametros,
                detalhes=detalhes,
            )
        )

    def executar(
        self,
        nome: str,
        alvo: str,
        funcao: Callable[[Contexto], Any],
        autorizado: bool = False,
        limite: float | None = None,
    ) -> Resultado:
        inicio = time.perf_counter()
        inicio_iso = agora()
        espera = self.config.limite_tarefa if limite is None else limite
        parametros = {"autorizado": autorizado, "limite": espera}
        redes: Redes = self.config.redes_escopo()
        try:
            decisao = verificar(alvo, redes, autorizado)
        except ForaDeEscopo as exc:
            self._registrar(nome, alvo, "", autorizado, inicio_iso, "negado", parametros, {"motivo": str(exc)})
            self.eventos.emitir("tarefa.negada", nome, alvo, motivo=str(exc))
            self.log.warning("tarefa negada", extra={"dados": {"tarefa": nome, "alvo": alvo, "motivo": str(exc)}})
            raise

        ctx = Contexto(nome=nome, alvo=alvo, decisao=decisao, config=self.config, eventos=self.eventos, log=self.log)
        self.eventos.emitir("tarefa.inicio", nome, alvo, ip=decisao.ip, motivo=decisao.motivo)

        caixa: dict[str, Any] = {}

        def rodar() -> None:
            try:
                caixa["valor"] = funcao(ctx)
            except BaseException as exc:  # devolvido ao chamador via caixa
                caixa["erro"] = exc

        thread = threading.Thread(target=rodar, daemon=True, name=f"tarefa-{nome}")
        thread.start()
        thread.join(espera)
        duracao = time.perf_counter() - inicio

        if thread.is_alive():
            ctx.cancelar()
            self._registrar(nome, alvo, decisao.ip, autorizado, inicio_iso, "timeout", parametros, {"limite": espera})
            self.eventos.emitir("tarefa.timeout", nome, alvo, limite=espera)
            self.log.warning("tarefa cancelada por timeout", extra={"dados": {"tarefa": nome, "alvo": alvo, "limite": espera}})
            return Resultado(nome=nome, alvo=alvo, ip=decisao.ip, ok=False, duracao=duracao, erro=f"timeout de {espera:g}s")

        if "erro" in caixa:
            erro = caixa["erro"]
            self._registrar(nome, alvo, decisao.ip, autorizado, inicio_iso, "erro", parametros, {"erro": str(erro)})
            self.eventos.emitir("tarefa.erro", nome, alvo, erro=str(erro))
            self.log.error("tarefa falhou", extra={"dados": {"tarefa": nome, "alvo": alvo, "erro": str(erro)}})
            return Resultado(nome=nome, alvo=alvo, ip=decisao.ip, ok=False, duracao=duracao, erro=str(erro))

        self._registrar(nome, alvo, decisao.ip, autorizado, inicio_iso, "ok", parametros, {"duracao": round(duracao, 3)})
        self.eventos.emitir("tarefa.fim", nome, alvo, duracao=round(duracao, 3))
        return Resultado(nome=nome, alvo=alvo, ip=decisao.ip, ok=True, duracao=duracao, valor=caixa.get("valor"))
