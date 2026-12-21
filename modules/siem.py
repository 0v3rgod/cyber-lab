"""Mini SIEM: correlaciona eventos suspeitos e dispara notificações."""
from __future__ import annotations

from collections.abc import Callable

from core.events import EventManager


def correlacionar_e_alertar(
    eventos: EventManager,
    janela_s: float = 300.0,
    notificar: Callable[[str], None] | None = None,
) -> list[dict]:
    """Correlaciona, emite `alerta.correlacionado` e chama notificar() por alerta."""
    correlacionados = eventos.correlacionar(janela_s)
    for item in correlacionados:
        mensagem = f"correlação em {item['alvo']}: {', '.join(item['tipos'])} ({item['total']} eventos)"
        eventos.emitir(
            "alerta.correlacionado",
            "siem",
            item["alvo"],
            severidade="alerta",
            mensagem=mensagem,
            tipos=item["tipos"],
            total=item["total"],
        )
        if notificar:
            notificar(mensagem)
    return correlacionados
