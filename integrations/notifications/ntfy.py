"""Notificações via ntfy (https://ntfy.sh ou servidor próprio)."""
from __future__ import annotations

import urllib.request


def montar_pedido(url_topico: str, mensagem: str, titulo: str = "cyber-lab") -> tuple[str, dict, bytes]:
    """Monta (url, headers, corpo) do POST no tópico ntfy."""
    headers = {"Title": titulo, "Priority": "high", "Tags": "shield"}
    return url_topico, headers, mensagem.encode("utf-8")


def enviar(url_topico: str, mensagem: str, titulo: str = "cyber-lab", timeout: float = 5.0) -> int:
    """Envia de verdade e devolve o status HTTP."""
    url, headers, corpo = montar_pedido(url_topico, mensagem, titulo)
    pedido = urllib.request.Request(url, data=corpo, headers=headers, method="POST")
    with urllib.request.urlopen(pedido, timeout=timeout) as resposta:
        return resposta.status
