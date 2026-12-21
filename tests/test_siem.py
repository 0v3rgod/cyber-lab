from core.events import EventManager
from integrations.notifications.ntfy import montar_pedido
from modules.log_monitor.monitor import avaliar, coletar, monitorar
from modules.siem import correlacionar_e_alertar


def _falhas(quantidade: int, ip: str = "203.0.113.10") -> list[str]:
    return [
        f"Dec 21 03:0{i}:00 lab sshd[1]: Failed password for root from {ip} port {5000 + i} ssh2"
        for i in range(quantidade)
    ]


def test_monitorar_emite_eventos():
    eventos = EventManager()
    stats, alertas = monitorar(_falhas(5), eventos, limite=5, janela_s=300)
    assert stats["203.0.113.10"].falhas == 5
    assert any(a.tipo == "alerta.forca_bruta" for a in alertas)
    emitido = eventos.filtrar(tipo="alerta.forca_bruta")[0]
    assert emitido.severidade == "alerta"
    assert emitido.alvo == "203.0.113.10"


def test_avaliar_timestamp_ausente():
    stats = coletar(["sshd: Failed password for root from 203.0.113.9 port 1 ssh2"])
    alertas = avaliar(stats, limite=5)
    assert any(a.tipo == "alerta.timestamp_ausente" and a.severidade == "suspeito" for a in alertas)


def test_siem_correlaciona_e_notifica():
    eventos = EventManager()
    eventos.emitir("alerta.forca_bruta", "log_monitor", "203.0.113.10", severidade="alerta")
    eventos.emitir("alerta.login_suspeito", "log_monitor", "203.0.113.10", severidade="alerta")
    notificados: list[str] = []
    correlacionados = correlacionar_e_alertar(eventos, 300, notificados.append)
    assert len(correlacionados) == 1
    assert len(notificados) == 1
    assert "203.0.113.10" in notificados[0]
    emitido = eventos.filtrar(tipo="alerta.correlacionado")[0]
    assert emitido.severidade == "alerta"
    assert emitido.dados["tipos"] == ["alerta.forca_bruta", "alerta.login_suspeito"]


def test_siem_sem_correlacao():
    eventos = EventManager()
    eventos.emitir("x", "m", "1.2.3.4")
    notificados: list[str] = []
    assert correlacionar_e_alertar(eventos, 300, notificados.append) == []
    assert notificados == []


def test_ntfy_monta_pedido():
    url, headers, corpo = montar_pedido("https://ntfy.sh/lab", "olá", titulo="teste")
    assert url == "https://ntfy.sh/lab"
    assert headers["Title"] == "teste"
    assert corpo == "olá".encode()
