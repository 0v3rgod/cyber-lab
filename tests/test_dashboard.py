import json
import threading
import urllib.error
import urllib.request

import pytest

from core.config import Config
from dashboard.app import criar_servidor


@pytest.fixture()
def dashboard(tmp_path):
    config = Config()
    config.eventos = str(tmp_path / "eventos.jsonl")
    config.historico = str(tmp_path / "historico.jsonl")
    (tmp_path / "eventos.jsonl").write_text(
        json.dumps(
            {
                "tipo": "alerta.forca_bruta",
                "modulo": "log_monitor",
                "alvo": "203.0.113.10",
                "severidade": "alerta",
                "dados": {"falhas": 7},
                "quando": "2026-12-21T03:20:00+00:00",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    servidor = criar_servidor("127.0.0.1", 0, config)
    thread = threading.Thread(target=servidor.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{servidor.server_address[1]}"
    finally:
        servidor.shutdown()
        servidor.server_close()
        thread.join(timeout=5)


def test_dashboard_pagina(dashboard):
    with urllib.request.urlopen(f"{dashboard}/", timeout=5) as resposta:
        corpo = resposta.read().decode("utf-8")
    assert resposta.status == 200
    assert "dashboard" in corpo
    assert "alerta.forca_bruta" in corpo
    assert "203.0.113.10" in corpo


def test_dashboard_api_eventos(dashboard):
    with urllib.request.urlopen(f"{dashboard}/api/eventos.json", timeout=5) as resposta:
        dados = json.loads(resposta.read())
    assert dados[0]["tipo"] == "alerta.forca_bruta"
    assert dados[0]["severidade"] == "alerta"


def test_dashboard_404(dashboard):
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"{dashboard}/nada", timeout=5)


def test_dashboard_com_token(tmp_path):
    config = Config()
    config.eventos = str(tmp_path / "eventos.jsonl")
    config.historico = str(tmp_path / "historico.jsonl")
    servidor = criar_servidor("127.0.0.1", 0, config, token="segredo")
    thread = threading.Thread(target=servidor.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{servidor.server_address[1]}"
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{base}/", timeout=5)
        assert exc.value.code == 401

        pedido = urllib.request.Request(f"{base}/", headers={"Authorization": "Bearer segredo"})
        with urllib.request.urlopen(pedido, timeout=5) as resposta:
            assert resposta.status == 200

        with urllib.request.urlopen(f"{base}/api/eventos.json?token=segredo", timeout=5) as resposta:
            assert resposta.status == 200

        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"{base}/?token=errado", timeout=5)
    finally:
        servidor.shutdown()
        servidor.server_close()
        thread.join(timeout=5)
