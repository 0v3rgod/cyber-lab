import json

import pytest

from core.config import Config
from core.engine import Engine
from core.events import EventManager
from core.log import configurar
from core.scope import ForaDeEscopo, verificar


def test_config_padrao():
    config = Config.carregar()
    assert config.workers >= 1
    assert "127.0.0.0/8" in config.escopo


def test_config_override(tmp_path):
    arquivo = tmp_path / "cfg.json"
    arquivo.write_text(json.dumps({"workers": 7}), encoding="utf-8")
    config = Config.carregar(arquivo)
    assert config.workers == 7
    assert "127.0.0.0/8" in config.escopo  # herda o padrão


def test_config_chave_desconhecida(tmp_path):
    arquivo = tmp_path / "cfg.json"
    arquivo.write_text(json.dumps({"nao_existe": 1}), encoding="utf-8")
    with pytest.raises(ValueError):
        Config.carregar(arquivo)


def test_escopo_local_ok():
    decisao = verificar("127.0.0.1", Config().redes_escopo())
    assert decisao.autorizado
    assert decisao.ip == "127.0.0.1"


def test_escopo_publico_negado():
    with pytest.raises(ForaDeEscopo):
        verificar("8.8.8.8", Config().redes_escopo())


def test_escopo_publico_autorizado():
    decisao = verificar("8.8.8.8", Config().redes_escopo(), autorizado=True)
    assert decisao.autorizado
    assert "autorização" in decisao.motivo


def test_eventos_filtro_e_jsonl(tmp_path):
    arquivo = tmp_path / "ev.jsonl"
    gerenciador = EventManager(arquivo)
    gerenciador.emitir("scan.inicio", "scanner", "127.0.0.1")
    gerenciador.emitir("scan.fim", "scanner", "127.0.0.1", portas=2)
    gerenciador.emitir("alerta.forca_bruta", "logwatch", "203.0.113.10")
    assert len(gerenciador.filtrar(modulo="scanner")) == 2
    assert gerenciador.indicadores()["scan.inicio"] == 1
    recarregado = EventManager.carregar(arquivo)
    assert len(recarregado.eventos) == 3
    assert recarregado.eventos[1].dados == {"portas": 2}


def test_engine_executa_e_emite():
    eventos = EventManager()
    engine = Engine(config=Config(), eventos=eventos, log=configurar("teste-engine", console=False))
    resultado = engine.executar("demo", "127.0.0.1", lambda ctx: 42)
    assert resultado.ok
    assert resultado.valor == 42
    tipos = [e.tipo for e in eventos.eventos]
    assert "tarefa.inicio" in tipos
    assert "tarefa.fim" in tipos


def test_engine_negado_registra_evento():
    eventos = EventManager()
    engine = Engine(config=Config(), eventos=eventos, log=configurar("teste-negado", console=False))
    with pytest.raises(ForaDeEscopo):
        engine.executar("demo", "8.8.8.8", lambda ctx: None)
    assert eventos.filtrar(tipo="tarefa.negada")


def test_engine_timeout_cancela():
    import time

    eventos = EventManager()
    engine = Engine(config=Config(), eventos=eventos, log=configurar("teste-timeout", console=False))

    def demorada(ctx):
        for _ in range(50):
            ctx.checar_cancelamento()
            time.sleep(0.05)

    resultado = engine.executar("lenta", "127.0.0.1", demorada, limite=0.1)
    assert not resultado.ok
    assert "timeout" in resultado.erro
    assert eventos.filtrar(tipo="tarefa.timeout")


def test_engine_erro_da_tarefa_vira_resultado():
    engine = Engine(config=Config(), eventos=EventManager(), log=configurar("teste-erro", console=False))

    def quebra(ctx):
        raise RuntimeError("boom")

    resultado = engine.executar("quebrada", "127.0.0.1", quebra)
    assert not resultado.ok
    assert "boom" in resultado.erro


def test_log_json(tmp_path):
    arquivo = tmp_path / "log.jsonl"
    logger = configurar("teste-log", arquivo=arquivo, console=False)
    logger.info("mensagem", extra={"dados": {"tarefa": "demo"}})
    for handler in logger.handlers:
        handler.flush()
    linha = json.loads(arquivo.read_text(encoding="utf-8").splitlines()[0])
    assert linha["msg"] == "mensagem"
    assert linha["tarefa"] == "demo"
    assert linha["nivel"] == "INFO"


def test_severidade_invalida():
    with pytest.raises(ValueError):
        EventManager().emitir("x", "m", severidade="grave")


def test_correlacao_entre_tipos():
    gerenciador = EventManager()
    gerenciador.emitir("alerta.forca_bruta", "log_monitor", "203.0.113.10", severidade="alerta")
    gerenciador.emitir("alerta.login_suspeito", "log_monitor", "203.0.113.10", severidade="alerta")
    correlacionados = gerenciador.correlacionar()
    assert len(correlacionados) == 1
    assert correlacionados[0]["alvo"] == "203.0.113.10"
    assert set(correlacionados[0]["tipos"]) == {"alerta.forca_bruta", "alerta.login_suspeito"}


def test_correlacao_mesmo_tipo_nao_alerta():
    gerenciador = EventManager()
    for _ in range(3):
        gerenciador.emitir("alerta.forca_bruta", "log_monitor", "203.0.113.10", severidade="alerta")
    assert gerenciador.correlacionar() == []


def test_correlacao_respeita_janela():
    gerenciador = EventManager()
    gerenciador.emitir("a", "m", "1.2.3.4", severidade="suspeito", quando="2026-01-01T10:00:00+00:00")
    gerenciador.emitir("b", "m", "1.2.3.4", severidade="suspeito", quando="2026-01-01T10:10:00+00:00")
    assert gerenciador.correlacionar(janela_s=300) == []
    assert len(gerenciador.correlacionar(janela_s=3600)) == 1
