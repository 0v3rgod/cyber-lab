from modules.attack_simulator.simulador import (
    falhas_de_forca_bruta,
    simular_conexao,
    simular_forca_bruta,
    simular_reconhecimento,
)


def test_falhas_sinteticas():
    linhas = falhas_de_forca_bruta(tentativas=3)
    assert len(linhas) == 3
    assert all("Failed password" in linha for linha in linhas)


def test_simulacao_forca_bruta_detectada():
    resultado = simular_forca_bruta()
    assert resultado.cenario == "forca_bruta"
    assert resultado.detectado
    assert resultado.detector == "log_monitor"
    assert resultado.detalhes["falhas"] == 6


def test_simulacao_forca_bruta_com_limite_alto_nao_detecta():
    assert not simular_forca_bruta(limite=100).detectado


def test_simulacao_reconhecimento(lab):
    ssh, http = lab
    resultado = simular_reconhecimento("127.0.0.1", [ssh, http])
    assert resultado.detectado
    assert set(resultado.detalhes["portas"]) == {ssh, http}


def test_simulacao_conexao(lab, porta_fechada):
    ssh, _ = lab
    assert simular_conexao("127.0.0.1", ssh).detectado
    assert not simular_conexao("127.0.0.1", porta_fechada).detectado
