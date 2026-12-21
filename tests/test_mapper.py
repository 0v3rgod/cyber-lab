from modules.network_mapper.mapper import comparar, escanear_host, mapear


def test_escanear_host_encontra_lab(lab):
    ssh, http = lab
    servicos = escanear_host("127.0.0.1", [ssh, http], workers=10)
    assert set(servicos) == {ssh, http}
    assert servicos[ssh].banner.startswith("SSH-2.0")


def test_mapear_estrutura(lab):
    ssh, _ = lab
    mapa = mapear(["127.0.0.1"], [ssh], workers=10)
    assert "127.0.0.1" in mapa
    assert str(ssh) in mapa["127.0.0.1"]


def test_comparar_mapas():
    anterior = {"127.0.0.1": {"22": {}}, "10.0.0.9": {"80": {}}}
    atual = {"127.0.0.1": {"22": {}, "8000": {}}, "10.0.0.8": {}}
    diferencas = comparar(anterior, atual)
    assert diferencas["novos_hosts"] == ["10.0.0.8"]
    assert diferencas["sumiram"] == ["10.0.0.9"]
    assert diferencas["novas_portas"] == {"127.0.0.1": ["8000"]}
