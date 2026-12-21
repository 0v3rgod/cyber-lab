from pathlib import Path

from core.events import EventManager
from integrations.nmap.nmap_xml import importar as importar_nmap
from integrations.nmap.nmap_xml import ler_xml
from integrations.suricata.eve import importar as importar_suricata
from integrations.suricata.eve import ler_eve, severidade

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_nmap_xml():
    hosts = ler_xml(FIXTURES / "nmap.xml")
    assert len(hosts) == 1
    assert hosts[0]["ip"] == "127.0.0.1"
    assert hosts[0]["hostnames"] == ["localhost"]
    abertas = {p["porta"] for p in hosts[0]["portas"] if p["estado"] == "open"}
    assert abertas == {2222, 8000}


def test_nmap_gera_eventos():
    eventos = EventManager()
    importar_nmap(FIXTURES / "nmap.xml", eventos)
    tipos = [e.tipo for e in eventos.eventos]
    assert tipos.count("nmap.host") == 1
    assert tipos.count("nmap.servico") == 2
    assert eventos.filtrar(tipo="nmap.servico")[0].dados["servico"].startswith("ssh OpenSSH")


def test_suricata_eve():
    alertas = ler_eve(FIXTURES / "eve.json")
    assert len(alertas) == 2  # a linha "flow" é ignorada
    assert alertas[0]["sid"] == 1000101
    assert alertas[0]["origem"] == "127.0.0.1"


def test_suricata_severidade():
    assert severidade(1) == "alerta"
    assert severidade(2) == "alerta"
    assert severidade(3) == "suspeito"
    assert severidade(9) == "info"
    assert severidade(None) == "info"


def test_suricata_gera_eventos():
    eventos = EventManager()
    importar_suricata(FIXTURES / "eve.json", eventos)
    alertas = eventos.filtrar(tipo="suricata.alerta")
    assert len(alertas) == 2
    assert alertas[0].severidade == "alerta"
    assert alertas[1].severidade == "suspeito"
