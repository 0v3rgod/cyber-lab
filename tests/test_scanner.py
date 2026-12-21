import ipaddress

import pytest

from scanner import is_local, parse_ports


def test_lista_e_intervalo():
    assert parse_ports("80,22,8000-8002") == [22, 80, 8000, 8001, 8002]


def test_duplicadas_sao_removidas():
    assert parse_ports("22,22,20-22") == [20, 21, 22]


def test_espacos_sao_ignorados():
    assert parse_ports(" 22 , 80 ") == [22, 80]


@pytest.mark.parametrize("spec", ["abc", "1-abc", "70000", "0", "-1", "100-50", "1-70000", ""])
def test_entradas_invalidas(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


@pytest.mark.parametrize("ip", ["127.0.0.1", "192.168.1.10", "10.0.0.5", "172.20.5.5", "100.78.69.110", "::1", "fd00::1"])
def test_alvos_locais(ip):
    assert is_local(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "203.0.113.10", "1.1.1.1"])
def test_alvos_publicos(ip):
    assert not is_local(ipaddress.ip_address(ip))
