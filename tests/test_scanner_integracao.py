from modules.network_mapper.scanner import scan_port


def test_scan_port_ssh_no_lab(lab):
    ssh, _ = lab
    resultado = scan_port("127.0.0.1", ssh, 0.5)
    assert resultado is not None
    assert resultado["port"] == ssh
    assert resultado["banner"].startswith("SSH-2.0")
    assert "ms" in resultado


def test_scan_port_http_captura_banner(lab, monkeypatch):
    from modules.network_mapper import scanner

    _, http = lab
    monkeypatch.setattr(scanner, "HTTP_PORTS", scanner.HTTP_PORTS | {http})
    resultado = scanner.scan_port("127.0.0.1", http, 0.5)
    assert resultado["banner"].startswith("HTTP/1.0 200")


def test_scan_port_fechada(porta_fechada):
    assert scan_port("127.0.0.1", porta_fechada, 0.3) is None
