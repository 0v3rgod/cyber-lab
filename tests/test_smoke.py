import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
BIN = RAIZ / "bin"


def _porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _esperar_porta(porta: int, timeout: float = 5.0) -> bool:
    fim = time.time() + timeout
    while time.time() < fim:
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", porta)) == 0:
                return True
        time.sleep(0.1)
    return False


@pytest.fixture()
def lab():
    """Sobe os serviços falsos em portas livres e devolve (ssh, http)."""
    ssh, http = _porta_livre(), _porta_livre()
    env = {**os.environ, "LAB_SSH_PORT": str(ssh), "LAB_HTTP_PORT": str(http)}
    proc = subprocess.Popen(
        [sys.executable, str(RAIZ / "lab" / "fake_services.py")],
        cwd=RAIZ / "lab",
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert _esperar_porta(ssh), "serviço falso de SSH não respondeu"
        assert _esperar_porta(http), "serviço falso de HTTP não respondeu"
        assert proc.poll() is None, "fake_services.py morreu (porta ocupada?)"
        yield ssh, http
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_scanner_python_com_lab(lab, tmp_path):
    ssh, http = lab
    saida = tmp_path / "scan.json"
    subprocess.run(
        [sys.executable, str(RAIZ / "offensive" / "scanner.py"), "127.0.0.1", "-p", f"{ssh},{http}", "--json", str(saida)],
        check=True,
        capture_output=True,
        text=True,
    )
    dados = json.loads(saida.read_text(encoding="utf-8"))
    portas = {item["port"] for item in dados["open"]}
    assert {ssh, http} <= portas


def test_fastscan_com_lab(lab):
    binario = BIN / "fastscan"
    if not binario.exists():
        pytest.skip("bin/fastscan não compilado")
    ssh, http = lab
    saida = subprocess.run(
        [str(binario), "-host", "127.0.0.1", "-ports", f"{ssh},{http}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert f"{ssh}/tcp aberto" in saida
    assert f"{http}/tcp aberto" in saida


def test_portcheck_com_lab(lab):
    binario = BIN / "portcheck"
    if not binario.exists():
        pytest.skip("bin/portcheck não compilado")
    ssh, _ = lab
    assert subprocess.run([str(binario), "127.0.0.1", str(ssh)], capture_output=True).returncode == 0
    assert subprocess.run([str(binario), "127.0.0.1", str(_porta_livre())], capture_output=True).returncode == 1
