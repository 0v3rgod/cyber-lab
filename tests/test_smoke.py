import json
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
BIN = RAIZ / "bin"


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


def test_portcheck_com_lab(lab, porta_fechada):
    binario = BIN / "portcheck"
    if not binario.exists():
        pytest.skip("bin/portcheck não compilado")
    ssh, _ = lab
    assert subprocess.run([str(binario), "127.0.0.1", str(ssh)], capture_output=True).returncode == 0
    assert subprocess.run([str(binario), "127.0.0.1", str(porta_fechada)], capture_output=True).returncode == 1
