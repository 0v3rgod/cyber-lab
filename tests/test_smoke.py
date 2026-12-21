import json
import socket
import subprocess
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent


def _esperar_porta(porta: int, timeout: float = 5.0) -> bool:
    fim = time.time() + timeout
    while time.time() < fim:
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", porta)) == 0:
                return True
        time.sleep(0.1)
    return False


def test_lab_com_scanner(tmp_path):
    """Smoke test: sobe o lab, escaneia e confere que 2222 e 8000 aparecem no JSON."""
    lab = subprocess.Popen(
        [sys.executable, str(RAIZ / "lab" / "fake_services.py")],
        cwd=RAIZ / "lab",
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert _esperar_porta(2222), "serviço falso de SSH não subiu"
        assert _esperar_porta(8000), "serviço falso de HTTP não subiu"

        saida = tmp_path / "scan.json"
        subprocess.run(
            [sys.executable, str(RAIZ / "offensive" / "scanner.py"), "127.0.0.1", "-p", "2222,8000", "--json", str(saida)],
            check=True,
            capture_output=True,
            text=True,
        )
        dados = json.loads(saida.read_text(encoding="utf-8"))
        portas = {item["port"] for item in dados["open"]}
        assert {2222, 8000} <= portas
    finally:
        lab.terminate()
        lab.wait(timeout=5)
