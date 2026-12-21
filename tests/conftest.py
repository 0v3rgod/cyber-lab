import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "offensive"))
sys.path.insert(0, str(RAIZ / "defensive"))


def porta_livre() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def esperar_porta(porta: int, timeout: float = 5.0) -> bool:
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
    ssh, http = porta_livre(), porta_livre()
    env = {**os.environ, "LAB_SSH_PORT": str(ssh), "LAB_HTTP_PORT": str(http)}
    proc = subprocess.Popen(
        [sys.executable, str(RAIZ / "lab" / "fake_services.py")],
        cwd=RAIZ / "lab",
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert esperar_porta(ssh), "serviço falso de SSH não respondeu"
        assert esperar_porta(http), "serviço falso de HTTP não respondeu"
        assert proc.poll() is None, "fake_services.py morreu (porta ocupada?)"
        yield ssh, http
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.fixture()
def porta_fechada():
    return porta_livre()
