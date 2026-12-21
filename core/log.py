"""Log estruturado em JSON (console e arquivo)."""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path


class FormatadorJSON(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base = {
            "quando": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="seconds"),
            "nivel": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        dados = getattr(record, "dados", None)
        if dados:
            base.update(dados)
        if record.exc_info:
            base["excecao"] = self.formatException(record.exc_info)
        return json.dumps(base, ensure_ascii=False)


def configurar(
    nome: str = "cyberlab",
    arquivo: str | Path | None = None,
    nivel: int = logging.INFO,
    console: bool = True,
) -> logging.Logger:
    """Configura (uma vez) e devolve o logger JSON do projeto."""
    logger = logging.getLogger(nome)
    if getattr(logger, "_cyberlab_configurado", False):
        return logger
    logger.setLevel(nivel)
    logger.propagate = False
    formatador = FormatadorJSON()
    if console:
        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setFormatter(formatador)
        logger.addHandler(console_handler)
    if arquivo:
        destino = Path(arquivo)
        destino.parent.mkdir(parents=True, exist_ok=True)
        arquivo_handler = logging.FileHandler(destino, encoding="utf-8")
        arquivo_handler.setFormatter(formatador)
        logger.addHandler(arquivo_handler)
    logger._cyberlab_configurado = True
    return logger
