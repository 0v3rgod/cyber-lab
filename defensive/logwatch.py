#!/usr/bin/env python3
"""Compatibilidade: a análise agora vive em modules/log_monitor/monitor.py.

Mantido para quem já usa `python3 defensive/logwatch.py`.
"""
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from modules.log_monitor.monitor import (  # noqa: E402,F401
    MINIMO_FALHAS_ANTES_DE_SUCESSO,
    Alerta,
    Estatisticas,
    analisar,
    avaliar,
    coletar,
    falhas_dentro_da_janela,
    main,
    monitorar,
    parse_timestamp,
    salvar_json,
    tem_rajada,
)

if __name__ == "__main__":
    raise SystemExit(main())
