#!/usr/bin/env python3
"""Compatibilidade: o scanner agora vive em modules/network_mapper/scanner.py."""
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from modules.network_mapper.scanner import (  # noqa: E402,F401
    COMMON_PORTS,
    HTTP_PORTS,
    PORTA_MAX,
    REDES_PADRAO,
    grab_banner,
    is_local,
    main,
    parse_ports,
    scan_port,
)

if __name__ == "__main__":
    raise SystemExit(main())
