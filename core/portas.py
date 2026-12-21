"""Utilitários de portas compartilhados pelos módulos Python."""
from __future__ import annotations

PORTA_MAX = 65535

PORTAS_COMUNS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]


def parse_portas(spec: str) -> list[int]:
    portas: set[int] = set()
    for parte in spec.split(","):
        parte = parte.strip()
        if not parte:
            continue
        if "-" in parte:
            inicio_txt, _, fim_txt = parte.partition("-")
            try:
                inicio, fim = int(inicio_txt), int(fim_txt)
            except ValueError:
                raise ValueError(f"porta inválida: {parte!r} (use '22,80,443' ou '1-1024')") from None
            if inicio > fim:
                raise ValueError(f"intervalo invertido: {parte!r} (início maior que o fim)")
            if inicio < 1 or fim > PORTA_MAX:
                raise ValueError(f"porta(s) fora da faixa 1-{PORTA_MAX}: {parte!r}")
            portas.update(range(inicio, fim + 1))
        else:
            try:
                porta = int(parte)
            except ValueError:
                raise ValueError(f"porta inválida: {parte!r} (use '22,80,443' ou '1-1024')") from None
            if not 0 < porta <= PORTA_MAX:
                raise ValueError(f"porta fora da faixa 1-{PORTA_MAX}: {parte!r}")
            portas.add(porta)
    if not portas:
        raise ValueError("nenhuma porta informada")
    return sorted(portas)
