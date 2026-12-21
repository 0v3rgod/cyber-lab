#!/usr/bin/env python3
"""Scanner de portas TCP para laboratório próprio.

AVISO: use somente em máquinas suas ou com autorização por escrito.
Alvos fora de rede privada/loopback exigem --autorizado.

Exemplos:
    python3 scanner.py 127.0.0.1
    python3 scanner.py 127.0.0.1 -p 1-1024 -w 200 --json out/scan.json
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]
HTTP_PORTS = {80, 8000, 8080}
PORTA_MAX = 65535


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            inicio_txt, _, fim_txt = part.partition("-")
            try:
                inicio, fim = int(inicio_txt), int(fim_txt)
            except ValueError:
                raise ValueError(f"porta inválida: {part!r} (use '22,80,443' ou '1-1024')") from None
            if inicio > fim:
                raise ValueError(f"intervalo invertido: {part!r} (início maior que o fim)")
            if inicio < 1 or fim > PORTA_MAX:
                raise ValueError(f"porta(s) fora da faixa 1-{PORTA_MAX}: {part!r}")
            ports.update(range(inicio, fim + 1))
        else:
            try:
                porta = int(part)
            except ValueError:
                raise ValueError(f"porta inválida: {part!r} (use '22,80,443' ou '1-1024')") from None
            if not 0 < porta <= PORTA_MAX:
                raise ValueError(f"porta fora da faixa 1-{PORTA_MAX}: {part!r}")
            ports.add(porta)
    if not ports:
        raise ValueError("nenhuma porta informada")
    return sorted(ports)


# Redes tratadas como "do laboratório": RFC 1918, loopback, link-local,
# CGNAT (Tailscale etc.) e os equivalentes IPv6.
REDES_LOCAIS = tuple(
    ipaddress.ip_network(rede)
    for rede in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
    )
)


def is_local(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(
        ip in rede for rede in REDES_LOCAIS if rede.version == ip.version
    )


def grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    try:
        sock.settimeout(timeout)
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = sock.recv(1024)
    except OSError:
        return ""
    if not data:
        return ""
    first = data.decode("utf-8", "replace").splitlines()[0].strip()
    return first[:120]


def scan_port(host: str, port: int, timeout: float) -> dict | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = grab_banner(sock, port, timeout)
    except OSError:
        return None
    elapsed = (time.perf_counter() - started) * 1000
    return {"port": port, "state": "aberto", "banner": banner, "ms": round(elapsed, 1)}


def salvar_json(caminho: str, dados: dict) -> None:
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(dados, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Scanner de portas TCP para laboratório.")
    parser.add_argument("host", help="alvo (ex.: 127.0.0.1)")
    parser.add_argument("-p", "--ports", default="comum", help='"comum", "22,80,443" ou "1-1024"')
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="timeout por porta em segundos (padrão: 0.5)")
    parser.add_argument("-w", "--workers", type=int, default=100, help="threads simultâneas (padrão: 100)")
    parser.add_argument("--autorizado", action="store_true", help="confirma autorização para alvo fora de rede privada/loopback")
    parser.add_argument("--json", metavar="ARQUIVO", help="salva o resultado em JSON (cria o diretório se preciso)")
    args = parser.parse_args()

    if args.ports == "comum":
        ports = COMMON_PORTS
    else:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            parser.error(str(exc))

    try:
        target = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"erro: não foi possível resolver {args.host}", file=sys.stderr)
        return 1

    ip = ipaddress.ip_address(target)
    if not is_local(ip) and not args.autorizado:
        print(
            f"erro: {args.host} ({target}) não é um alvo local/privado.\n"
            "      Use --autorizado somente se você tem permissão por escrito.",
            file=sys.stderr,
        )
        return 2
    if args.json:
        # prepara o destino antes do scan: falha cedo, não depois de escanear
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)

    print(f"alvo: {args.host} ({target}) | {len(ports)} portas | timeout {args.timeout}s")
    started = time.perf_counter()
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(scan_port, target, port, args.timeout): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    results.sort(key=lambda r: r["port"])
    elapsed = time.perf_counter() - started

    if results:
        for r in results:
            banner = f"  {r['banner']}" if r["banner"] else ""
            print(f"  {r['port']:>5}/tcp aberto{banner}")
    else:
        print("  nenhuma porta aberta encontrada")
    print(f"{len(results)} porta(s) aberta(s) em {elapsed:.2f}s")

    if args.json:
        summary = {
            "target": args.host,
            "ip": target,
            "scanned": len(ports),
            "open": results,
            "seconds": round(elapsed, 2),
        }
        salvar_json(args.json, summary)
        print(f"resultado salvo em {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
