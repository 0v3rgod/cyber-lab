#!/usr/bin/env python3
"""Scanner de portas TCP para laboratório próprio.

AVISO: use somente em máquinas suas ou com autorização por escrito.

Exemplos:
    python3 scanner.py 127.0.0.1
    python3 scanner.py 127.0.0.1 -p 1-1024 -w 200 --json out/scan.json
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017,
]
HTTP_PORTS = {80, 8000, 8080}


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Scanner de portas TCP para laboratório.")
    parser.add_argument("host", help="alvo (ex.: 127.0.0.1)")
    parser.add_argument("-p", "--ports", default="comum", help='"comum", "22,80,443" ou "1-1024"')
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="timeout por porta em segundos (padrão: 0.5)")
    parser.add_argument("-w", "--workers", type=int, default=100, help="threads simultâneas (padrão: 100)")
    parser.add_argument("--json", metavar="ARQUIVO", help="salva o resultado em JSON")
    args = parser.parse_args()

    ports = COMMON_PORTS if args.ports == "comum" else parse_ports(args.ports)
    try:
        target = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"erro: não foi possível resolver {args.host}", file=sys.stderr)
        return 1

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
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
        print(f"resultado salvo em {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
