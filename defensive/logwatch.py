#!/usr/bin/env python3
"""Análise de logs de autenticação (sshd) para laboratório.

Lê um auth.log (arquivo ou stdin), agrupa eventos por IP e aponta:
- força bruta (muitas falhas vindas do mesmo IP);
- login bem-sucedido vindo de um IP que já falhou antes.

Exemplos:
    python3 logwatch.py samples/auth.log
    journalctl -u ssh --no-pager | python3 logwatch.py -
    python3 logwatch.py auth.log --limite 3 --json out/relatorio.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field

PADROES = (
    ("falha", re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")),
    ("invalido", re.compile(r"Invalid user (\S+) from (\S+)")),
    ("sucesso", re.compile(r"Accepted (?:password|publickey|keyboard-interactive) for (\S+) from (\S+)")),
)


@dataclass
class Estatisticas:
    falhas: int = 0
    invalidos: int = 0
    sucessos: int = 0
    usuarios: set[str] = field(default_factory=set)
    sucesso_apos_falha: bool = False


def analisar(linhas, limite: int) -> tuple[dict[str, Estatisticas], list[str]]:
    stats: dict[str, Estatisticas] = defaultdict(Estatisticas)
    for linha in linhas:
        for tipo, padrao in PADROES:
            m = padrao.search(linha)
            if not m:
                continue
            usuario, ip = m.group(1), m.group(2)
            st = stats[ip]
            st.usuarios.add(usuario)
            if tipo == "falha":
                st.falhas += 1
            elif tipo == "invalido":
                st.invalidos += 1
            else:
                st.sucessos += 1
                if st.falhas:
                    st.sucesso_apos_falha = True
            break

    alertas = []
    for ip, st in sorted(stats.items(), key=lambda item: item[1].falhas, reverse=True):
        if st.falhas >= limite:
            usuarios = ", ".join(sorted(st.usuarios))
            alertas.append(f"possível força bruta: {ip} ({st.falhas} falhas, usuários: {usuarios})")
        if st.sucesso_apos_falha:
            alertas.append(f"ATENÇÃO: login bem-sucedido de {ip} depois de falhas anteriores")
    return stats, alertas


def main() -> int:
    parser = argparse.ArgumentParser(description="Analisa log de autenticação e aponta ataques.")
    parser.add_argument("arquivo", nargs="?", default="-", help='arquivo de log ou "-" para stdin')
    parser.add_argument("-l", "--limite", type=int, default=5, help="falhas por IP para alertar (padrão: 5)")
    parser.add_argument("--json", metavar="ARQUIVO", help="salva o relatório em JSON")
    args = parser.parse_args()

    if args.arquivo == "-":
        linhas = sys.stdin
        origem = "stdin"
    else:
        try:
            linhas = open(args.arquivo, encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 1
        origem = args.arquivo

    stats, alertas = analisar(linhas, args.limite)
    if args.arquivo != "-":
        linhas.close()

    total_falhas = sum(st.falhas for st in stats.values())
    print(f"log: {origem} | {len(stats)} IP(s) | {total_falhas} falha(s) de login | limite: {args.limite}")
    print()
    print(f"{'IP':<18} {'falhas':>6} {'inválidos':>9} {'sucessos':>8}  usuários")
    for ip, st in sorted(stats.items(), key=lambda item: item[1].falhas, reverse=True):
        usuarios = ", ".join(sorted(st.usuarios))[:40]
        print(f"{ip:<18} {st.falhas:>6} {st.invalidos:>9} {st.sucessos:>8}  {usuarios}")

    if alertas:
        print()
        for alerta in alertas:
            print(f"!! {alerta}")
    else:
        print("\nnenhum alerta")

    if args.json:
        relatorio = {
            "origem": origem,
            "limite": args.limite,
            "ips": {
                ip: {
                    "falhas": st.falhas,
                    "invalidos": st.invalidos,
                    "sucessos": st.sucessos,
                    "usuarios": sorted(st.usuarios),
                }
                for ip, st in stats.items()
            },
            "alertas": alertas,
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(relatorio, fh, ensure_ascii=False, indent=2)
        print(f"relatório salvo em {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
