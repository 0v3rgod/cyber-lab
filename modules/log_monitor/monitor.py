#!/usr/bin/env python3
"""Log monitor: análise de logs de autenticação (sshd) integrada ao núcleo.

Lê um auth.log (arquivo ou stdin), agrupa eventos por IP e aponta:
- força bruta: muitas falhas do mesmo IP dentro de uma janela de tempo;
- login bem-sucedido vindo de IP que falhou várias vezes na mesma janela.

Aceita timestamps no formato syslog (Dec 21 03:12:44) e ISO 8601
(2026-11-01T10:00:00+00:00, usado por rsyslog e Debian 12+).

Padrões reconhecidos: Failed password/publickey, Invalid user,
"maximum authentication attempts exceeded", "Connection closed by
authenticating user" e Accepted.

Exemplos:
    python3 modules/log_monitor/monitor.py samples/auth.log
    journalctl -u sshd --no-pager | python3 modules/log_monitor/monitor.py -
    python3 modules/log_monitor/monitor.py auth.log --limite 3 --janela 10 --eventos out/eventos.jsonl
"""
from __future__ import annotations

import argparse
import contextlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.events import EventManager  # noqa: E402

PADROES = (
    ("falha", re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")),
    ("invalido", re.compile(r"Invalid user (\S+) from (\S+)")),
    ("excedido", re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)")),
    ("fechada", re.compile(r"Connection closed by authenticating user (\S+) (\S+)")),
    ("sucesso", re.compile(r"Accepted (?:password|publickey|keyboard-interactive) for (\S+) from (\S+)")),
)

MESES = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
CARIMBO = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_CARIMBO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")

# falhas mínimas antes de tratar um login bem-sucedido como suspeito
MINIMO_FALHAS_ANTES_DE_SUCESSO = 3


def parse_timestamp(linha: str, ano: int) -> datetime | None:
    """Extrai o timestamp do início da linha (syslog ou ISO 8601), sem timezone."""
    m = CARIMBO.match(linha)
    if m:
        mes_txt, dia, hora, minuto, segundo = m.groups()
        mes = MESES.get(mes_txt)
        if mes is None:
            return None
        try:
            return datetime(ano, mes, int(dia), int(hora), int(minuto), int(segundo))
        except ValueError:
            return None

    m = ISO_CARIMBO.match(linha)
    if m:
        texto = m.group(1).replace(",", ".")
        if texto.endswith("Z"):
            texto = texto[:-1] + "+00:00"
        elif re.search(r"[+-]\d{4}$", texto):
            texto = texto[:-5] + texto[-5:-2] + ":" + texto[-2:]
        try:
            dt = datetime.fromisoformat(texto)
        except ValueError:
            return None
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    return None


def tem_rajada(tempos: list[datetime], limite: int, janela_s: float) -> bool:
    """True se existir uma janela de janela_s segundos contendo >= limite eventos."""
    tempos = sorted(tempos)
    inicio = 0
    for fim, t in enumerate(tempos):
        while (t - tempos[inicio]).total_seconds() > janela_s:
            inicio += 1
        if fim - inicio + 1 >= limite:
            return True
    return False


def falhas_dentro_da_janela(tempos: list[datetime], referencia: datetime | None, janela_s: float) -> int:
    """Quantas falhas aconteceram entre janela_s antes da referência e ela."""
    if referencia is None:
        return len(tempos)
    return sum(1 for t in tempos if 0 <= (referencia - t).total_seconds() <= janela_s)


@dataclass
class Estatisticas:
    falhas: int = 0
    invalidos: int = 0
    sucessos: int = 0
    excedidos: int = 0
    fechadas: int = 0
    falhas_sem_tempo: int = 0
    usuarios: set[str] = field(default_factory=set)
    tempos_falha: list[datetime] = field(default_factory=list)
    sucesso_apos_falha: bool = False


@dataclass
class Alerta:
    tipo: str
    ip: str
    severidade: str
    mensagem: str
    dados: dict = field(default_factory=dict)


def coletar(linhas, janela_s: float = 300.0) -> dict[str, Estatisticas]:
    stats: dict[str, Estatisticas] = defaultdict(Estatisticas)
    ano = datetime.now().year
    ultimo: datetime | None = None

    for linha in linhas:
        quando = parse_timestamp(linha, ano)
        # o formato syslog não tem ano: infere pelo último evento (virada de ano)
        if (
            quando is not None
            and CARIMBO.match(linha)
            and ultimo is not None
            and (ultimo - quando) > timedelta(days=180)
        ):
            ano += 1
            with contextlib.suppress(ValueError):
                quando = quando.replace(year=ano)
        if quando is not None:
            ultimo = quando

        for tipo, padrao in PADROES:
            m = padrao.search(linha)
            if not m:
                continue
            usuario, ip = m.group(1), m.group(2)
            st = stats[ip]
            st.usuarios.add(usuario)
            if tipo == "falha":
                st.falhas += 1
                if quando is not None:
                    st.tempos_falha.append(quando)
                else:
                    st.falhas_sem_tempo += 1
            elif tipo == "excedido":
                # consequência das falhas anteriores: não soma como falha nova
                st.excedidos += 1
            elif tipo == "invalido":
                st.invalidos += 1
            elif tipo == "fechada":
                st.fechadas += 1
            else:
                st.sucessos += 1
                na_janela = falhas_dentro_da_janela(st.tempos_falha, quando, janela_s) + st.falhas_sem_tempo
                if na_janela >= MINIMO_FALHAS_ANTES_DE_SUCESSO:
                    st.sucesso_apos_falha = True
            break
    return stats


def avaliar(stats: dict[str, Estatisticas], limite: int, janela_s: float = 300.0) -> list[Alerta]:
    alertas: list[Alerta] = []
    for ip, st in sorted(stats.items(), key=lambda item: item[1].falhas, reverse=True):
        if st.falhas >= limite:
            # com timestamps completos, exige uma rajada dentro da janela
            if st.falhas_sem_tempo == 0 and not tem_rajada(st.tempos_falha, limite, janela_s):
                continue
            nota = " por contagem total (há falhas sem timestamp)" if st.falhas_sem_tempo else ""
            usuarios = ", ".join(sorted(st.usuarios))
            alertas.append(
                Alerta(
                    tipo="alerta.forca_bruta",
                    ip=ip,
                    severidade="alerta",
                    mensagem=f"possível força bruta{nota}: {ip} ({st.falhas} falhas, usuários: {usuarios})",
                    dados={"falhas": st.falhas, "usuarios": sorted(st.usuarios)},
                )
            )
        if st.sucesso_apos_falha:
            alertas.append(
                Alerta(
                    tipo="alerta.login_suspeito",
                    ip=ip,
                    severidade="alerta",
                    mensagem=f"ATENÇÃO: login bem-sucedido de {ip} depois de {MINIMO_FALHAS_ANTES_DE_SUCESSO}+ falhas na mesma janela",
                    dados={"sucessos": st.sucessos},
                )
            )

    sem_tempo = sorted(ip for ip, st in stats.items() if st.falhas_sem_tempo)
    if sem_tempo:
        total = sum(stats[ip].falhas_sem_tempo for ip in sem_tempo)
        alertas.insert(
            0,
            Alerta(
                tipo="alerta.timestamp_ausente",
                ip=",".join(sem_tempo),
                severidade="suspeito",
                mensagem=f"aviso: {total} falha(s) sem timestamp reconhecível ({', '.join(sem_tempo)}); janela de tempo não aplicada a esses IPs",
                dados={"total": total, "ips": sem_tempo},
            ),
        )
    return alertas


def analisar(linhas, limite: int, janela_s: float = 300.0) -> tuple[dict[str, Estatisticas], list[str]]:
    stats = coletar(linhas, janela_s)
    return stats, [alerta.mensagem for alerta in avaliar(stats, limite, janela_s)]


def monitorar(
    linhas,
    eventos: EventManager,
    limite: int = 5,
    janela_s: float = 300.0,
    origem: str = "",
) -> tuple[dict[str, Estatisticas], list[Alerta]]:
    """Analisa e transforma cada alerta em um evento do núcleo."""
    stats = coletar(linhas, janela_s)
    alertas = avaliar(stats, limite, janela_s)
    for alerta in alertas:
        eventos.emitir(
            alerta.tipo,
            "log_monitor",
            alerta.ip,
            severidade=alerta.severidade,
            mensagem=alerta.mensagem,
            origem=origem,
            **alerta.dados,
        )
    return stats, alertas


def salvar_json(caminho: str, dados: dict) -> None:
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(dados, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analisa log de autenticação e aponta ataques.")
    parser.add_argument("arquivo", nargs="?", default="-", help='arquivo de log ou "-" para stdin')
    parser.add_argument("-l", "--limite", type=int, default=5, help="falhas por IP para alertar (padrão: 5)")
    parser.add_argument("-j", "--janela", type=float, default=5.0, help="janela em minutos para a rajada (padrão: 5)")
    parser.add_argument("--json", metavar="ARQUIVO", help="salva o relatório em JSON (cria o diretório se preciso)")
    parser.add_argument("--eventos", metavar="ARQUIVO", help="salva os alertas como eventos JSONL do núcleo")
    args = parser.parse_args()

    if args.arquivo == "-":
        return _processar(sys.stdin, "stdin", args)
    try:
        with open(args.arquivo, encoding="utf-8", errors="replace") as linhas:
            return _processar(linhas, args.arquivo, args)
    except OSError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1


def _processar(linhas, origem: str, args: argparse.Namespace) -> int:
    stats = coletar(linhas, args.janela * 60)
    alertas = avaliar(stats, args.limite, args.janela * 60)

    total_falhas = sum(st.falhas for st in stats.values())
    print(f"log: {origem} | {len(stats)} IP(s) | {total_falhas} falha(s) de login | limite: {args.limite} em {args.janela:g} min")
    print()
    print(f"{'IP':<18} {'falhas':>6} {'inválidos':>9} {'sucessos':>8}  usuários")
    for ip, st in sorted(stats.items(), key=lambda item: item[1].falhas, reverse=True):
        usuarios = ", ".join(sorted(st.usuarios))[:40]
        print(f"{ip:<18} {st.falhas:>6} {st.invalidos:>9} {st.sucessos:>8}  {usuarios}")

    extras = [(ip, st) for ip, st in stats.items() if st.excedidos or st.fechadas]
    for ip, st in extras:
        partes = []
        if st.excedidos:
            partes.append(f"{st.excedidos} tentativa(s) excedida(s)")
        if st.fechadas:
            partes.append(f"{st.fechadas} conexão(ões) fechada(s) na pré-autenticação")
        print(f"\n{ip}: " + ", ".join(partes))

    if alertas:
        print()
        for alerta in alertas:
            print(f"!! {alerta.mensagem}")
    else:
        print("\nnenhum alerta")

    if args.eventos:
        gerenciador = EventManager(args.eventos)
        for alerta in alertas:
            gerenciador.emitir(
                alerta.tipo,
                "log_monitor",
                alerta.ip,
                severidade=alerta.severidade,
                mensagem=alerta.mensagem,
                origem=origem,
                **alerta.dados,
            )
        print(f"{len(alertas)} evento(s) salvos em {args.eventos}")

    if args.json:
        relatorio = {
            "origem": origem,
            "limite": args.limite,
            "janela_min": args.janela,
            "ips": {
                ip: {
                    "falhas": st.falhas,
                    "invalidos": st.invalidos,
                    "sucessos": st.sucessos,
                    "excedidos": st.excedidos,
                    "fechadas": st.fechadas,
                    "falhas_sem_timestamp": st.falhas_sem_tempo,
                    "usuarios": sorted(st.usuarios),
                }
                for ip, st in stats.items()
            },
            "alertas": [alerta.mensagem for alerta in alertas],
        }
        salvar_json(args.json, relatorio)
        print(f"relatório salvo em {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
