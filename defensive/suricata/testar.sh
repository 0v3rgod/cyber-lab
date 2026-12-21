#!/usr/bin/env bash
# Testa as regras Suricata com replay de pcap (não depende do MTU do lo,
# que quebra o af-packet: "Frame size bigger than block size").
#
# Requisitos: suricata, tcpdump e uma config em /etc/suricata/suricata.yaml.
# Uso: make suricata-test   (ou ./defensive/suricata/testar.sh)
set -euo pipefail
cd "$(dirname "$0")/../.."

for ferramenta in suricata tcpdump; do
    if ! command -v "$ferramenta" >/dev/null 2>&1; then
        echo "erro: $ferramenta não está instalado" >&2
        exit 1
    fi
done

trabalho=$(mktemp -d)
limpar() {
    rm -rf "$trabalho"
    [[ -f lab/.pids ]] && ./lab/stop.sh >/dev/null
}
trap limpar EXIT

./lab/setup.sh >/dev/null
sleep 0.5

# captura o tráfego do scanner na loopback
tcpdump -i lo -s 0 -w "$trabalho/captura.pcap" 'tcp' 2>/dev/null &
tcpdump_pid=$!
sleep 1
python3 offensive/scanner.py 127.0.0.1 -p 1-2000 -w 50 >/dev/null
kill -INT "$tcpdump_pid" 2>/dev/null || true
wait "$tcpdump_pid" 2>/dev/null || true

# replay do pcap com as regras do projeto
mkdir -p "$trabalho/saida"
suricata -c /etc/suricata/suricata.yaml -S defensive/suricata/cyber-lab.rules \
    -r "$trabalho/captura.pcap" -l "$trabalho/saida" >/dev/null 2>&1 || true

fastlog="$trabalho/saida/fast.log"
if grep -q '1:1000101:' "$fastlog" 2>/dev/null; then
    echo "ok: regra de port scan disparou (sid 1000101)"
    grep '1:1000101:' "$fastlog" | head -n 3
else
    echo "falhou: sid 1000101 não apareceu no fast.log" >&2
    [[ -f $fastlog ]] && tail -n 20 "$fastlog" >&2
    exit 1
fi
