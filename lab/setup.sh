#!/usr/bin/env bash
# Sobe o laboratório local (serviços falsos em 127.0.0.1).
set -euo pipefail
cd "$(dirname "$0")"

if [[ -f .pids ]] && kill -0 "$(cat .pids)" 2>/dev/null; then
    echo "laboratório já está no ar (PID $(cat .pids)) — use ./stop.sh"
    exit 0
fi

python3 fake_services.py >/dev/null 2>&1 &
echo $! > .pids
sleep 0.5

if kill -0 "$(cat .pids)" 2>/dev/null; then
    echo "laboratório no ar:"
    echo "  127.0.0.1:${LAB_SSH_PORT:-2222}  ssh falso"
    echo "  127.0.0.1:${LAB_HTTP_PORT:-8000}  http falso"
    echo "pare com: ./stop.sh"
else
    rm -f .pids
    echo "erro: não foi possível subir o laboratório" >&2
    exit 1
fi
