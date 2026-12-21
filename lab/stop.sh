#!/usr/bin/env bash
# Derruba o laboratório local.
set -euo pipefail
cd "$(dirname "$0")"

if [[ -f .pids ]]; then
    pid=$(cat .pids)
    kill "$pid" 2>/dev/null || true
    rm -f .pids
    echo "laboratório parado"
else
    echo "laboratório não está rodando"
fi
