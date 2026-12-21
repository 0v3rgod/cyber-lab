#!/usr/bin/env bash
# Checklist de hardening SOMENTE LEITURA: não altera nada no sistema.
# Uso: ./harden.sh
set -uo pipefail

ok()    { printf '[ OK ] %s\n' "$*"; }
aviso() { printf '[AVISO] %s\n' "$*"; }
info()  { printf '[INFO] %s\n' "$*"; }
secao() { printf '\n== %s ==\n' "$*"; }

SSHD_CONFIG=/etc/ssh/sshd_config

secao "SSH"
if [[ -r $SSHD_CONFIG ]]; then
    if grep -Eiq '^[[:space:]]*PermitRootLogin[[:space:]]+yes' "$SSHD_CONFIG"; then
        aviso "PermitRootLogin yes (root pode logar via SSH)"
    else
        ok "PermitRootLogin não está explicitamente yes (confira o padrão da distro)"
    fi
    if grep -Eiq '^[[:space:]]*PasswordAuthentication[[:space:]]+yes' "$SSHD_CONFIG"; then
        aviso "PasswordAuthentication yes (prefira autenticação por chave)"
    else
        ok "autenticação por senha não está explicitamente habilitada"
    fi
    porta=$(grep -Ei '^[[:space:]]*Port[[:space:]]+' "$SSHD_CONFIG" | awk '{print $2}' | head -n1)
    info "porta do SSH: ${porta:-22 (padrão)}"
else
    info "não foi possível ler $SSHD_CONFIG"
fi

secao "Firewall"
if command -v ufw >/dev/null 2>&1; then
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ $status == *active* ]]; then
        ok "ufw ativo"
    else
        aviso "ufw presente mas inativo"
    fi
elif command -v nft >/dev/null 2>&1; then
    regras=$(nft list ruleset 2>/dev/null | grep -c '^' || true)
    if (( regras > 0 )); then
        ok "nftables com $regras linha(s) de regras"
    else
        aviso "nftables sem regras"
    fi
elif command -v iptables >/dev/null 2>&1; then
    regras=$(iptables -S 2>/dev/null | grep -vc '^-P' || true)
    if (( regras > 0 )); then
        ok "iptables com $regras regra(s)"
    else
        aviso "iptables sem regras além das políticas padrão"
    fi
else
    aviso "nenhum firewall conhecido encontrado (ufw/nftables/iptables)"
fi

secao "Portas escutando"
if command -v ss >/dev/null 2>&1; then
    ss -tlnH 2>/dev/null | awk '{printf "  tcp  %s\n", $4}' | head -n 15
    udp=$(ss -ulnH 2>/dev/null | wc -l)
    info "$udp endereço(s) UDP escutando (veja com: ss -uln)"
else
    info "comando ss não disponível"
fi

secao "Contas"
roots=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd | paste -sd, -)
if [[ $roots == "root" ]]; then
    ok "somente root tem UID 0"
else
    aviso "contas com UID 0: $roots"
fi
sem_senha=$(awk -F: '($2 == "" || $2 == "!") && $7 !~ /(nologin|false)/ { print $1 }' /etc/shadow 2>/dev/null | paste -sd, -)
if [[ -n ${sem_senha:-} ]]; then
    aviso "contas com shell e senha vazia/bloqueada: $sem_senha"
else
    info "não foi possível (ou não há) contas com senha vazia via /etc/shadow"
fi

secao "Permissões"
ww=$(find /etc -xdev -type f -perm -o+w 2>/dev/null | head -n 5)
if [[ -z $ww ]]; then
    ok "nenhum arquivo world-writable em /etc"
else
    aviso "arquivos world-writable em /etc:"
    printf '  %s\n' $ww
fi

secao "Atualizações"
if command -v apt-get >/dev/null 2>&1; then
    if systemctl is-enabled unattended-upgrades >/dev/null 2>&1; then
        ok "unattended-upgrades habilitado"
    else
        aviso "unattended-upgrades não está habilitado"
    fi
else
    info "gerenciador de pacotes não reconhecido; verifique atualizações manualmente"
fi

printf '\nNada foi alterado. Corrija os [AVISO] aos poucos e rode de novo.\n'
