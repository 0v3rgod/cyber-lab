#!/usr/bin/env bash
# Checklist de hardening SOMENTE LEITURA: não altera nada no sistema.
# Uso: ./harden.sh          (algumas checagens ficam completas só com sudo)
set -uo pipefail

ok()    { printf '[ OK ] %s\n' "$*"; }
aviso() { printf '[AVISO] %s\n' "$*"; }
info()  { printf '[INFO] %s\n' "$*"; }
secao() { printf '\n== %s ==\n' "$*"; }

SSHD_CONFIG=/etc/ssh/sshd_config
SSHD_DIR=/etc/ssh/sshd_config.d
SOU_ROOT=0
[[ $EUID -eq 0 ]] && SOU_ROOT=1

secao "SSH"
if [[ $SOU_ROOT -eq 1 ]] && command -v sshd >/dev/null 2>&1 && sshd -T >/dev/null 2>&1; then
    valor_efetivo() { sshd -T 2>/dev/null | awk -v chave="$1" 'tolower($1) == chave { print tolower($2); exit }'; }
    root_login=$(valor_efetivo permitrootlogin)
    senha=$(valor_efetivo passwordauthentication)
    porta_ssh=$(valor_efetivo port)
    if [[ $root_login == yes ]]; then
        aviso "PermitRootLogin efetivo: yes"
    else
        ok "PermitRootLogin efetivo: ${root_login:-prohibit-password}"
    fi
    if [[ $senha == yes ]]; then
        aviso "PasswordAuthentication efetivo: yes (prefira chaves)"
    else
        ok "PasswordAuthentication efetivo: ${senha:-no}"
    fi
    info "porta efetiva do SSH: ${porta_ssh:-22}"
else
    info "sem root: leitura aproximada dos arquivos (a efetiva exige 'sshd -T')"
    arquivos=()
    if [[ -d $SSHD_DIR ]]; then
        shopt -s nullglob
        for extra in "$SSHD_DIR"/*.conf; do
            arquivos+=("$extra")
        done
        shopt -u nullglob
    fi
    # Include costuma ficar no topo do sshd_config: o drop-in vence.
    arquivos+=("$SSHD_CONFIG")
    primeiro_valor() {
        local chave=$1 arq valor
        for arq in "${arquivos[@]}"; do
            [[ -f $arq ]] || continue
            valor=$(awk -v chave="$chave" 'tolower($1) == chave { print tolower($2); exit }' "$arq")
            if [[ -n $valor ]]; then
                printf '%s' "$valor"
                return
            fi
        done
    }
    root_login=$(primeiro_valor permitrootlogin)
    senha=$(primeiro_valor passwordauthentication)
    case $root_login in
        yes) aviso "PermitRootLogin yes" ;;
        "")  ok "PermitRootLogin não definido (padrão do OpenSSH: prohibit-password)" ;;
        *)   ok "PermitRootLogin configurado: $root_login" ;;
    esac
    case $senha in
        yes) aviso "PasswordAuthentication yes (prefira chaves)" ;;
        "")  aviso "PasswordAuthentication não definido: o padrão do OpenSSH é yes" ;;
        *)   ok "PasswordAuthentication configurado: $senha" ;;
    esac
fi

secao "Firewall"
if [[ $SOU_ROOT -ne 1 ]]; then
    info "sem root: não dá para ler as regras; rode com sudo para checar ufw/nft/iptables"
elif command -v ufw >/dev/null 2>&1; then
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ $status == *active* ]]; then
        ok "ufw ativo"
    else
        aviso "ufw presente mas inativo"
    fi
elif command -v nft >/dev/null 2>&1; then
    regras=$(nft list ruleset 2>/dev/null)
    politicas=$(awk '
        /hook input/ { dentro = 1 }
        dentro && /policy/ {
            linha = $0
            sub(/.*policy[[:space:]]+/, "", linha)
            sub(/[^a-z].*/, "", linha)
            print linha
        }
        dentro && /}/ { dentro = 0 }
    ' <<< "$regras" | sort -u)
    if [[ -z $politicas ]]; then
        aviso "nftables: nenhuma chain de entrada com política definida"
    elif grep -qx accept <<< "$politicas"; then
        aviso "nftables: pior política da entrada = accept ($(paste -sd' ' - <<< "$politicas"))"
    else
        ok "nftables: políticas da entrada = $(paste -sd' ' - <<< "$politicas")"
    fi
elif command -v iptables >/dev/null 2>&1; then
    politica=$(iptables -S INPUT 2>/dev/null | awk '/^-P INPUT/ { print tolower($3) }')
    regras=$(iptables -S 2>/dev/null | grep -vc '^-P' || true)
    if [[ $politica == drop ]]; then
        ok "iptables: política da entrada = drop ($regras regra(s))"
    else
        aviso "iptables: política da entrada = ${politica:-desconhecida} ($regras regra(s))"
    fi
else
    aviso "nenhum firewall conhecido encontrado (ufw/nftables/iptables)"
fi

secao "Portas escutando"
if command -v ss >/dev/null 2>&1; then
    expostas=$(ss -tlnH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ { print $4 }' | sort -u)
    if [[ -n $expostas ]]; then
        aviso "TCP escutando em todas as interfaces (exposta):"
        while IFS= read -r linha; do
            printf '  %s\n' "$linha"
        done <<< "$expostas"
    else
        ok "nenhuma porta TCP escutando em 0.0.0.0/[::]"
    fi
    locais=$(ss -tlnH 2>/dev/null | awk '$4 !~ /^(0\.0\.0\.0|\*|\[::\]):/ { print $4 }' | sort -u | head -n 10)
    if [[ -n $locais ]]; then
        info "demais portas TCP (interface específica): $(paste -sd' ' - <<< "$locais")"
    fi
    udp=$(ss -ulnH 2>/dev/null | wc -l)
    info "$udp endereço(s) UDP escutando (veja com: ss -uln)"
else
    info "comando ss não disponível"
fi

secao "Contas"
roots=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd | paste -sd, -)
if [[ $roots == root ]]; then
    ok "somente root tem UID 0"
else
    aviso "contas com UID 0: $roots"
fi
if [[ -r /etc/shadow ]]; then
    sem_senha=$(awk -F: '$2 == "" { print $1 }' /etc/shadow | paste -sd, -)
    if [[ -z $sem_senha ]]; then
        ok "nenhuma conta com senha vazia"
    else
        aviso "contas com senha vazia: $sem_senha"
    fi
    bloqueadas=$(awk -F: '$2 == "!" || $2 == "!!" { print $1 }' /etc/shadow | paste -sd, -)
    [[ -n $bloqueadas ]] && info "contas bloqueadas (normal): $bloqueadas"
else
    info "sem root: /etc/shadow ilegível; use sudo para checar senhas"
fi

secao "Permissões"
mapfile -t ww < <(find /etc -xdev -type f -perm -o+w 2>/dev/null | head -n 5)
if (( ${#ww[@]} == 0 )); then
    ok "nenhum arquivo world-writable em /etc"
else
    aviso "arquivos world-writable em /etc:"
    printf '  %s\n' "${ww[@]}"
fi

secao "Atualizações"
if command -v checkupdates >/dev/null 2>&1; then
    pendentes=$(checkupdates 2>/dev/null | wc -l)
    if (( pendentes == 0 )); then
        ok "sistema atualizado (checkupdates)"
    else
        aviso "$pendentes atualização(ões) pendente(s) (checkupdates)"
    fi
elif command -v pacman >/dev/null 2>&1; then
    info "Arch: rode 'checkupdates' (pacman-contrib) ou 'sudo pacman -Syu'"
elif command -v apt-get >/dev/null 2>&1; then
    if systemctl is-enabled unattended-upgrades >/dev/null 2>&1; then
        ok "unattended-upgrades habilitado"
    else
        aviso "unattended-upgrades não habilitado"
    fi
elif command -v dnf >/dev/null 2>&1; then
    if systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
        ok "dnf-automatic habilitado"
    else
        aviso "dnf-automatic não habilitado"
    fi
else
    info "gerenciador de pacotes não reconhecido; verifique atualizações manualmente"
fi

printf '\nNada foi alterado. Corrija os [AVISO] aos poucos e rode de novo.\n'
[[ $SOU_ROOT -eq 1 ]] || printf 'Dica: rode com sudo para a leitura completa (SSH efetivo, firewall, shadow).\n'
