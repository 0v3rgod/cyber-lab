# cyber-lab

Toolkit de segurança de rede para **laboratório próprio**: ferramentas ofensivas simples para
testar seus alvos locais e ferramentas defensivas para enxergar o ataque do outro lado.

> ⚠️ **Uso ético:** use apenas em máquinas suas ou com autorização por escrito.
> Escanear sistemas sem permissão é crime. Tudo aqui foi feito para rodar contra
> `127.0.0.1` ou a rede isolada do seu laboratório.

## O que tem dentro

| Módulo | Linguagem | Papel |
|---|---|---|
| `offensive/scanner.py` | Python | scanner de portas TCP com threads, banner grabbing e saída JSON |
| `offensive/fastscan/` | Go | o mesmo scanner, concorrente e rápido (worker pool) |
| `defensive/logwatch.py` | Python | analisa logs do sshd e aponta força bruta / login suspeito |
| `defensive/harden.sh` | Bash | checklist de hardening somente leitura (SSH, firewall, portas, contas) |
| `lab/` | Bash + Python | serviços falsos em `127.0.0.1` para treinar sem risco |
| `shared/portcheck.c` | C | verificador de porta TCP mínimo, para estudar sockets |

## Requisitos

- Python 3.10+
- GCC e Make (utilitário em C)
- Go 1.22+ (opcional, só para o `fastscan`)

## Uso rápido

```bash
make lab-up      # sobe serviços falsos em 127.0.0.1:2222 (SSH) e :8000 (HTTP)
make scan        # escaneia as portas 1-10000 do próprio lab (JSON em out/)
make watch       # analisa o log de exemplo e mostra alertas
make harden      # roda o checklist defensivo
make lab-down    # derruba o laboratório
```

## Módulos

### Scanner Python

```bash
python3 offensive/scanner.py 127.0.0.1                     # portas comuns
python3 offensive/scanner.py 127.0.0.1 -p 1-10000 -w 200    # faixa inteira, 200 threads
python3 offensive/scanner.py 127.0.0.1 -p 22,2222,8000 --json out/scan.json
```

Captura banner quando o serviço manda algo na conexão (e faz `HEAD /` nas portas HTTP conhecidas).

### fastscan (Go)

O mesmo scanner com worker pool e canal de resultados:

```bash
cd offensive/fastscan
go build -o ../../bin/fastscan .
../../bin/fastscan -host 127.0.0.1 -ports 1-10000 -workers 500 -timeout 300ms
```

### logwatch (defensivo)

```bash
python3 defensive/logwatch.py defensive/samples/auth.log
journalctl -u ssh --no-pager | python3 defensive/logwatch.py -
python3 defensive/logwatch.py auth.log --limite 3 --json out/relatorio.json
```

Agrupa eventos por IP, marca força bruta (muitas falhas) e avisa quando um IP consegue
login depois de várias falhas.

### harden.sh (defensivo)

Somente leitura: nunca altera nada. Verifica SSH, firewall, portas escutando, contas com
UID 0, arquivos world-writable em `/etc` e atualizações automáticas.

```bash
./defensive/harden.sh
```

### Laboratório

`lab/fake_services.py` abre dois serviços falsos escutando apenas em `127.0.0.1`:

- `2222/tcp` – banner de SSH falso (para o scanner capturar)
- `8000/tcp` – servidor HTTP simples

```bash
./lab/setup.sh    # sobe em background (PID em lab/.pids)
./lab/stop.sh     # derruba
```

### portcheck (C)

```bash
make c
./bin/portcheck 127.0.0.1 2222   # exit 0 se aberta
./bin/portcheck 127.0.0.1 9999   # exit 1 se fechada
```

## Exercícios

1. Suba o lab e escaneie com o scanner Python: identifique as portas 2222 e 8000 e seus banners.
2. Escaneie `1-65535` com o Python e com o Go e compare o tempo.
3. Rode o logwatch no log de exemplo: qual IP fez mais tentativas? Houve login suspeito?
4. Edite/crie um log maior e ajuste o `--limite` até silenciar um dos alertas.
5. Rode o harden na sua máquina e corrija cada `[AVISO]` encontrado.
6. Compile o portcheck e compare com `nc -zv 127.0.0.1 2222`.

## Ideias de evolução

- Exportar relatório HTML dos scans
- Regras de Suricata para detectar o próprio scanner no tráfego
- Enviar alertas do logwatch para Telegram/ntfy
- Integrar com nmap para detecção de versão
- Testes automatizados com pytest e `go test`

## Aviso

Este é um projeto de estudo. As ferramentas são intencionalmente simples e não substituem
nmap, Zeek, Suricata, Wazuh ou Lynis.
