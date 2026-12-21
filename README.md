# cyber-lab

![CI](https://github.com/0v3rgod/cyber-lab/actions/workflows/ci.yml/badge.svg)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)

Toolkit de segurança de rede para **laboratório próprio**: ferramentas ofensivas simples para
testar seus alvos locais e ferramentas defensivas para enxergar o ataque do outro lado.

> ⚠️ **Uso ético:** use apenas em máquinas suas ou com autorização por escrito.
> Escanear sistemas sem permissão é crime. Os scanners recusam alvos fora de redes
> privadas/loopback a menos que você passe `--autorizado` (Python) ou `-autorizado` (Go).

## O que tem dentro

| Módulo | Linguagem | Papel |
|---|---|---|
| `modules/network_mapper/` | Python | scanner de portas TCP (wrapper em `offensive/scanner.py`) e mapeador da rede |
| `offensive/fastscan/` | Go | scanner concorrente e rápido (worker pool) |
| `defensive/logwatch.py` | Python | analisa logs do sshd e aponta força bruta / login suspeito |
| `defensive/harden.sh` | Bash | checklist de hardening somente leitura |
| `defensive/suricata/` | Suricata | regras que detectam os próprios scanners |
| `lab/` | Bash + Python | serviços falsos em `127.0.0.1` para treinar sem risco |
| `shared/portcheck.c` | C | verificador de porta TCP mínimo, para estudar sockets |

## Requisitos

- Python 3.10+
- GCC e Make (utilitário em C)
- Go 1.22+ (opcional, só para o `fastscan`; `make all` avisa e segue sem ele)

## Uso rápido

```bash
make lab-up      # sobe serviços falsos em 127.0.0.1:2222 (SSH) e :8000 (HTTP)
make scan        # escaneia as portas 1-10000 do próprio lab (JSON em out/)
make watch       # analisa o log de exemplo e mostra alertas
make harden      # roda o checklist defensivo
make test        # pytest + go test (se instalados)
make lab-down    # derruba o laboratório
```

## Módulos

### Scanner Python

```bash
python3 offensive/scanner.py 127.0.0.1                     # portas comuns
python3 offensive/scanner.py 127.0.0.1 -p 1-10000 -w 200    # faixa inteira, 200 threads
python3 offensive/scanner.py 127.0.0.1 -p 22,2222,8000 --json out/scan.json
```

Saída real com o laboratório no ar:

```
$ python3 offensive/scanner.py 127.0.0.1 -p 2222,8000
alvo: 127.0.0.1 (127.0.0.1) | 2 portas | timeout 0.5s
   2222/tcp aberto  SSH-2.0-OpenSSH_9.6lab
   8000/tcp aberto  HTTP/1.0 200 OK
2 porta(s) aberta(s) em 0.00s
```

Entradas inválidas (`abc`, `70000`, `100-50`) são recusadas com mensagem clara, e o `--json`
cria o diretório de destino se ele não existir.

### fastscan (Go)

O mesmo scanner com worker pool e canal de resultados:

```bash
cd offensive/fastscan
go build -o ../../bin/fastscan .
../../bin/fastscan -host 127.0.0.1 -ports 1-10000 -workers 500 -timeout 300ms
```

```
$ ./bin/fastscan -host 127.0.0.1 -ports 2222,8000
alvo: 127.0.0.1 (127.0.0.1) | 2 portas | timeout 500ms | 200 workers
   2222/tcp aberto  SSH-2.0-OpenSSH_9.6lab
   8000/tcp aberto  HTTP/1.0 200 OK
2 porta(s) aberta(s) em 4ms
```

### logwatch (defensivo)

```bash
python3 defensive/logwatch.py defensive/samples/auth.log
journalctl -u ssh  --no-pager | python3 defensive/logwatch.py -   # Debian/Ubuntu
journalctl -u sshd --no-pager | python3 defensive/logwatch.py -   # Arch/Fedora
python3 defensive/logwatch.py auth.log --limite 3 --janela 10 --json out/relatorio.json
```

Agrupa eventos por IP com **janela deslizante** (padrão: 5 falhas em 5 minutos) e exige um
mínimo de 3 falhas antes de suspeitar de um login bem-sucedido. Também conta
`maximum authentication attempts exceeded` e conexões fechadas na pré-autenticação.

```
$ python3 defensive/logwatch.py defensive/samples/auth.log
log: defensive/samples/auth.log | 5 IP(s) | 17 falha(s) de login | limite: 5 em 5 min

IP                 falhas inválidos sucessos  usuários
203.0.113.10            7         2        0  admin, oracle, root
192.0.2.77              6         0        0  git
198.51.100.7            3         0        1  taylor
192.0.2.55              1         0        0  backup
10.0.0.5                0         0        1  taylor

203.0.113.10: 1 tentativa(s) excedida(s)

198.51.100.7: 1 conexão(ões) fechada(s) na pré-autenticação

!! possível força bruta: 203.0.113.10 (7 falhas, usuários: admin, oracle, root)
!! ATENÇÃO: login bem-sucedido de 198.51.100.7 depois de 3+ falhas na mesma janela
```

Note que `192.0.2.77` tem 6 falhas, mas espalhadas por dias: não vira alerta de força bruta.
Aceita timestamp syslog e ISO 8601 (rsyslog/Debian 12+); falha sem timestamp gera aviso
explícito em vez de desligar a janela em silêncio.

### harden.sh (defensivo)

Somente leitura: nunca altera nada. Com root lê a configuração efetiva do SSH com `sshd -T`;
sem root faz leitura aproximada e avisa. Checa firewall (só com root), portas, contas com
UID 0, senhas vazias (conta bloqueada com `!` é normal), world-writable em `/etc` e
atualizações (checkupdates/pacman, apt, dnf).

```bash
./defensive/harden.sh      # ou: sudo ./defensive/harden.sh para a leitura completa
```

### Suricata

`defensive/suricata/cyber-lab.rules` detecta o comportamento dos scanners deste repo
(muitos SYNs em pouco tempo e banner grabbing HTTP). As regras usam `any` no destino
porque o `HOME_NET` padrão não inclui `127.0.0.1`:

```bash
sudo suricata -c /etc/suricata/suricata.yaml -S defensive/suricata/cyber-lab.rules -i lo
# alternativa com HOME_NET:
#   --set vars.address-groups.HOME_NET="[127.0.0.0/8]"
```

Se o `-i lo` falhar com `Frame size bigger than block size` (MTU 65536 da loopback),
use replay de pcap:

```bash
make suricata-test   # captura com tcpdump, roda suricata -r e confere o sid no fast.log
```

Os SIDs ficam na faixa `1000101+` para não colidir com os do
[suricata-ssh-bruteforce](https://github.com/0v3rgod/suricata-ssh-bruteforce) (`1000001+`).

### Laboratório

`lab/fake_services.py` abre dois serviços falsos escutando apenas em `127.0.0.1`:

- `2222/tcp` – banner de SSH falso (para o scanner capturar)
- `8000/tcp` – servidor HTTP simples

```bash
./lab/setup.sh    # sobe em background (PID em lab/.pids)
./lab/stop.sh     # derruba
```

As portas podem ser trocadas com `LAB_SSH_PORT` e `LAB_HTTP_PORT` (útil em testes).

### portcheck (C)

```bash
make c
./bin/portcheck 127.0.0.1 2222   # exit 0 se aberta
./bin/portcheck 127.0.0.1 9999   # exit 1 se fechada
```

Percorre todos os endereços do `getaddrinfo`, então funciona mesmo quando `localhost`
resolve para `::1` antes de `127.0.0.1`.

## Núcleo (`core/`)

A Etapa 1 do [roadmap](docs/ROADMAP.md) centraliza configuração, escopo, eventos e execução:

```bash
python3 cyberlab.py config --json          # configuração efetiva
python3 cyberlab.py escopo 127.0.0.1      # dentro do lab: ok
python3 cyberlab.py escopo 8.8.8.8        # fora do lab: negado (exit 2)
python3 cyberlab.py eventos --tipo tarefa.fim
```

- `core/config.py` lê `config/default.json` + `config/local.json` (não versionado)
- `core/scope.py` é o único lugar que decide autorização de alvo
- `core/events.py` grava eventos em JSONL com severidade e correlação (`out/eventos.jsonl`)
- `core/log.py` log estruturado em JSON
- `core/engine.py` executa tarefas com timeout, cancelamento, eventos e histórico
- `core/history.py` registra cada execução em `out/historico.jsonl`
- `core/reports.py` gera relatórios JSON + HTML
- `core/portas.py` parsing/validação de portas compartilhado

Comandos disponíveis:

| Comando | O que faz |
|---|---|
| `config` | mostra a configuração efetiva |
| `escopo ALVO` | autorização de alvo (o único mecanismo de escopo) |
| `eventos` | lista eventos JSONL |
| `historico` | lista execuções registradas |
| `relatorio` | gera relatório JSON + HTML em `out/relatorios/` |
| `mapper --hosts --ports` | mapeia hosts, portas e serviços (compara com o mapa anterior) |
| `avaliar --hosts --ports` | classifica riscos dos serviços (ou `--mapa arquivo.json`) |
| `importar nmap\|suricata ARQUIVO` | normaliza saídas externas em eventos |
| `siem --ntfy URL [--enviar]` | correlaciona eventos e notifica (dry-run por padrão) |
| `dashboard --porta` | dashboard somente leitura em `127.0.0.1` |
| `simular --cenario` | força bruta, reconhecimento e conexão no lab |

Exemplo de fluxo completo:

```bash
./lab/setup.sh
python3 cyberlab.py simular                       # gera eventos de cenários
python3 cyberlab.py importar suricata tests/fixtures/eve.json
python3 cyberlab.py siem --ntfy https://ntfy.sh/meu-topico   # dry-run
python3 cyberlab.py relatorio
python3 cyberlab.py dashboard --porta 8081         # http://127.0.0.1:8081
./lab/stop.sh
```

Os scripts em `offensive/` e `defensive/` seguem funcionando e migram para `modules/` nas
próximas etapas. Guia de aplicações: [docs/APLICACOES.md](docs/APLICACOES.md).
Exemplo de uso ponta a ponta: [docs/EXEMPLO.md](docs/EXEMPLO.md).

### Dashboard e autenticação

O dashboard é somente leitura e escuta apenas em `127.0.0.1`. Se você quiser protegê-lo
(útil em máquina compartilhada), defina um token em `config/local.json` ou no ambiente:

```bash
export CYBERLAB_DASHBOARD_TOKEN=meu-segredo
python3 cyberlab.py dashboard --porta 8081
# acesse http://127.0.0.1:8081/?token=meu-segredo
# ou use o header: Authorization: Bearer meu-segredo
```

Sem token, o acesso fica liberado para quem já está na própria máquina.

## Testes e CI

```bash
make test     # pytest (se instalado) + go test
make cobertura  # pytest --cov (limite mínimo de 80% configurado)
make lint     # shellcheck + go vet + ruff + mypy + compileall
```

O GitHub Actions (`.github/workflows/ci.yml`) roda em cada push: gcc, `py_compile`,
shellcheck, `go vet`, `go test`, ruff, mypy e pytest com cobertura.

## Exercícios

1. Suba o lab e escaneie com o scanner Python: identifique as portas 2222 e 8000 e seus banners.
2. Escaneie `1-65535` com o Python e com o Go e compare o tempo.
3. Rode o logwatch no log de exemplo: qual IP fez mais tentativas? Houve login suspeito?
4. Ajuste `--limite` e `--janela` até silenciar um dos alertas.
5. Rode o harden na sua máquina e corrija cada `[AVISO]` encontrado.
6. Suba o Suricata na `lo` e veja as regras dispararem enquanto roda o scanner.
7. Compile o portcheck e compare com `nc -zv 127.0.0.1 2222`.

## Ideias de evolução

- Exportar relatório HTML dos scans
- Enviar alertas do logwatch para Telegram/ntfy
- Integrar com nmap para detecção de versão
- Ampliar as regras Suricata com HASSH (ver o repo suricata-ssh-bruteforce)

## Aviso

Este é um projeto de estudo. As ferramentas são intencionalmente simples e não substituem
nmap, Zeek, Suricata, Wazuh ou Lynis.

## Licença

MIT — veja [LICENSE](LICENSE).
