# Roadmap técnico do cyber-lab

Objetivo: sair de uma coleção de scripts e virar uma ferramenta coerente com três pilares:

- **Reconhecimento** — descobrir o que existe na rede.
- **Análise** — identificar serviços, riscos e comportamentos suspeitos.
- **Defesa** — monitorar, detectar e documentar eventos.

Princípio central: **o núcleo vem antes da interface**. Dashboard, relatórios e integrações só
entram depois que configuração, escopo, eventos e execução estiverem estáveis e testados.

## Status (v0.2)

| Etapa | Estado |
|---|---|
| 1. Núcleo e configuração | ✅ entregue |
| 2. Event manager e correlação | ✅ entregue |
| 3. Histórico e relatórios | ✅ entregue |
| 4. Network Mapper | ✅ entregue |
| 5. Integrações Nmap/Suricata | ✅ entregue (importação de arquivos) |
| 6. Mini SIEM e alertas | ✅ entregue (ntfy com dry-run) |
| 7. Dashboard web | ✅ entregue (somente leitura, 127.0.0.1) |
| 8. Simulações e testes | ✅ entregue |

As entregas são a versão inicial de cada etapa; os critérios de "pronto quando" indicam o que
ainda pode evoluir.

## Arquitetura alvo

```
cyber-lab/
├── cyberlab.py            # CLI (entrada única)
├── config/
│   ├── default.json       # configuração versionada
│   └── local.json         # overrides locais (não versionado)
├── core/                  # núcleo compartilhado
│   ├── config.py          # carrega/valida configuração central
│   ├── scope.py           # autorização e escopo de alvos
│   ├── events.py          # event manager + persistência JSONL
│   ├── log.py             # log estruturado (JSON)
│   └── engine.py          # executa tarefas com limite, cancelamento e eventos
├── modules/               # funcionalidades, todas usando o core
│   ├── network_mapper/
│   ├── vulnerability/
│   ├── traffic_analyzer/
│   ├── log_monitor/
│   ├── attack_simulator/
│   └── hardening/
├── integrations/          # pontes com ferramentas externas
│   ├── nmap/
│   ├── suricata/
│   └── notifications/
├── dashboard/             # interface web (etapa 7)
├── reports/               # HTML/JSON padronizados
├── lab/                   # serviços falsos e cenários
├── tests/
└── docs/
```

Fluxo de uma operação:

```
CLI / Dashboard
      │
   core.config ─► core.scope (alvo autorizado?)
      │
   core.engine ─► módulo (ofensivo ou defensivo)
      │               │
      │         core.events ◄── logs estruturados
      ▼
  relatório + histórico + alertas
```

## Responsabilidades do núcleo

| Módulo | Faz | Não faz |
|---|---|---|
| `core/config.py` | carrega `default.json` + `local.json`, valida chaves e tipos | não decide escopo |
| `core/scope.py` | resolve o alvo e decide se está autorizado (redes do lab ou flag explícita) | não escaneia |
| `core/events.py` | registra eventos, filtra, persiste em JSONL, agrega indicadores | não decide política |
| `core/log.py` | log estruturado em JSON (arquivo e console) | não é evento de negócio |
| `core/engine.py` | valida escopo, aplica timeout, permite cancelar, emite eventos | não conhece protocolos |

Regra de ouro: **nenhum módulo valida alvo por conta própria**. Tudo passa pelo
`engine`/`scope`, que aplica o mesmo mecanismo de autorização, limites e registro.

## Etapas

### Etapa 1 — Núcleo e configuração central (concluída)

Entregas:
- `config/default.json` + `core/config.py` com precedência (default → local → env → arquivo)
- `core/scope.py` com redes permitidas e recusa de alvo público sem autorização explícita
- `core/events.py` (JSONL) e `core/log.py` (JSON)
- `core/engine.py` com timeout, cancelamento cooperativo e eventos de início/fim/erro/negado
- CLI `cyberlab.py` com `config`, `escopo` e `eventos`
- Testes em `tests/test_core.py`

Pronto quando: `make test` passa, o CLI demonstra escopo/eventos e nenhum módulo novo
valida alvo fora do `core.scope`.

### Etapa 2 — Event manager maduro e logs correlacionados

- correlacionar eventos (ex.: scan + brute force do mesmo IP = alerta composto)
- níveis de severidade (`info`, `suspeito`, `alerta`) e dicionário de tipos de evento
- rotação simples do arquivo de eventos

Pronto quando: dado um JSONL de exemplo, a correlação gera um alerta composto e um teste
cobre falso positivo.

### Etapa 3 — Histórico e relatórios

- cada execução vira um registro (id, início, alvo autorizado, ferramenta, resultado)
- relatório JSON padronizado + HTML gerado de template
- `reports/` com comparativos entre execuções

Pronto quando: duas execuções do scanner geram relatórios comparáveis e um HTML abrível.

### Etapa 4 — Network Mapper

- descoberta de hosts na rede local (ARP/ICMP/TCP ping) e portas/serviços conhecidos
- mapa da infraestrutura (JSON) e detecção de novos dispositivos comparando históricos

Pronto quando: o mapper roda no lab e identifica os serviços falsos.

### Etapa 5 — Integrações Nmap e Suricata

- `integrations/nmap/`: roda nmap, converte XML para o modelo de eventos
- `integrations/suricata/`: lê `eve.json`, normaliza alertas
- regras do projeto continuam em `defensive/suricata/` até a migração

Pronto quando: importar um XML de exemplo e um eve.json de replay geram eventos normalizados.

### Etapa 6 — Mini SIEM e alertas

- centraliza logwatch + Suricata + scanners
- correlação por IP/janela e notificação (ntfy ou Telegram) configurável
- dry-run por padrão (nada é enviado sem configurar destino)

Pronto quando: um replay do attack simulator dispara um alerta composto no teste.

### Etapa 7 — Dashboard web

- visualização de eventos, tarefas e relatórios (somente leitura primeiro)
- sem autenticação herdada: escuta só em 127.0.0.1 por padrão

Pronto quando: o dashboard mostra o histórico e nunca fala com a rede externa por conta própria.

### Etapa 8 — Simulações e testes automatizados

- `attack_simulator`: cenários controlados (conexão, força bruta, reconhecimento)
- verificação de que as ferramentas defensivas detectam cada cenário
- smoke tests ponta a ponta no CI

Pronto quando: cada cenário tem um teste que prova detecção (ou ausência de alerta).

## Migração dos scripts atuais

Nada é reescrito de uma vez; cada script migra quando o módulo equivalente existir:

| Hoje | Vai para | Quando |
|---|---|---|
| `offensive/scanner.py` | `modules/network_mapper/` | ✅ migrado (wrapper de compatibilidade) |
| `offensive/fastscan/` | permanece em `offensive/` (Go não usa o núcleo Python) | — |
| `defensive/logwatch.py` | `modules/log_monitor/` | ✅ migrado (wrapper de compatibilidade) |
| `defensive/harden.sh` | `modules/hardening/` | depois da 6 |
| `defensive/suricata/` | `integrations/suricata/` | etapa 5 |
| `lab/` | `lab/` (fica) | — |
| `shared/portcheck.c` | `lab/` ou `modules/` | conforme uso |

Até a migração, os scripts continuam funcionando e os testes deles continuam valendo.

## Convenções

- Python da biblioteca padrão sempre que possível; dependências só com justificativa.
- Configuração em JSON (compatível com Python 3.10, sem dependência de `tomllib`).
- Eventos são a única fonte de verdade para relatórios e histórico.
- Portas/timeouts/limites vêm da configuração ou dos argumentos, nunca espalhados em constantes.
- Commits pequenos por etapa; testes junto da mudança.
- Autorização: padrão é redes privadas/loopback do lab; alvo público exige autorização explícita
  e fica registrado no evento `tarefa.negada`/`tarefa.inicio`.

## Riscos e cuidados

- Dashboard antes do núcleo: retrabalho garantido.
- Eventos sem esquema definido: relatórios viram lixo.
- Cada módulo validando alvo do seu jeito: é exatamente o que o núcleo existe para evitar.
- Ferramentas ofensivas sem escopo registrado: problema ético e legal, não só técnico.
