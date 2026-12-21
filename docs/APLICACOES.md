# O que dá para fazer com o cyber-lab

Guia curto de aplicações reais, do uso pessoal ao portfólio.

## Aprender e praticar

- **Laboratório de estudos**: treinar recon, análise de log e detecção num ambiente isolado.
- **Red team x blue team sozinho**: `simular` gera o ataque e o log monitor tenta detectar.
- **Estudar protocolos**: os serviços falsos (`2222` SSH, `8000` HTTP) mostram banners e handshakes.
- **Ensino**: exercícios de aula com o lab pronto (`make lab-up`).

## Uso pessoal

```bash
# detectar tentativa de força bruta no seu SSH
journalctl -u sshd --no-pager | python3 defensive/logwatch.py -

# descobrir o que está exposto na rede de casa
python3 cyberlab.py mapper --hosts 192.168.0.1 --ports 1-1024

# ser avisado de dispositivo novo no Wi-Fi (compara com o mapa anterior)
python3 cyberlab.py mapper --hosts 192.168.0.2,192.168.0.10 --ports 22,80,443

# mini SIEM doméstico com alerta no ntfy
python3 cyberlab.py siem --ntfy https://ntfy.sh/seu-topico

# hardening da própria máquina
./defensive/harden.sh
```

## Portfólio e carreira

- Projeto de portfólio cobrindo ofensivo, defensivo, integrações, testes, CI e dashboard.
- Material para entrevista: escopo/autorização, correlação de eventos, pipeline de alerta.
- Base de exercícios para certificações de lab (PJPT, eJPT, CPTS, BTL1).

## Integração e engenharia

- Validar regras de IDS: escrever a regra Suricata, simular o ataque aqui e conferir a detecção.
- Pipeline de detecção: `importar nmap|suricata` + correlação + relatório.
- Reaproveitar o núcleo (`config`, `scope`, `events`, `engine`) em ferramentas novas.

## Fluxo completo de demonstração

```bash
./lab/setup.sh
python3 cyberlab.py simular
python3 cyberlab.py importar suricata tests/fixtures/eve.json
python3 cyberlab.py siem --ntfy https://ntfy.sh/meu-topico   # dry-run por padrão
python3 cyberlab.py relatorio
python3 cyberlab.py dashboard --porta 8081                    # http://127.0.0.1:8081
./lab/stop.sh
```

## Limites

- Use só em máquinas suas ou com autorização por escrito; alvo público exige `--autorizado`.
- O dashboard é somente leitura e escuta apenas em `127.0.0.1`.
- Notificações reais só com `--enviar`.
