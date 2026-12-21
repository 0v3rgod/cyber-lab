# Exemplo de uso

Fluxo completo: reconhecimento → análise → simulação → correlação → relatório.

> Rode a partir da **raiz do projeto** (a pasta que contém o `cyberlab.py`):
>
> ```bash
> cd cyber-lab
> ```
>
> Se aparecer `can't open file '.../cyberlab.py'`, você está na pasta errada.

## 1. Suba o laboratório

```bash
./lab/setup.sh
```

```
laboratório no ar:
  127.0.0.1:2222  ssh falso
  127.0.0.1:8000  http falso
pare com: ./stop.sh
```

## 2. Reconhecimento

```bash
python3 cyberlab.py mapper --hosts 127.0.0.1 --ports 2222,8000
```

```
127.0.0.1: 2 porta(s) aberta(s)
   2222/tcp EtherNet-IP-1  SSH-2.0-OpenSSH_9.6lab
   8000/tcp irdmi
novos hosts: 127.0.0.1
novas portas: {'127.0.0.1': ['2222', '8000']}
mapa salvo em out/mapa.json
```

O segundo `mapper` já não acusaria "novos hosts" (compara com `out/mapa.json`).

## 3. Análise de risco

```bash
python3 cyberlab.py avaliar --ports 2222,8000
```

```
[INFO   ] 127.0.0.1:2222  versão exposta no banner -> oculte a versão do serviço
0 alerta(s), 0 suspeito(s), 1 info
```

## 4. Simulação de ataque (a defesa detecta?)

```bash
python3 cyberlab.py simular --ports 2222,8000
```

```
forca_bruta    detectado      detector: log_monitor     {'falhas': 6, ...}
reconhecimento detectado      detector: network_mapper  {'portas': [2222, 8000], ...}
conexao        detectado      detector: .               {'host': '127.0.0.1', 'porta': 2222}
conexao        detectado      detector: .               {'host': '127.0.0.1', 'porta': 8000}
```

## 5. Importação de fonte externa + correlação (SIEM)

```bash
python3 cyberlab.py importar suricata tests/fixtures/eve.json
python3 cyberlab.py siem --ntfy https://ntfy.sh/meu-topico
```

```
2 alerta(s) importado(s) do Suricata
[dry-run] POST https://ntfy.sh/meu-topico -> correlação em 127.0.0.1: mapper.novo_host, suricata.alerta (2 eventos)
alerta: 127.0.0.1 -> mapper.novo_host, suricata.alerta (2 eventos)
```

Dois indicadores diferentes do mesmo alvo na janela = alerta composto.
O envio só acontece com `--enviar`.

## 6. Relatório e histórico

```bash
python3 cyberlab.py relatorio
python3 cyberlab.py historico --ultimas 4
```

```
json: out/relatorios/relatorio-<data>.json
html: out/relatorios/relatorio-<data>.html
<id>  avaliador    127.0.0.1  ok  ...
<id>  simulador    127.0.0.1  ok  ...
```

Abra o HTML no navegador ou veja tudo no dashboard:

```bash
python3 cyberlab.py dashboard --porta 8081
# http://127.0.0.1:8081
```

Com `CYBERLAB_DASHBOARD_TOKEN=...` definido, o acesso pede o token
(`?token=...` ou header `Authorization: Bearer ...`).

## 7. Feche o laboratório

```bash
./lab/stop.sh
```
