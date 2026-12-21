from datetime import datetime, timedelta

from logwatch import MINIMO_FALHAS_ANTES_DE_SUCESSO, analisar, parse_timestamp, tem_rajada


def _falha(hora: str, ip: str = "203.0.113.10", usuario: str = "root") -> str:
    return f"Dec 21 {hora} lab sshd[1]: Failed password for {usuario} from {ip} port 5000 ssh2"


def _sucesso(hora: str, ip: str = "198.51.100.7", usuario: str = "taylor") -> str:
    return f"Dec 21 {hora} lab sshd[2]: Accepted password for {usuario} from {ip} port 5001 ssh2"


def _falha_iso(dia: int, hora: str = "10:00:00", ip: str = "203.0.113.10") -> str:
    return f"2026-11-{dia:02d}T{hora}+00:00 lab sshd[1]: Failed password for root from {ip} port 5000 ssh2"


def test_rajada_na_janela():
    base = datetime(2026, 12, 21, 3, 0, 0)
    tempos = [base, base + timedelta(seconds=30), base + timedelta(seconds=60)]
    assert tem_rajada(tempos, 3, 300)
    assert not tem_rajada(tempos, 3, 10)
    assert not tem_rajada([], 3, 300)


def test_forca_bruta_em_rajada():
    linhas = [_falha("03:00:01"), _falha("03:00:30"), _falha("03:01:00"), _falha("03:01:30"), _falha("03:02:00")]
    stats, alertas = analisar(linhas, limite=5, janela_s=300)
    assert stats["203.0.113.10"].falhas == 5
    assert any("força bruta" in a for a in alertas)


def test_falhas_espalhadas_nao_alertam():
    linhas = [_falha("03:00:00"), _falha("04:00:00"), _falha("05:00:00"), _falha("06:00:00"), _falha("07:00:00")]
    stats, alertas = analisar(linhas, limite=5, janela_s=300)
    assert stats["203.0.113.10"].falhas == 5
    assert not any("força bruta" in a for a in alertas)


def test_uma_falha_antes_do_sucesso_nao_alerta():
    _, alertas = analisar([_falha("03:00:00", ip="198.51.100.7"), _sucesso("03:01:00")], limite=5)
    assert not any("bem-sucedido" in a for a in alertas)


def test_sucesso_apos_varias_falhas_alerta():
    linhas = [_falha("03:00:00", ip="198.51.100.7") for _ in range(MINIMO_FALHAS_ANTES_DE_SUCESSO)]
    linhas.append(_sucesso("03:01:00"))
    _, alertas = analisar(linhas, limite=5)
    assert any("bem-sucedido" in a for a in alertas)


def test_sucesso_apos_falhas_espalhadas_nao_alerta():
    linhas = [
        _falha("03:00:00", ip="198.51.100.7"),
        _falha("04:00:00", ip="198.51.100.7"),
        _falha("05:00:00", ip="198.51.100.7"),
        _sucesso("06:00:00"),
    ]
    _, alertas = analisar(linhas, limite=5, janela_s=300)
    assert not any("bem-sucedido" in a for a in alertas)


def test_sucesso_meses_depois_das_falhas_nao_alerta():
    linhas = [
        "2026-03-01T10:00:00+00:00 lab sshd[1]: Failed password for taylor from 198.51.100.7 port 1 ssh2",
        "2026-03-01T10:00:30+00:00 lab sshd[1]: Failed password for taylor from 198.51.100.7 port 1 ssh2",
        "2026-03-01T10:01:00+00:00 lab sshd[1]: Failed password for taylor from 198.51.100.7 port 1 ssh2",
        "2026-12-01T10:00:00+00:00 lab sshd[2]: Accepted password for taylor from 198.51.100.7 port 2 ssh2",
    ]
    _, alertas = analisar(linhas, limite=5, janela_s=300)
    assert not any("bem-sucedido" in a for a in alertas)


def test_padroes_extras():
    linhas = [
        "Dec 21 03:00:00 lab sshd[3]: error: maximum authentication attempts exceeded for root from 203.0.113.50 port 1 ssh2 [preauth]",
        "Dec 21 03:00:05 lab sshd[4]: Connection closed by authenticating user admin 203.0.113.51 port 2 [preauth]",
    ]
    stats, _ = analisar(linhas, limite=5)
    assert stats["203.0.113.50"].excedidos == 1
    assert stats["203.0.113.51"].fechadas == 1


def test_tentativas_excedidas_nao_somam_falhas():
    linhas = [
        "Dec 21 03:00:00 lab sshd[3]: Failed password for root from 203.0.113.50 port 1 ssh2",
        "Dec 21 03:00:02 lab sshd[3]: error: maximum authentication attempts exceeded for root from 203.0.113.50 port 1 ssh2 [preauth]",
    ]
    stats, _ = analisar(linhas, limite=5)
    assert stats["203.0.113.50"].falhas == 1
    assert stats["203.0.113.50"].excedidos == 1


def test_log_sem_timestamp_usa_contagem_total():
    linhas = ["sshd: Failed password for root from 203.0.113.99 port 1 ssh2"] * 5
    stats, alertas = analisar(linhas, limite=5)
    assert stats["203.0.113.99"].falhas == 5
    assert any("força bruta" in a for a in alertas)


def test_falha_sem_timestamp_avisa():
    _, alertas = analisar(["sshd: Failed password for root from 203.0.113.99 port 1 ssh2"], limite=5)
    assert any("sem timestamp" in a for a in alertas)


def test_timestamp_iso_e_aceito():
    linha = "2026-11-01T10:00:00+00:00 lab sshd[1]: Failed password for root from 203.0.113.10 port 1 ssh2"
    assert parse_timestamp(linha, 2026) == datetime(2026, 11, 1, 10, 0, 0)


def test_timestamp_iso_com_z_e_fuso():
    assert parse_timestamp("2026-11-01T10:00:00Z lab sshd[1]: x", 2026) == datetime(2026, 11, 1, 10, 0, 0)
    # 10:00 em -03:00 = 13:00 UTC
    assert parse_timestamp("2026-11-01T10:00:00-03:00 lab sshd[1]: x", 2026) == datetime(2026, 11, 1, 13, 0, 0)


def test_iso_espalhado_nao_alerta():
    linhas = [_falha_iso(dia) for dia in range(1, 7)]
    stats, alertas = analisar(linhas, limite=5, janela_s=300)
    assert stats["203.0.113.10"].falhas == 6
    assert not any("força bruta" in a for a in alertas)


def test_iso_em_rajada_alerta():
    linhas = [_falha_iso(1, hora=f"10:0{i}:00") for i in range(5)]
    _, alertas = analisar(linhas, limite=5, janela_s=300)
    assert any("força bruta" in a for a in alertas)
