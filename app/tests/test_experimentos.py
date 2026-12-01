"""Simulador do modo rápido: programação do SBRC, reprodutibilidade e invariantes."""
from experimentos import programa
from experimentos.personas import populacao
from experimentos.simulacao import Cenario, Simulacao


def test_programa_sbrc2026():
    blocos = programa.carregar()
    assert len(blocos) == 8
    assert sum(len(b.sessoes) for b in blocos) == 22
    assert sum(len(s.trabalhos) for b in blocos for s in b.sessoes) == 110
    assert sum(max(len(s.trabalhos) for s in b.sessoes) for b in blocos) == 41
    assert [s.id for s in blocos[6].sessoes] == ["BP"]


def test_populacao_reprodutivel():
    import random
    temas = programa.temas(programa.carregar())
    a = populacao(random.Random(7), 50, temas, conluio=4)
    b = populacao(random.Random(7), 50, temas, conluio=4)
    assert [x.persona for x in a] == [x.persona for x in b]
    assert sum(x.persona == "conluio" for x in a) == 4 and sum(x.alvo for x in a) == 1
    assert sum(x.persona == "sentinela" for x in a) == 2


def test_simulacao_pequena_reprodutivel():
    """Recorte de um dia (2 blocos) com 40 agentes: mesma semente, mesmo resultado."""
    from shadownotes.evento import servico as sv

    def rodar():
        sim = Simulacao(Cenario(n=40, conluio=3), semente=11)
        sim.blocos = sim.blocos[:2]
        return sim, sim.executar()
    (sim1, r1), (_, r2) = rodar(), rodar()
    for k in ("gf_assiduo", "gf_troll", "descartadas", "itens", "acao_ler:ok"):
        assert r1.get(k) == r2.get(k)
    assert r1["acao_ler:ok"] > 0 and r1["itens"] > 0
    # 25/05: ST1–ST3 (máx. 6 trabalhos, a ST2) e ST4–ST6 (5) → 11 unidades de decaimento
    with sim1.st.tx() as s:
        assert len(sv.cfg(s, "unidades_decaidas")) == 11
