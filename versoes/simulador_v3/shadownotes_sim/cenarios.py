"""Cenários do teste de mesa."""

from __future__ import annotations

import random
import statistics
from collections import defaultdict

from . import circuitos as C
from .atores import (Balcao, NoSessao, Participante, Rejeitado, Servico, Trace,
                     Verificador)
from .cripto import H, SnarkEmulado, Violacao, aleatorio, curto
from .regra import Parametros, Registro, atualizar


class Evento:
    def __init__(self, prm: Parametros | None = None, variante: str = "B1",
                 semente: int = 1, nivel: int = 1):
        self.rng = random.Random(semente)
        self.trace = Trace(nivel)
        self.snark = SnarkEmulado()
        self.prm = prm or Parametros()
        self.srv = Servico(self.prm, self.snark, self.trace, variante, self.rng)
        self.balcao = Balcao(self.srv)
        self.no = NoSessao(variante, self.rng, self.trace)
        self.verificador = Verificador(self.srv)
        self.pessoas: list[Participante] = []

    def novo(self, nome, grupo=None, g0=None, protagonista=True) -> Participante:
        p = Participante(nome, self.srv, self.trace, self.rng)
        p.nv = 1 if protagonista else 3
        p.token = p.credenciar(self.balcao, grupo, verbose=protagonista, g0_fixo=g0)
        self.pessoas.append(p)
        return p

    def abrir(self, pid, sessao, ordem, duracao=720):
        self.trace.titulo(f"{pid} (sessão {sessao}, trabalho {ordem})")
        self.srv.criar_apresentacao(pid, sessao, ordem, duracao)
        self.srv.abrir(pid, self.no)

    def ler_qr(self, pid, presentes, so_primeira_metade=()):
        dur = self.srv.apresentacoes[pid].duracao
        for p in presentes:
            p.ler_qr(pid, self.rng.uniform(0.05, 0.45) * dur)
            if p not in so_primeira_metade:
                p.ler_qr(pid, self.rng.uniform(0.55, 0.95) * dur)

    def votar_restantes(self, pid, presentes, ja_votaram, opcoes):
        for p in presentes:
            if p in ja_votaram:
                continue
            alvo = next(it for it in opcoes if it.autor != p.cid)
            p.avaliar(pid, alvo)

    def encerrar(self, pid):
        self.srv.perguntas(pid)
        self.srv.encerrar(pid)
        for p in self.pessoas:
            p.reivindicar_credito(pid)
        regs = self.srv.publicar_registros(pid)
        self.aplicar_todos()
        return regs

    def aplicar_todos(self):
        for p in self.pessoas:
            p.aplicar_pendentes()
        n = self.srv.processar_cegos()
        if n:
            self.trace("Serviço", f"gerou e aceitou {n} provas Transicao dos cegos (custódia)")


def _escore_teste_de_mesa(ev: Evento, p: Participante) -> int:
    """Leitura privilegiada, só para conferência: não é algo que algum ator veja."""
    if p.grupo == "informado":
        return p.abertura[0]
    return ev.srv.contas[p.cid].custodia[0]


# =========================================================================
# Cenário 1: tabela da proposta (Ana e Carlos)
# =========================================================================

def exemplo_proposta(nivel: int = 1, variante: str = "B1") -> bool:
    ev = Evento(Parametros.calibrar(P_dia=12), variante=variante, semente=2026, nivel=nivel)
    tr = ev.trace
    tr.titulo(f"Credenciamento (variante {variante}, decaimento λ={ev.prm.lam / 10:.1f}% ao dia)")
    ana = ev.novo("Ana", "informado", g0=380)
    carlos = ev.novo("Carlos", "cego", g0=410)
    tr("Ana", "teste de mesa: Γ0 fixado em 380 (em vez de sorteado) para reproduzir a tabela")
    tr("Carlos", "teste de mesa: Γ0 fixado em 410 pelo serviço; Carlos não sabe o valor")
    F = [ev.novo(f"F{i:02d}", protagonista=False) for i in range(38)]
    tr("Balcão", "38 figurantes credenciados (grupos sorteados)")

    esperado = {"Ana": [436, 442, 463, 469, 393], "Carlos": [416, 429, 429, 429, 359]}
    obtido = {"Ana": [], "Carlos": []}

    def anotar():
        obtido["Ana"].append(_escore_teste_de_mesa(ev, ana))
        obtido["Carlos"].append(_escore_teste_de_mesa(ev, carlos))

    # ---------------- T1: 40 presentes
    ev.abrir("T1", "S1", 1)
    pres = [ana, carlos] + F[0:38]
    ev.ler_qr("T1", pres)
    q_ana = ana.publicar("T1", "pergunta")
    q30, q31, q32 = (F[i].publicar("T1", "pergunta") for i in (30, 31, 32))
    n33 = F[33].publicar("T1", "nota")
    for p in F[0:16]:
        p.avaliar("T1", q_ana)
    for p in F[16:21]:
        p.avaliar("T1", q30)
    for p in F[21:24]:
        p.avaliar("T1", q31)
    F[24].avaliar("T1", q32)
    carlos.avaliar("T1", q30)
    ev.votar_restantes("T1", pres, set(F[0:25]) | {carlos}, [n33, q31])
    ev.encerrar("T1")
    anotar()

    # ---------------- T2: 38 presentes
    ev.abrir("T2", "S1", 2)
    pres = [ana, carlos] + F[0:36]
    ev.ler_qr("T2", pres)
    n_carlos = carlos.publicar("T2", "nota")
    n34, n35 = F[34].publicar("T2", "nota"), F[35].publicar("T2", "nota")
    for p in F[0:6]:
        p.avaliar("T2", n_carlos)
    ev.votar_restantes("T2", pres, set(F[0:6]), [n34, n35])
    ev.encerrar("T2")
    anotar()

    # ---------------- T3: 30 presentes (Carlos e 7 figurantes saíram)
    ev.abrir("T3", "S1", 3)
    tr("Carlos", "saiu da sessão: não lê o QR de T3 nem de T4")
    pres = [ana] + F[0:29]
    ev.ler_qr("T3", pres)
    n_ana = ana.publicar("T3", "nota")
    n20, n21 = F[20].publicar("T3", "nota"), F[21].publicar("T3", "nota")
    for p in F[0:9]:
        p.avaliar("T3", n_ana)
    ev.votar_restantes("T3", pres, set(F[0:9]), [n20, n21])
    ev.encerrar("T3")
    anotar()

    # ---------------- T4: 28 presentes
    ev.abrir("T4", "S1", 4)
    pres = [ana] + F[0:27]
    ev.ler_qr("T4", pres)
    n10, n11 = F[10].publicar("T4", "nota"), F[11].publicar("T4", "nota")
    ev.votar_restantes("T4", pres, set(), [n10, n11])
    ev.encerrar("T4")
    anotar()

    # ---------------- Dia seguinte
    tr.titulo("Virada de dia")
    ev.srv.virar_dia()
    ev.aplicar_todos()
    anotar()

    # ---------------- Rótulos
    tr.titulo("Balcão de brindes (prova de reputação boa)")
    for p in (ana, carlos):
        vis = p.ver_escore()
        tela = f"tela do PWA: escore={vis[0]}, rótulo={vis[1]}" if vis[0] is not None \
            else f"tela do PWA: rótulo={vis[1]} (sem número)"
        tr(p.nome, tela)
        tr("Verificador", f"{p.nome}: {ev.verificador.checar(p)}")

    # ---------------- Conferência
    tr.titulo("Conferência com a tabela da proposta")
    colunas = ["T1", "T2", "T3", "T4", "dia 2"]
    ok = True
    for nome in ("Ana", "Carlos"):
        bate = obtido[nome] == esperado[nome]
        ok &= bate
        tr(nome, "  ".join(f"{c}={v}" for c, v in zip(colunas, obtido[nome]))
           + ("   ✓ confere" if bate else f"   ✗ esperado {esperado[nome]}"))
    _resumo_custos(ev)
    return ok


# =========================================================================
# Cenário 2: ataques e casos-limite
# =========================================================================

def ataques(nivel: int = 1) -> bool:
    ev = Evento(Parametros.calibrar(P_dia=12), variante="B1", semente=7, nivel=nivel)
    tr, srv = ev.trace, ev.srv
    resultados = []

    def tentar(descricao, func, espera):
        try:
            func()
            obtido = "aceito"
        except (Rejeitado, Violacao) as e:
            obtido = str(e)
        ok = espera in obtido
        resultados.append((descricao, obtido, ok))
        tr("Ataque", f"{'✓' if ok else '✗'} {descricao}: {obtido}")

    tr.titulo("Preparação")
    ana = ev.novo("Ana", "informado", g0=380)
    bia = ev.novo("Bia", "informado", g0=400)
    carlos = ev.novo("Carlos", "cego", g0=410)
    dani = ev.novo("Dani", "informado", g0=350)
    edu = ev.novo("Edu", "cego", g0=320)
    fabi = ev.novo("Fabi", "informado", g0=330)
    zeca = ev.novo("Zeca", "informado", g0=300)

    tr.titulo("Ataques no credenciamento e na presença")
    tentar("reutilizar token de inscrição",
           lambda: srv.credenciar(ana.token, H(aleatorio())), "Sybil")

    ev.abrir("P1", "S1", 1)
    rot0 = srv.apresentacoes["P1"].rotacoes[0]
    tentar("usar foto de QR vencido",
           lambda: ana.ler_qr("P1", rot0.fim + 30, nonce=rot0.b), "QR vencido")

    def presenca_com_cid_alheio():
        pub = {"cid": ana.cid, "b": rot0.b, "variante": "B1", "h": rot0.h}
        prova = ev.snark.provar(C.PRESENCA, pub, {"sid": zeca.sid, "r": 0})
        srv.registrar_presenca("P1", prova, rot0.inicio + 1)
    tentar("provar presença com a conta de outra pessoa", presenca_com_cid_alheio,
           "sid não corresponde")

    ev.ler_qr("P1", [ana, bia, carlos, dani, fabi])
    ev.ler_qr("P1", [edu], so_primeira_metade=[edu])
    tr("Edu", "leu o QR só na primeira metade e saiu")

    tr.titulo("Ataques na publicação e na votação")
    n_ana = ana.publicar("P1", "nota")
    n_bia = bia.publicar("P1", "nota")
    q_dani = dani.publicar("P1", "pergunta")

    def tag_falsa():
        item = aleatorio()
        prova = ev.snark.provar(C.AUTORIA, {"cid": bia.cid, "item": item, "tag": aleatorio()},
                                {"sid": bia.sid})
        srv.publicar("P1", bia.cid, "nota", item, prova, "anon-x")
    tentar("publicar com marca de autoria falsa (para depois votar em si)", tag_falsa,
           "marca de autoria incorreta")
    tentar("votar no próprio item", lambda: ana.avaliar("P1", n_ana), "auto-voto")

    def voto_sem_presenca():
        a = srv.apresentacoes["P1"]
        irmaos, bits = a.aptos.caminho(0)         # caminho de outra pessoa
        w = C.testemunha_voto(zeca.sid, q_dani.tag, q_dani.id, irmaos, bits)
        pub = {"raiz": a.aptos.raiz(), "p": H("P1"), "item": q_dani.id, "tag": q_dani.tag,
               "nullifier": H(zeca.sid, H(H("P1"), q_dani.id))}
        srv.avaliar("P1", q_dani.id, ev.snark.provar(C.VOTO, pub, w), "voto")
    tentar("votar sem ter lido o QR", voto_sem_presenca, "não pertence à árvore")

    dani.avaliar("P1", n_ana)
    tentar("votar duas vezes no mesmo item", lambda: dani.avaliar("P1", n_ana), "voto duplo")
    ana.avaliar("P1", q_dani)
    bia.avaliar("P1", q_dani)
    for p in (ana, carlos, dani, fabi):
        p.avaliar("P1", n_bia, "sinalizar")
    tr("Plateia", "a nota de Bia foi sinalizada por 4 de 4 avaliadores (≥ 2/3, mínimo 3)")

    ev.srv.perguntas("P1")
    ev.srv.encerrar("P1")
    for p in ev.pessoas:
        p.reivindicar_credito("P1")
    tentar("reivindicar o crédito de curadoria duas vezes",
           lambda: dani.reivindicar_credito("P1"), "já reivindicado")

    tr.titulo("Ataques na transição")
    srv.publicar_registros("P1")
    for p in (ana, dani, fabi, zeca):
        p.aplicar_pendentes()
    srv.processar_cegos()
    tr("Edu", f"registro de P1 com pres=0 (saiu no meio); escore {srv.historico_cegos[edu.cid][-1][1]}"
       f" → {srv.historico_cegos[edu.cid][-1][2]}")
    resultados.append(("saída no meio não conta presença",
                       f"Γ inalterado ({srv.historico_cegos[edu.cid][-1][2]})",
                       srv.historico_cegos[edu.cid][-1][1] == srv.historico_cegos[edu.cid][-1][2]))

    conta_bia = srv.contas[bia.cid]
    reg_p1 = conta_bia.pendentes[0]
    abertura_antiga, c_antigo = bia.abertura, conta_bia.C

    def transicao_bia(reg, mexer=None):
        g, s = bia.abertura
        s2 = aleatorio()
        w = C.testemunha_transicao(g, s, s2, reg, ev.prm)
        if mexer:
            mexer(w)
        pub = {"C_ant": conta_bia.C, "C_novo": H(w["g2"], s2),
               "registro": reg.hash(ev.prm.M), "params": ev.prm.hash()}
        srv.aceitar_transicao(bia.cid, ev.snark.provar(C.TRANSICAO, pub, w))

    def adulterar_registro(w):
        a, t, fl, u = w["itens"][0]
        w["itens"][0] = (a, t, 0, u)       # apaga a sinalização
    tentar("apagar a sinalização do próprio registro",
           lambda: transicao_bia(reg_p1, adulterar_registro), "registro diferente")
    tentar("declarar um Γ' maior que o da regra",
           lambda: transicao_bia(reg_p1, lambda w: w.update(g2=w["g2"] + 100)),
           "Γ' diferente da regra")

    def decaimento_a_favor(ajuste):
        g, s, s2 = 450, aleatorio(), aleatorio()
        reg = Registro(zeca.cid, "teste", d=1)
        w = C.testemunha_transicao(g, s, s2, reg, ev.prm)
        ajuste(w)
        pub = {"C_ant": H(g, s), "C_novo": H(w["g2"], s2), "registro": reg.hash(ev.prm.M),
               "params": ev.prm.hash()}
        ev.snark.provar(C.TRANSICAO, pub, w)

    def ignorar(w):
        w.update(ga=450, g2=450)
    tentar("ignorar o decaimento diário", lambda: decaimento_a_favor(ignorar),
           "decaimento incorreto")

    def arredondar(w):
        # Γa + 1 com resto negativo: a igualdade fecha no corpo, mas o resto
        # vira um número enorme e não cabe em 10 bits
        w.update(ga=w["ga"] + 1, resto_dec=w["resto_dec"] - 1000, g2=w["g2"] + 1)
    tentar("arredondar o decaimento para cima (resto negativo no corpo)",
           lambda: decaimento_a_favor(arredondar), "fora da faixa")

    tr.titulo("Ataques no rótulo")
    srv.virar_dia()
    for p in (ana, dani, fabi, zeca):
        p.aplicar_pendentes()
    srv.processar_cegos()
    tentar("pular o registro desfavorável e aplicar só o da virada de dia",
           lambda: transicao_bia(conta_bia.pendentes[1]), "próximo registro")

    def rotulo_antigo():
        desafio = aleatorio()
        g, s = abertura_antiga
        prova = ev.snark.provar(C.ROTULO, {"C": c_antigo, "tau": ev.prm.tau, "desafio": desafio},
                                {"g": g, "s": s})
        if not srv.commitment_corrente(prova.pub("C")):
            raise Rejeitado("commitment desatualizado (registros pendentes)")
    tentar("mostrar reputação boa com o escore anterior à penalidade", rotulo_antigo,
           "desatualizado")

    bia.aplicar_pendentes()
    g_bia = bia.abertura[0]
    tr("Bia", f"após aplicar tudo: Γ={g_bia} (400 + 6 = 406; metade = 203; "
       f"decaimento de {ev.prm.lam / 10:.1f}%)")
    tentar("provar reputação boa com Γ < τ",
           lambda: ev.snark.provar(C.ROTULO, {"C": conta_bia.C, "tau": ev.prm.tau, "desafio": 1},
                                   {"g": g_bia, "s": bia.abertura[1]}), "Γ < τ")
    resultados.append(("verificador diante de Bia", ev.verificador.checar(bia),
                       ev.verificador.checar(bia).startswith("sem prova")))

    vis = carlos.ver_escore()
    resultados.append(("cego tenta ver o próprio escore",
                       f"PWA mostra escore={vis[0]}, rótulo={vis[1]}; abertura no aparelho={carlos.abertura}",
                       vis[0] is None and carlos.abertura is None))
    tr("Carlos", f"PWA mostra apenas o rótulo: {vis[1]}; o aparelho não guarda (Γ, s)")

    def muitos_rotulos():
        for _ in range(4):
            carlos.provar_rotulo(aleatorio())
    tentar("cego pede o rótulo repetidamente para sondar o escore", muitos_rotulos,
           "limite de pedidos")

    tr.titulo("Resumo dos ataques")
    for desc, obt, ok in resultados:
        tr("✓" if ok else "✗", f"{desc}")
    return all(ok for _, _, ok in resultados)


# =========================================================================
# Cenário 3: evento aleatório (métricas do piloto)
# =========================================================================

PERFIS = {
    "engajado": dict(p_nota=0.5, p_perg=0.4, sai=None, troll=False),
    "passivo": dict(p_nota=0.05, p_perg=0.05, sai=None, troll=False),
    "desistente": dict(p_nota=0.3, p_perg=0.2, sai="aleatorio", troll=False),
    "troll": dict(p_nota=0.5, p_perg=0.3, sai=None, troll=True),
}


def aleatorio_evento(participantes=40, dias=2, sessoes_por_dia=2, trabalhos=4,
                     variante="B1", semente=42, nivel=0) -> bool:
    prm = Parametros.calibrar(P_dia=sessoes_por_dia * trabalhos)
    ev = Evento(prm, variante=variante, semente=semente, nivel=nivel)
    rng, srv = ev.rng, ev.srv
    perfis = rng.choices(list(PERFIS), weights=[5, 3, 2, 1], k=participantes)
    pessoas = [ev.novo(f"P{i:02d}", protagonista=False) for i in range(participantes)]
    perfil = dict(zip(pessoas, perfis))
    qualidade = {}
    metricas = []
    retencao = defaultdict(list)

    for dia in range(1, dias + 1):
        for s in range(1, sessoes_por_dia + 1):
            sessao = f"D{dia}S{s}"
            saida = {p: (rng.randint(2, trabalhos) if PERFIS[perfil[p]]["sai"] else trabalhos + 1)
                     for p in pessoas}
            entrou = [p for p in pessoas if rng.random() < 0.85]
            for k in range(1, trabalhos + 1):
                pid = f"{sessao}T{k}"
                ev.srv.criar_apresentacao(pid, sessao, k)
                ev.srv.abrir(pid, ev.no)
                pres = [p for p in entrou if k < saida[p]]
                ev.ler_qr(pid, pres)
                itens = []
                for p in pres:
                    cfg = PERFIS[perfil[p]]
                    for tipo, prob in (("nota", cfg["p_nota"]), ("pergunta", cfg["p_perg"])):
                        if rng.random() < prob:
                            it = p.publicar(pid, tipo)
                            qualidade[it.id] = 0.0 if cfg["troll"] else rng.random()
                            itens.append(it)
                for p in pres:
                    candidatos = [it for it in itens if it.autor != p.cid]
                    if not candidatos or rng.random() < 0.15:
                        continue
                    for it in rng.sample(candidatos, min(len(candidatos), rng.randint(1, 3))):
                        if qualidade[it.id] == 0.0:
                            p.avaliar(pid, it, "sinalizar" if rng.random() < 0.8 else "voto")
                        elif rng.random() < qualidade[it.id]:
                            p.avaliar(pid, it)
                ev.encerrar(pid)
                a = srv.apresentacoes[pid]
                metricas.append((pid, a.beta(), len(a.presentes()),
                                 sum(i.tipo == "pergunta" for i in a.itens),
                                 sum(i.tipo == "nota" for i in a.itens),
                                 sum(i.votos for i in a.itens),
                                 sum(srv._sinalizado(i) for i in a.itens)))
                if entrou:
                    retencao[k].append(len(a.presentes()) / len(entrou))
        if dia < dias:
            srv.virar_dia()
            ev.aplicar_todos()

    tr = ev.trace
    tr.nivel = max(tr.nivel, 1)
    tr.titulo(f"Evento aleatório: {participantes} participantes, {dias} dias, "
              f"{sessoes_por_dia} sessões/dia, {trabalhos} trabalhos/sessão, "
              f"decaimento λ={prm.lam / 10:.1f}% ao dia")
    tr("Métrica", f"{'apresentação':<10} {'β':>3} {'pres.':>5} {'perg.':>5} {'notas':>5} "
       f"{'votos':>5} {'sinaliz.':>8}")
    for m in metricas:
        tr("", f"{m[0]:<10} {m[1]:>3} {m[2]:>5} {m[3]:>5} {m[4]:>5} {m[5]:>5} {m[6]:>8}")
    tr("Retenção", "  ".join(f"T{k}={statistics.mean(v):.0%}" for k, v in sorted(retencao.items())))

    tr.titulo("Escore final por perfil e grupo (leitura do teste de mesa)")
    tab = defaultdict(list)
    for p in pessoas:
        tab[(perfil[p], p.grupo)].append(_escore_teste_de_mesa(ev, p))
    for (pf, g), v in sorted(tab.items()):
        boas = sum(x >= prm.tau for x in v)
        tr(pf, f"{g:<10} n={len(v):>2}  Γ médio={statistics.mean(v):6.1f}  "
           f"reputação boa: {boas}/{len(v)}")

    pendentes = sum(len(c.pendentes) for c in srv.contas.values())
    tr("Invariante", f"registros pendentes ao final: {pendentes} (esperado 0)")
    _resumo_custos(ev)
    return pendentes == 0


def _resumo_custos(ev: Evento):
    tr = ev.trace
    tr.titulo("Provas geradas por circuito (emuladas)")
    for nome, n in sorted(ev.snark.provas.items()):
        tr(nome, f"{n:>6} provas")
    tr("Nota", "o número real de restrições R1CS virá da compilação no zkPaaS")
    if ev.srv.variante == "B1":
        total = sum(p.agente.bytes_recebidos for p in ev.pessoas)
        tr("Tráfego B1", f"ct recebido pelos agentes: {total / 2**20:.1f} MiB "
           f"({total / max(1, len(ev.pessoas)) / 2**20:.2f} MiB por participante)")
