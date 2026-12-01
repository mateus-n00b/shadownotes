"""Cenários do teste de mesa da proposta v4."""

from __future__ import annotations

import random
import statistics
from collections import defaultdict

from .anoncreds import AnonCredsEmulado
from .atores import (Balcao, ContratoOutroEvento, EventoFederado, NoSessao, Participante,
                     Rejeitado, ServidorEvento, Trace, VerificadorAnonCreds, SCHEMA_CT,
                     SCHEMA_REP)
from .cripto import H, SnarkEmulado, Violacao, aleatorio
from .fhe import TAMANHO_CT, Federacao, TextoCifrado
from .contrato import ContratoReputacao, Revertido
from .regra import Parametros

GOVERNANCA = "did:sov:governanca"
DID_SBRC = "did:sov:sbrc2026"   # no piloto: DID na von-network
MEMBROS = ["SBRC", "SBSeg", "WRNP", "SBESC", "CSBC"]


class Mundo:
    """Infraestrutura comum: ledger Indy (von-network), contrato EVM local, AnonCreds,
    federação e o evento SBRC 2026."""

    def __init__(self, prm: Parametros | None = None, semente=1, nivel=1):
        self.rng = random.Random(semente)
        self.trace = Trace(nivel)
        self.snark = SnarkEmulado()
        self.ac = AnonCredsEmulado()
        self.prm = prm or Parametros.calibrar(P_dia=12)
        self.rbb = ContratoReputacao(self.snark, GOVERNANCA, self.trace)
        self.fed = Federacao("Federação SBC", MEMBROS, t=3)
        self.ac.gerar_chave_emissor(DID_SBRC)
        self.rbb.registrar_emissor(GOVERNANCA, DID_SBRC)
        self.rbb.registrar_creddef(DID_SBRC, SCHEMA_REP)
        self.rbb.registrar_creddef(DID_SBRC, SCHEMA_CT)
        self.srv = ServidorEvento("SBRC 2026", DID_SBRC, self.prm, self.ac, self.trace, self.rng)
        self.balcao = Balcao(self.srv, self.srv.chave_jwt)
        self.no = NoSessao(self.rng)
        self.pessoas: list[Participante] = []
        self.relogio = 0.0

    def novo(self, nome, grupo=None, g0=None, protagonista=True) -> Participante:
        p = Participante(nome, self.srv, self.snark, self.trace)
        p.nv = 1 if protagonista else 3
        p.credenciar(self.balcao, grupo, g0)
        self.pessoas.append(p)
        return p

    def nova(self, pid, sessao, ordem):
        self.trace.titulo(f"{pid} (sessão {sessao}, trabalho {ordem})")
        self.srv.criar_apresentacao(pid, sessao, ordem)

    def janela(self, sessao, conta_para, leitores, confirmar=()):
        """Abre uma janela de verificação e faz os leitores lerem o QR dentro dela."""
        j = self.srv.abrir_janela(sessao, conta_para, self.relogio, self.no)
        d = j.fim - j.inicio
        for p in leitores:
            p.ler_qr(j, self.relogio + self.rng.uniform(5, d - 5), confirmar_mudanca=p in confirmar)
        return j

    def transicao(self, sessao, fecha, abre, leitores):
        """Troca de apresentador: uma janela conta como encerramento de `fecha`
        e abertura de `abre`; depois, `fecha` é encerrado e `abre` começa."""
        conta = ([(fecha, "encerramento")] if fecha else []) + ([(abre, "abertura")] if abre else [])
        self.janela(sessao, conta, leitores)
        self.relogio += self.prm.janela
        if fecha:
            self.srv.encerrar(fecha)
        if abre:
            self.srv.abrir(abre)

    def palestra(self, pid, duracao=720):
        self.relogio += duracao
        self.srv.perguntas(pid)

    def votar_restantes(self, pid, presentes, ja, opcoes):
        for p in presentes:
            if p not in ja:
                p.avaliar(pid, next(it for it in opcoes if it.autor != p.cid))


def _escore(m: Mundo, p: Participante) -> int:
    return m.srv.contas[p.cid].g


# =========================================================================
# Cenário 1: jornada completa com Ana e Carlos
# =========================================================================

def exemplo_proposta(nivel: int = 1) -> bool:
    m = Mundo(semente=2026, nivel=nivel)
    tr = m.trace
    ok = True

    tr.titulo(f"Credenciamento no SBRC 2026 (decaimento λ={m.prm.lam / 10:.1f}% ao dia)")
    ana = m.novo("Ana", "informado", g0=380)
    carlos = m.novo("Carlos", "cego", g0=410)
    F = [m.novo(f"F{i:02d}", protagonista=False) for i in range(38)]
    tr("Balcão", "38 figurantes credenciados; Γ0 de Ana e Carlos fixados (380 e 410) para a conferência")

    esperado = {"Ana": [436, 442, 463, 469, 393], "Carlos": [416, 429, 429, 429, 359]}
    obtido = {"Ana": [], "Carlos": []}

    def anotar():
        obtido["Ana"].append(_escore(m, ana))
        obtido["Carlos"].append(_escore(m, carlos))

    todos = [ana, carlos] + F[0:38]
    m.nova("T1", "S1", 1)
    m.transicao("S1", None, "T1", todos)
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
    m.votar_restantes("T1", todos, set(F[0:25]) | {carlos}, [n33, q31])
    m.palestra("T1")

    m.nova("T2", "S1", 2)
    tr("F36, F37", "leem o QR da troca (encerram T1) e saem da sessão")
    m.transicao("S1", "T1", "T2", todos)
    anotar()
    pres = [ana, carlos] + F[0:36]
    n_carlos = carlos.publicar("T2", "nota")
    n34, n35 = F[34].publicar("T2", "nota"), F[35].publicar("T2", "nota")
    for p in F[0:6]:
        p.avaliar("T2", n_carlos)
    m.votar_restantes("T2", pres, set(F[0:6]), [n34, n35])
    m.palestra("T2")

    m.nova("T3", "S1", 3)
    tr("Carlos", "lê o QR da troca (encerra T2) e sai da sessão; não lê mais nenhum QR")
    m.transicao("S1", "T2", "T3", pres)
    anotar()
    pres = [ana] + F[0:29]
    n_ana = ana.publicar("T3", "nota")
    n20, n21 = F[20].publicar("T3", "nota"), F[21].publicar("T3", "nota")
    for p in F[0:9]:
        p.avaliar("T3", n_ana)
    m.votar_restantes("T3", pres, set(F[0:9]), [n20, n21])
    m.palestra("T3")

    m.nova("T4", "S1", 4)
    m.transicao("S1", "T3", "T4", pres)
    anotar()
    pres = [ana] + F[0:27]
    n10, n11 = F[10].publicar("T4", "nota"), F[11].publicar("T4", "nota")
    m.votar_restantes("T4", pres, set(), [n10, n11])
    m.palestra("T4")
    tr.titulo("Encerramento da sessão S1")
    m.transicao("S1", "T4", None, pres)
    anotar()

    tr.titulo("Virada de dia")
    m.srv.virar_dia()
    anotar()
    for p in (ana, carlos):
        g, rot = p.ver_tela()
        tr(p.nome, f"tela do PWA: " + (f"escore={g}, rótulo={rot}" if g is not None
                                        else f"rótulo={rot} (cego: sem número)"))

    tr.titulo("Conferência com a tabela da proposta")
    for nome in ("Ana", "Carlos"):
        bate = obtido[nome] == esperado[nome]
        ok &= bate
        tr(nome, "  ".join(f"{c}={v}" for c, v in zip(["T1", "T2", "T3", "T4", "dia 2"], obtido[nome]))
           + ("   ✓ confere" if bate else f"   ✗ esperado {esperado[nome]}"))

    # ------------------------------------------------ Fase 2: encerramento
    tr.titulo("Encerramento do evento: âncora no contrato e credenciais")
    m.srv.encerrar_evento(m.rbb)
    ana.receber_encerramento(n_cifradas=2, federacao=m.fed)
    carlos.receber_encerramento(n_cifradas=1, federacao=m.fed)
    for i, p in enumerate(F):
        p.receber_encerramento(n_cifradas=1 if i < 3 else 0, federacao=m.fed)
    tr("Carlos", f"agora vê o próprio escore: {carlos.ver_tela()[0]}")
    tr("Servidor", f"{m.srv.anoncreds_emitidas} credenciais emitidas; {m.srv.cts_emitidos} textos "
       f"cifrados sob a chave da {m.fed.nome} (Γ cifrado pelo servidor, que já o conhece)")

    # ------------------------------------------------ Fase 3: usos posteriores
    tr.titulo("Exportação: Ana leva a reputação para um aparelho novo")
    pacote = ana.exportar("senha-da-ana")
    tr("Ana", f"exportou um pacote cifrado de {len(pacote)} bytes (segredo, credenciais, "
       f"abertura e {len(ana.cifradas)} textos cifrados)")
    try:
        Participante.importar(pacote, "senha-errada", "Ana (novo)", m.srv, m.snark, m.trace)
    except Rejeitado as e:
        tr("Ana", f"importação com senha errada recusada: {e}")
    ana = Participante.importar(pacote, "senha-da-ana", "Ana", m.srv, m.snark, m.trace)
    tr("Ana", "importou no aparelho novo; os usos abaixo partem dele")

    tr.titulo("Uso 1: predicado AnonCreds para um agente de outra instituição")
    agente = VerificadorAnonCreds("Agente UFBA", m.ac, m.rbb)
    for p in (ana, carlos):
        res = agente.checar(p, 300)
        tr("Agente UFBA", f"{p.nome}: {res}")
        ok &= res.startswith("aceita")

    for p, faixa in ((ana, (350, 400)), (carlos, (400, 500))):
        res = agente.checar_faixa(p, *faixa)
        tr("Agente UFBA", f"{p.nome}: prova de intervalo [{faixa[0]}, {faixa[1]}) → {res}")
    ok &= agente.checar_faixa(ana, 350, 400).startswith("aceita")
    ok &= agente.checar_faixa(carlos, 400, 500).startswith("fora")

    tr.titulo("Uso 2: prova Groth16 verificada por contrato de outro evento")
    inscricao = ContratoOutroEvento(m.rbb, "SBRC 2026", tau=350)
    raiz = m.rbb.raizes["SBRC 2026"].raiz
    for p in (ana, carlos):
        d = inscricao.novo_desafio()
        prova = p.prova_predicado(raiz, 350, d)
        inscricao.inscrever(prova, d)
        tr("Contrato SBSeg", f"{p.nome}: prova aceita (Γ ≥ 350 no SBRC 2026, sem revelar a folha)")

    tr.titulo("Uso 3: reputação cifrada importada pelo SBSeg 2027 (votos ponderados)")
    sbseg = EventoFederado("SBSeg 2027", m.fed, m.ac, m.rbb, m.trace)
    importadores = {"Ana": ana, "Carlos": carlos, "F00": F[0], "F01": F[1], "F02": F[2]}
    pseud = {}
    for nome, p in importadores.items():
        ap, ct = p.apresentar_cifrada(m.ac, aleatorio())
        pseud[nome] = f"sbseg-{nome.lower()}"
        sbseg.importar(ap, ct, pseud[nome])
    votantes_x = [pseud[n] for n in ("Ana", "Carlos", "F00", "F01")]
    votantes_y = [pseud["Ana"]]
    partes = [m.fed.parte(x) for x in ("SBSeg", "SBRC", "CSBC")]
    placar_x = sbseg.decifrar_placar(votantes_x, partes)
    esperado_x = sum(_escore(m, importadores[n]) for n in ("Ana", "Carlos", "F00", "F01"))
    tr("SBSeg 2027", f"item X: placar ponderado decifrado por 3 de 5 membros = {placar_x}"
       f" ({'✓ igual à soma das reputações' if placar_x == esperado_x else '✗'})")
    ok &= placar_x == esperado_x
    try:
        sbseg.decifrar_placar(votantes_y, partes)
    except Rejeitado as e:
        tr("SBSeg 2027", f"item Y: {e}")

    tr.titulo("Ana usa o segundo texto cifrado no WRNP 2027")
    wrnp = EventoFederado("WRNP 2027", m.fed, m.ac, m.rbb, m.trace)
    ap, ct = ana.apresentar_cifrada(m.ac, aleatorio())
    wrnp.importar(ap, ct, "wrnp-ana")
    diferente = ct.hash() not in sbseg.hashes_vistos
    tr("Ana", f"hash usado no WRNP difere do usado no SBSeg: {'✓' if diferente else '✗'}"
       " (os dois eventos não conseguem ligá-la pelo hash)")
    ok &= diferente

    _resumo(m)
    return ok


# =========================================================================
# Cenário 2: ataques e casos-limite
# =========================================================================

def ataques(nivel: int = 1) -> bool:
    m = Mundo(semente=7, nivel=nivel)
    tr, srv = m.trace, m.srv
    resultados = []

    def tentar(descricao, func, espera):
        try:
            func()
            obtido = "aceito"
        except (Rejeitado, Violacao, Revertido) as e:
            obtido = str(e)
        ok = espera in obtido
        resultados.append((descricao, ok))
        tr("Ataque", f"{'✓' if ok else '✗'} {descricao}: {obtido}")

    def checar(descricao, condicao, detalhe):
        resultados.append((descricao, condicao))
        tr("Ataque", f"{'✓' if condicao else '✗'} {descricao}: {detalhe}")

    tr.titulo("Preparação")
    ana = m.novo("Ana", "informado", g0=380)
    bia = m.novo("Bia", "informado", g0=320)
    carlos = m.novo("Carlos", "cego", g0=410)
    dani = m.novo("Dani", "informado", g0=350)
    edu = m.novo("Edu", "cego", g0=330)
    fabi = m.novo("Fabi", "informado", g0=340)

    tr.titulo("Credenciamento")
    def reusar_jwt():
        d = srv.desafio_credenciamento()
        srv.credenciar(ana.jwt, ana.agente.did, d, ana.agente.assinar(d), H(aleatorio()))
    tentar("reutilizar o JWT de inscrição", reusar_jwt, "Sybil")

    def jwt_roubado():
        from .atores import AgenteACAPy
        ladrao = AgenteACAPy()
        d = srv.desafio_credenciamento()
        srv.credenciar(m.balcao.emitir_jwt(ana.agente.did), ladrao.did, d, ladrao.assinar(d), H(aleatorio()))
    tentar("usar o JWT emitido para o agente de outra pessoa", jwt_roubado, "outro agente")

    def jwt_sem_posse():
        jwt = m.balcao.emitir_jwt(ana.agente.did)
        d = srv.desafio_credenciamento()
        srv.credenciar(jwt, ana.agente.did, d, b"assinatura-falsa", H(aleatorio()))
    tentar("apresentar o JWT de Ana sem a chave do agente dela", jwt_sem_posse, "posse da chave")

    def jwt_forjado():
        from .atores import AgenteACAPy, Balcao
        a = AgenteACAPy()
        jwt = Balcao(srv, b"chave-errada").emitir_jwt(a.did)
        d = srv.desafio_credenciamento()
        srv.credenciar(jwt, a.did, d, a.assinar(d), H(aleatorio()))
    tentar("forjar um JWT sem a chave do sistema de inscrição", jwt_forjado, "assinatura do JWT")

    def jwt_expirado():
        from .atores import AgenteACAPy
        a = AgenteACAPy()
        jwt = m.balcao.emitir_jwt(a.did, validade=10, agora=0)
        srv.agora = 100
        try:
            d = srv.desafio_credenciamento()
            srv.credenciar(jwt, a.did, d, a.assinar(d), H(aleatorio()))
        finally:
            srv.agora = 0
    tentar("usar um JWT expirado", jwt_expirado, "expirado")
    gil = m.novo("Gil", "informado", g0=360)
    zeca = m.novo("Zeca", "informado", g0=300)
    tr.titulo("Duas sessões paralelas: S1 (trabalho P1) e S2 (trabalho Q1)")
    srv.criar_apresentacao("P1", "S1", 1)
    srv.criar_apresentacao("Q1", "S2", 1)
    t0 = m.relogio
    w0_s1 = m.janela("S1", [("P1", "abertura")], [ana, bia, carlos, dani, edu, gil])
    w0_s2 = m.janela("S2", [("Q1", "abertura")], [zeca])
    rot0 = w0_s1.rotacoes[0]
    tentar("usar foto de QR vencido", lambda: ana.ler_qr(w0_s1, rot0.fim + 30, nonce=rot0.b), "QR vencido")
    fabi.ler_qr(w0_s1, t0 + 10)
    fabi.ler_qr(w0_s1, t0 + 100)
    tr("Fabi", "leu dois nonces da mesma janela de abertura e saiu antes do encerramento")
    t_gil = srv.contas[gil.cid].ultima_leitura[1]
    tentar("ler, sem confirmar, o QR da outra sala enviado por um amigo",
           lambda: gil.ler_qr(w0_s2, t_gil + 5), "precisa ser confirmada")
    tentar("confirmar a mudança de sala segundos depois de ler na sala atual",
           lambda: gil.ler_qr(w0_s2, t_gil + 10, confirmar_mudanca=True), "deslocamento impossível")
    m.relogio += m.prm.janela
    srv.abrir("P1")
    srv.abrir("Q1")

    n_ana = ana.publicar("P1", "nota")
    n_bia = bia.publicar("P1", "nota")
    zeca.publicar("Q1", "pergunta")
    tentar("votar sem ter lido o QR desta sala", lambda: zeca.avaliar("P1", n_ana), "sem leitura")
    tentar("votar no próprio item", lambda: ana.avaliar("P1", n_ana), "próprio item")
    dani.avaliar("P1", n_ana)
    tentar("votar duas vezes no mesmo item", lambda: dani.avaliar("P1", n_ana), "voto duplo")
    edu.avaliar("P1", n_ana)
    tr("Edu", "votou na nota de Ana e saiu no meio da palestra (não lerá o QR de encerramento)")
    for p in (ana, carlos, dani, fabi):
        p.avaliar("P1", n_bia, "sinalizar")
    tela = carlos.ver_tela()
    checar("cego tenta ver o próprio escore", tela[0] is None, f"o servidor devolve só o rótulo ({tela[1]})")
    m.relogio += 720
    srv.perguntas("P1")
    srv.perguntas("Q1")

    tr.titulo("Troca de apresentador nas duas salas")
    t1 = m.relogio
    w1_s1 = srv.abrir_janela("S1", [("P1", "encerramento")], t1, m.no)
    w1_s2 = srv.abrir_janela("S2", [("Q1", "encerramento")], t1, m.no)
    for p in (ana, bia, carlos, dani):
        p.ler_qr(w1_s1, t1 + m.rng.uniform(5, 60))
    gil.ler_qr(w1_s1, t1 + 10)
    zeca.ler_qr(w1_s2, t1 + 10)
    gil.ler_qr(w1_s2, t1 + 110, confirmar_mudanca=True)
    tr("Gil", "leu o encerramento de P1 e, 100 s depois, o QR de S2 enviado por um amigo (mudança confirmada)")
    tentar("votar na sala anterior depois de mudar de sala",
           lambda: gil.avaliar("P1", n_ana), "mudou de sala")
    m.relogio += m.prm.janela
    srv.encerrar("P1")
    srv.encerrar("Q1")

    p1, q1 = srv.apresentacoes["P1"].presentes(), srv.apresentacoes["Q1"].presentes()
    checar("QR do amigo não dá presença em duas salas", gil.cid in p1 and gil.cid not in q1,
           f"Gil presente em P1: {gil.cid in p1}; em Q1: {gil.cid in q1}")
    checar("duas leituras na mesma janela não contam presença", fabi.cid not in p1,
           f"Fabi presente em P1: {fabi.cid in p1}; Γ {srv.contas[fabi.cid].g}")
    hist_edu = srv.contas[edu.cid].historico[-1]
    checar("sair no meio não conta presença", edu.cid not in p1 and hist_edu[1] == hist_edu[2],
           f"Edu presente em P1: {edu.cid in p1}; Γ inalterado ({hist_edu[2]})")
    g_ana = srv.contas[ana.cid].g
    checar("voto de quem saiu no meio é descartado", g_ana == 380 + 3 + 3 + 50 * 1 // 5,
           f"nota de Ana conta 1 voto válido de 5 presentes: Γ 380 → {g_ana}")
    tr("Bia", f"nota sinalizada por 3 presentes (a sinalização de Fabi não conta): "
       f"Γ {srv.contas[bia.cid].historico[-1][1]} → {srv.contas[bia.cid].g}")

    tr.titulo("No contrato de reputação (rede local no piloto, RBB no SBRC)")
    tentar("evento não autorizado publica uma raiz",
           lambda: m.rbb.publicar_raiz("did:sov:evento-falso", "SBRC 2026", 1, 1, 1), "não autorizado")
    tentar("emissor registra a si próprio sem a governança",
           lambda: m.rbb.registrar_emissor("did:sov:evento-falso", "did:sov:evento-falso"), "governança")
    srv.encerrar_evento(m.rbb)
    for p in m.pessoas:
        p.receber_encerramento(n_cifradas=2 if p is ana else 0, federacao=m.fed)
    tentar("sobrescrever a raiz já publicada",
           lambda: m.rbb.publicar_raiz(DID_SBRC, "SBRC 2026", 123, 1, 1), "imutável")

    tr.titulo("Depois do evento")
    raiz = m.rbb.raizes["SBRC 2026"].raiz

    def credencial_adulterada():
        from dataclasses import replace
        attrs = dict(bia.credencial.atributos)
        attrs["reputacao"] = 900
        falsa = replace(bia.credencial, atributos=tuple(sorted(attrs.items())))
        m.ac.apresentar(falsa, [], [("reputacao", ">=", 300)], 1)
    tentar("alterar o valor da reputação na credencial", credencial_adulterada, "adulterada")
    tentar("apresentar predicado AnonCreds falso (Γ < 300)",
           lambda: bia.apresentar_predicado(m.ac, 300, 1), "predicado falso")
    tentar("gerar prova Groth16 com Γ < τ", lambda: bia.prova_predicado(raiz, 300, 1), "Γ < τ")
    tentar("usar a abertura vazada de outra pessoa (sem o sid dela)",
           lambda: bia.prova_predicado(raiz, 300, 1, abertura=ana.abertura), "não pertence à raiz")

    inscricao = ContratoOutroEvento(m.rbb, "SBRC 2026", tau=300)
    d1 = inscricao.novo_desafio()
    prova = ana.prova_predicado(raiz, 300, d1)
    inscricao.inscrever(prova, d1)
    tentar("reaproveitar a prova de Ana com outro desafio",
           lambda: inscricao.inscrever(prova, inscricao.novo_desafio()), "rejeitada")

    sbseg = EventoFederado("SBSeg 2027", m.fed, m.ac, m.rbb, m.trace)
    ap, ct = ana.apresentar_cifrada(m.ac, aleatorio())
    tentar("trocar o texto cifrado por outro com valor maior",
           lambda: sbseg.importar(ap, m.fed.cifrar(1000), "x"), "não confere")
    sbseg.importar(ap, ct, "sbseg-ana")
    tentar("importar o mesmo texto cifrado duas vezes",
           lambda: sbseg.importar(ap, ct, "sbseg-ana-2"), "já importado")
    tentar("decifrar a reputação individual com 2 de 5 membros",
           lambda: m.fed.decifrar(ct, [m.fed.parte("SBSeg"), m.fed.parte("SBRC")]), "exige 3 partes")
    tentar("decifrar um placar com um único votante",
           lambda: sbseg.decifrar_placar(["sbseg-ana"], [m.fed.parte(x) for x in MEMBROS[:3]]),
           "abaixo do mínimo")
    tentar("pedir texto cifrado sem ter optado no encerramento",
           lambda: bia.apresentar_cifrada(m.ac, 1), "sem textos cifrados")

    tr.titulo("Resumo dos ataques")
    for desc, ok in resultados:
        tr("✓" if ok else "✗", desc)
    return all(ok for _, ok in resultados)


# =========================================================================
# Cenário 3: evento aleatório (métricas do piloto)
# =========================================================================

PERFIS = {
    "engajado": dict(p_nota=0.5, p_perg=0.4, sai=False, troll=False),
    "passivo": dict(p_nota=0.05, p_perg=0.05, sai=False, troll=False),
    "desistente": dict(p_nota=0.3, p_perg=0.2, sai=True, troll=False),
    "troll": dict(p_nota=0.5, p_perg=0.3, sai=False, troll=True),
}


def aleatorio_evento(participantes=40, dias=2, sessoes_por_dia=2, trabalhos=4,
                     semente=42, nivel=0) -> bool:
    prm = Parametros.calibrar(P_dia=sessoes_por_dia * trabalhos)
    m = Mundo(prm, semente=semente, nivel=-1 if nivel < 3 else nivel)
    rng, srv = m.rng, m.srv
    perfis = rng.choices(list(PERFIS), weights=[5, 3, 2, 1], k=participantes)
    pessoas = [m.novo(f"P{i:02d}", protagonista=False) for i in range(participantes)]
    perfil = dict(zip(pessoas, perfis))
    qualidade, metricas, retencao = {}, [], defaultdict(list)

    for dia in range(1, dias + 1):
        for s in range(1, sessoes_por_dia + 1):
            sessao = f"D{dia}S{s}"
            saida = {p: (rng.randint(2, trabalhos) if PERFIS[perfil[p]]["sai"] else trabalhos + 1)
                     for p in pessoas}
            entrou = [p for p in pessoas if rng.random() < 0.85]
            for k in range(0, trabalhos + 1):
                fecha = f"{sessao}T{k}" if k >= 1 else None
                abre = f"{sessao}T{k + 1}" if k < trabalhos else None
                if abre:
                    srv.criar_apresentacao(abre, sessao, k + 1)
                leitores = [p for p in entrou if k == 0 or k < saida[p]]
                m.transicao(sessao, fecha, abre, leitores)
                if fecha:
                    a = srv.apresentacoes[fecha]
                    pres_ = a.presentes()
                    metricas.append((fecha, a.beta(), len(pres_),
                                     sum(i.tipo == "pergunta" for i in a.itens),
                                     sum(i.tipo == "nota" for i in a.itens),
                                     sum(srv._validos(i, pres_)[0] for i in a.itens),
                                     sum(srv._sinalizado(i, pres_) for i in a.itens)))
                    if entrou:
                        retencao[k].append(len(pres_) / len(entrou))
                if not abre:
                    break
                pid = abre
                pres = [p for p in entrou if k + 1 < saida[p]]
                itens = []
                for p in pres:
                    cfg = PERFIS[perfil[p]]
                    for tipo, prob in (("nota", cfg["p_nota"]), ("pergunta", cfg["p_perg"])):
                        if rng.random() < prob:
                            it = p.publicar(pid, tipo)
                            qualidade[it.id] = 0.0 if cfg["troll"] else rng.random()
                            itens.append(it)
                for p in pres:
                    cand = [it for it in itens if it.autor != p.cid]
                    if not cand or rng.random() < 0.15:
                        continue
                    for it in rng.sample(cand, min(len(cand), rng.randint(1, 3))):
                        if qualidade[it.id] == 0.0:
                            p.avaliar(pid, it, "sinalizar" if rng.random() < 0.8 else "voto")
                        elif rng.random() < qualidade[it.id]:
                            p.avaliar(pid, it)
                m.palestra(pid)
        if dia < dias:
            srv.virar_dia()

    srv.encerrar_evento(m.rbb)
    for p in pessoas:
        p.receber_encerramento(n_cifradas=1 if rng.random() < 0.5 else 0, federacao=m.fed)
    raiz = m.rbb.raizes["SBRC 2026"].raiz
    provas_ok = 0
    for p in pessoas:
        if p.abertura[0] >= prm.tau:
            p.prova_predicado(raiz, prm.tau, 1)
            provas_ok += 1

    tr = m.trace
    tr.nivel = max(tr.nivel, 1)
    tr.titulo(f"Evento aleatório: {participantes} participantes, {dias} dias, {sessoes_por_dia} "
              f"sessões/dia, {trabalhos} trabalhos/sessão, λ={prm.lam / 10:.1f}% ao dia")
    tr("Métrica", f"{'apresentação':<10} {'β':>3} {'pres.':>5} {'perg.':>5} {'notas':>5} "
       f"{'votos':>5} {'sinaliz.':>8}")
    for x in metricas:
        tr("", f"{x[0]:<10} {x[1]:>3} {x[2]:>5} {x[3]:>5} {x[4]:>5} {x[5]:>5} {x[6]:>8}")
    tr("Retenção", "  ".join(f"T{k}={statistics.mean(v):.0%}" for k, v in sorted(retencao.items())))
    tr.titulo("Escore final por perfil e grupo")
    tab = defaultdict(list)
    for p in pessoas:
        tab[(perfil[p], p.grupo)].append(_escore(m, p))
    for (pf, g), v in sorted(tab.items()):
        tr(pf, f"{g:<10} n={len(v):>2}  Γ médio={statistics.mean(v):6.1f}  "
           f"reputação boa: {sum(x >= prm.tau for x in v)}/{len(v)}")
    tr("Encerramento", f"{provas_ok} provas de predicado geradas sobre a raiz publicada")
    _resumo(m)
    return True


def _resumo(m: Mundo):
    tr = m.trace
    tr.titulo("Custos (emulados)")
    tr("Presença", f"{len(m.srv.janelas)} janelas de verificação; {m.srv.mudancas_de_sala} mudanças de sala; "
       f"leituras recusadas: {dict(m.srv.leituras_recusadas) or 'nenhuma'}")
    tr("Contrato", f"{m.rbb.transacoes} transações; {m.rbb.verificacoes} verificações de predicado")
    for nome, n in sorted(m.snark.provas.items()):
        tr("Groth16", f"{nome}: {n} provas")
    tr("AnonCreds", f"{m.srv.anoncreds_emitidas} credenciais emitidas; {m.ac.apresentacoes} apresentações")
    tr("FHE", f"{m.srv.cts_emitidos} textos cifrados (~{TAMANHO_CT // 1024} KiB cada); "
       f"{m.fed.decifracoes} decifrações em limiar")
