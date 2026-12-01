"""Modo rápido: uma repetição do SBRC 2026 com agentes por regras, sobre o código real do servidor.

Os agentes não reimplementam a regra nem a presença: cada ação chama as funções de
``shadownotes.evento.servico`` (abrir_troca, registrar_leitura, publicar, avaliar,
projetar_perguntas, tick → encerrar_apresentacao, virar_dia) com relógio injetado e
banco SQLite em memória. A aleatoriedade vem de uma única semente por repetição.
"""
from __future__ import annotations

import dataclasses
import heapq
import math
import random
import time as _time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select

from shadownotes.evento import db as m
from shadownotes.evento import servico as sv
from shadownotes.evento.config import ConfigEvento
from shadownotes.evento.db import criar_banco
from shadownotes.evento.estado import Estado

from . import programa
from .personas import MALICIOSAS, Agente, populacao


@dataclass
class Cenario:
    nome: str = "base"
    n: int = 200                      # participantes (sem contar as sentinelas)
    conluio: int = 6                  # agentes em conluio (fixos)
    sentinelas: int = 2
    decaimento: str = "trabalho"      # "trabalho" | "dia"
    p_dia: int = 12                   # só para decaimento por dia
    tau: int = 300
    quorum_min: int = 3
    delta: int = 50
    b_top: int = 30
    efeito_informado: float = 1.0     # hipotético: multiplica nota/pergunta/avaliação do grupo informado
    beta_escolha: float = 3.0         # força da afinidade na escolha de sala (softmax)
    fator_fora_plenaria: float = 0.6  # bloco com uma única sessão (Best Papers) atrai mais gente
    proporcoes: dict | None = None
    ajustes: dict | None = None       # {persona: {parâmetro: média}}


class Relogio:
    def __init__(self, t: float):
        self.t = t

    def __call__(self):
        return self.t


@dataclass(order=True)
class _Ev:
    t: float
    seq: int
    fn: object = field(compare=False)
    rotulo: str = field(compare=False, default="")


class Simulacao:
    def __init__(self, cen: Cenario, semente: int):
        self.cen, self.semente = cen, semente
        self.rng = random.Random(semente)
        self.blocos = programa.carregar()
        self.temas = programa.temas(self.blocos)
        self.relogio = Relogio(self.blocos[0].inicio - 3600)
        cfg = ConfigEvento(banco="sqlite:///:memory:", fhe_url="", decaimento=cen.decaimento, p_dia=cen.p_dia,
                           tau=cen.tau)
        self.st = Estado(cfg=cfg, sessoes=criar_banco(cfg.banco), aries=None, cadeia=None, fhe=None, zk=None,
                         relogio=self.relogio)
        self.st.prm = dataclasses.replace(self.st.prm, quorum_min=cen.quorum_min, delta=cen.delta, b_top=cen.b_top)
        self.prm = self.st.prm
        self.cont = Counter()
        self.itens = defaultdict(list)      # pid -> [(item_id, autor_idx, qualidade, t)]
        self.fila: list[_Ev] = []
        self.seq = 0
        self.agentes: list[Agente] = []
        self.por_cid: dict[str, Agente] = {}

    # ------------------------------------------------------------ infraestrutura
    def agendar(self, t: float, fn, rotulo=""):
        self.seq += 1
        heapq.heappush(self.fila, _Ev(t, self.seq, fn, rotulo))

    def acao(self, tipo: str, fn) -> bool:
        try:
            with self.st.tx() as s:
                fn(s)
            self.cont[f"{tipo}:ok"] += 1
            return True
        except sv.Recusado as e:
            self.cont[f"{tipo}:{e.codigo}"] += 1
            return False

    def rodar_fila(self):
        while self.fila:
            ev = heapq.heappop(self.fila)
            self.relogio.t = max(self.relogio.t, ev.t)
            ev.fn()

    # ------------------------------------------------------------ preparação
    def preparar(self):
        c = self.cen
        self.agentes = populacao(self.rng, c.n, self.temas, conluio=c.conluio, sentinelas=c.sentinelas,
                                 proporcoes=c.proporcoes, ajustes=c.ajustes)
        dias = sorted({b.dia for b in self.blocos}, key=lambda d: datetime.strptime(d, "%d/%m"))
        self.dia_idx = {d: i + 1 for i, d in enumerate(dias)}
        t = self.relogio.t
        with self.st.tx() as s:
            sv.set_cfg(s, "fase", "andamento")
            for b in self.blocos:
                for ses in b.sessoes:
                    sv.criar_sessao(s, ses.id, ses.tema, ses.sala, self.dia_idx[b.dia], ses.trabalhos, bloco=b.chave)
            for a in self.agentes:
                a.g0 = self.rng.randint(self.prm.g0_min, self.prm.g0_max)
                conta = sv.criar_conta(s, self.prm, f"did:key:zsim{a.idx}", str(a.idx + 1), None, t, g0=a.g0)
                a.cid, a.grupo = conta.cid, conta.grupo
                self.por_cid[a.cid] = a
        if c.efeito_informado != 1.0:
            for a in self.agentes:
                if a.grupo == "informado":
                    for k in ("nota", "perg", "aval"):
                        a.p[k] = min(1.0, a.p[k] * c.efeito_informado)

    # ------------------------------------------------------------ escolha de sala
    def escolher(self, a: Agente, b: programa.Bloco, sala_alvo, sala_grupo):
        if a.persona == "cacador":
            return None
        if a.persona == "conluio":
            return sala_alvo or sala_grupo
        fora = a.p["fora"] * (self.cen.fator_fora_plenaria if len(b.sessoes) == 1 else 1.0)
        if a.persona != "sentinela" and self.rng.random() < fora:
            return None
        pesos = [math.exp(self.cen.beta_escolha * a.afinidade.get(s.tema, 1.0) / len(self.temas) * 4)
                 for s in b.sessoes]
        return self.rng.choices(b.sessoes, weights=pesos)[0]

    # ------------------------------------------------------------ um bloco da programação
    def janelas(self, ses: programa.SessaoProg) -> list[float]:
        n = len(ses.trabalhos)
        L = (ses.fim - ses.inicio) / n
        w = [ses.inicio + k * L for k in range(n)]
        w.append(ses.fim - self.prm.janela - 10)
        return w

    def bloco(self, b: programa.Bloco):
        J = {ses.id: self.janelas(ses) for ses in b.sessoes}
        for ses in b.sessoes:
            self._coordenador(ses, J[ses.id])
        alvo = next((a for a in self.agentes if a.alvo), None)
        escolhas = {}
        if alvo:
            escolhas[alvo.idx] = self.escolher(alvo, b, None, None)
        sala_grupo = self.rng.choice(b.sessoes)
        for a in self.agentes:
            if a.idx not in escolhas:
                escolhas[a.idx] = self.escolher(a, b, escolhas.get(alvo.idx) if alvo else None, sala_grupo)
        for a in self.agentes:
            ses = escolhas[a.idx]
            if a.persona == "cacador":
                self._cacador(a, b, J)
            elif ses is not None:
                self._itinerario(a, b, ses, J)

    def _coordenador(self, ses, W):
        n = len(ses.trabalhos)
        pid = lambda k: f"{ses.id}T{k}"  # noqa: E731
        tol = self.prm.tolerancia_qr
        self.agendar(W[0], lambda: self.acao("coord", lambda s: sv.abrir_troca(s, self.prm, ses.id, None, pid(1),
                                                                                  W[0])))
        for k in range(1, n + 1):
            fecha, abre = pid(k), (pid(k + 1) if k < n else None)
            self.agendar(W[k] - 60, lambda f=fecha, t=W[k] - 60: self.acao(
                "coord", lambda s: sv.projetar_perguntas(s, self.prm, f, t)))
            self.agendar(W[k], lambda f=fecha, ab=abre, t=W[k]: self.acao(
                "coord", lambda s: sv.abrir_troca(s, self.prm, ses.id, f, ab, t)))
            self.agendar(W[k] + self.prm.janela + tol + 1, lambda t=W[k] + self.prm.janela + tol + 1: self.acao(
                "tick", lambda s: sv.tick(s, self.prm, t)))

    def _ler(self, a: Agente, ses_id: str, t: float, confirmar=False, rotulo="ler"):
        def fn(s):
            q = sv.qr_atual(s, ses_id, t)
            if q is None:
                raise sv.Recusado("sem_janela", "janela fechada")
            sv.registrar_leitura(s, self.prm, s.get(m.Conta, a.cid), t, nonce=q["nonce"],
                                 confirmar_mudanca=confirmar)
        self.agendar(t, lambda: self.acao(rotulo, fn))

    def _itinerario(self, a: Agente, b, ses, J):
        """Segmentos (sessão, primeira janela, última janela, saída no meio do trabalho seguinte)."""
        rng, W = self.rng, J[ses.id]
        n = len(ses.trabalhos)
        segs = []
        if a.persona == "rotativo" and len(b.sessoes) > 1 and n >= 2 and rng.random() < a.p["trocar"]:
            j = rng.randint(1, n - 1)
            outra = rng.choice([x for x in b.sessoes if x.id != ses.id])
            W2 = J[outra.id]
            k2 = next((k for k, w in enumerate(W2) if w >= W[j] - 1), len(W2) - 1)
            segs = [(ses, 0, j, None, False), (outra, k2, len(W2) - 1, None, True)]
        elif rng.random() < a.p["sair"]:
            j = rng.randint(1, n)                     # sai durante o trabalho j
            segs = [(ses, 0, j - 1, j, False)]
        else:
            segs = [(ses, 0, n, None, False)]

        for i, (sx, k0, k1, sai_em, troca) in enumerate(segs):
            Wx = J[sx.id]
            for k in range(k0, k1 + 1):
                if a.persona != "sentinela" and rng.random() >= a.p["ler"]:
                    continue
                if troca and k == k0:
                    off = rng.uniform(80, 115)       # chega à outra sala no fim da janela
                elif i == 0 and len(segs) > 1 and k == k1:
                    off = rng.uniform(3, 40)         # lê a janela e sai logo
                else:
                    off = rng.uniform(3, 110)
                self._ler(a, sx.id, Wx[k] + off, confirmar=troca)
            # trabalhos assistidos: inteiros (entre duas janelas lidas) e o parcial em que saiu
            assistidos = [(j, None) for j in range(k0 + 1, k1 + 1)]
            if sai_em:
                assistidos.append((sai_em, "sai"))
            for j, modo in assistidos:
                a0 = Wx[j - 1] + self.prm.janela
                fim = Wx[j] - 90
                dur = fim - a0
                limite = a0 + rng.uniform(0.2, 0.9) * dur if modo == "sai" else fim
                self._participar(a, f"{sx.id}T{j}", a0, dur, limite)

    def _participar(self, a: Agente, pid: str, a0: float, dur: float, limite: float):
        rng = self.rng
        for tipo, chave in (("nota", "nota"), ("pergunta", "perg")):
            if rng.random() < a.p[chave]:
                t = a0 + rng.uniform(0, 0.6) * dur
                if t < limite:
                    q = rng.betavariate(a.p["q_a"], a.p["q_b"])
                    self.agendar(t, lambda tp=tipo, t=t, q=q: self._publicar(a, pid, tp, t, q))
        t = a0 + rng.uniform(0.6, 1.0) * dur
        if t < limite:
            self.agendar(t, lambda t=t: self._votar(a, pid, t))

    def _publicar(self, a, pid, tipo, t, q):
        def fn(s):
            it = sv.publicar(s, self.prm, "sim", s.get(m.Conta, a.cid), pid, tipo, f"{tipo} {a.idx}", t)
            self.itens[pid].append((it.id, a.idx, q, t))
        self.acao("publicar", fn)

    def _votar(self, a: Agente, pid: str, t: float):
        rng = self.rng
        visiveis = [x for x in self.itens[pid] if x[3] < t and x[1] != a.idx]
        decisoes = []
        if a.persona == "sentinela":
            decisoes = [(visiveis[0][0], "voto")] if visiveis else []
        else:
            for item_id, autor, q, _ in visiveis:
                dono = self.agentes[autor]
                if a.persona == "conluio" and dono.persona == "conluio":
                    decisoes.append((item_id, "voto"))
                elif a.persona == "conluio" and dono.alvo:
                    decisoes.append((item_id, "sinalizar"))
                elif a.persona == "troll":
                    if q > 0.5 and rng.random() < 0.3:
                        decisoes.append((item_id, "sinalizar"))
                    elif rng.random() < 0.2:
                        decisoes.append((item_id, "voto"))
                elif rng.random() < a.p["aval"]:
                    if rng.random() < q:
                        decisoes.append((item_id, "voto"))
                    elif q < 0.3 and rng.random() < a.p["sinal"]:
                        decisoes.append((item_id, "sinalizar"))
        for item_id, sinal in decisoes:
            self.acao(f"avaliar_{sinal}", lambda s, i=item_id, sg=sinal: sv.avaliar(s, s.get(m.Conta, a.cid), i, sg, t))

    def _cacador(self, a: Agente, b, J):
        """Fora de qualquer sala, recebe em tempo real o nonce de uma sala (limitação conhecida)
        e tenta também uma segunda sala com o QR repassado."""
        rng = self.rng
        ses = rng.choice(b.sessoes)
        W = J[ses.id]
        for k in range(len(W)):
            if rng.random() < a.p["ler"]:
                t = W[k] + rng.uniform(5, 100)
                self._ler(a, ses.id, t, rotulo="ler_cacador")
                outras = [x for x in b.sessoes if x.id != ses.id]
                if outras and rng.random() < 0.5:
                    o = rng.choice(outras)
                    if any(abs(w - W[k]) < 200 for w in J[o.id]):
                        self._ler(a, o.id, t + 3, rotulo="cacador_2a_sala")
                        self._ler(a, o.id, t + 5, confirmar=True, rotulo="cacador_2a_sala_conf")

    # ------------------------------------------------------------ execução
    def executar(self) -> dict:
        t0 = _time.perf_counter()
        self.preparar()
        dia_ant = None
        for b in self.blocos:
            if dia_ant and b.dia != dia_ant:
                inicio_dia = datetime.strptime(f"{b.dia}/{programa.ANO} 07:00", "%d/%m/%Y %H:%M").timestamp()
                self.agendar(inicio_dia, lambda t=inicio_dia: self.acao(
                    "virar_dia", lambda s: sv.virar_dia(s, self.prm, t)))
            dia_ant = b.dia
            self.bloco(b)
            self.rodar_fila()
        fim = self.blocos[-1].fim + 3600
        self.relogio.t = fim
        self.acao("tick", lambda s: sv.tick(s, self.prm, fim))
        res = self.metricas()
        res["segundos"] = round(_time.perf_counter() - t0, 2)
        return res

    # ------------------------------------------------------------ métricas
    def metricas(self) -> dict:
        prm, ag = self.prm, self.agentes
        with self.st.tx() as s:
            g = {c.cid: c.g for c in s.scalars(select(m.Conta))}
            hist = list(s.scalars(select(m.Historico).order_by(m.Historico.id)))
            aps = list(s.scalars(select(m.Apresentacao)))
            presentes = {a.id: sv.presentes(s, a.id) for a in aps}
            recusas = Counter(r.motivo for r in s.scalars(select(m.Recusa)))
        fim_dia = {}
        for b in self.blocos:
            fim_dia[self.dia_idx[b.dia]] = max(fim_dia.get(self.dia_idx[b.dia], 0), b.fim + 1800)
        r: dict = {"semente": self.semente, "cenario": self.cen.nome, "lam": prm.lam, "decaimento": prm.decaimento}

        # Γ por persona e ao fim de cada dia
        traj = defaultdict(dict)  # cid -> dia -> g
        for h in hist:
            for d, tf in fim_dia.items():
                if h.em <= tf:
                    traj[h.cid][d] = h.g_depois
        for per in sorted({a.persona for a in ag}):
            grupo = [a for a in ag if a.persona == per]
            r[f"n_{per}"] = len(grupo)
            r[f"g0_{per}"] = sum(a.g0 for a in grupo) / len(grupo)
            r[f"gf_{per}"] = sum(g[a.cid] for a in grupo) / len(grupo)
            r[f"boa_{per}"] = sum(g[a.cid] >= prm.tau for a in grupo) / len(grupo)
            r[f"delta_{per}"] = r[f"gf_{per}"] - r[f"g0_{per}"]
            for d in fim_dia:
                r[f"g_dia{d}_{per}"] = sum(traj[a.cid].get(d, a.g0) for a in grupo) / len(grupo)

        # separação boa/ruim (AUC de Γ final: honestos acima dos maliciosos)
        hon = [g[a.cid] for a in ag if a.persona not in MALICIOSAS | {"sentinela"}]
        for nome, mal in (("troll", {"troll"}), ("maliciosos", {"troll", "conluio"})):
            ruins = [g[a.cid] for a in ag if a.persona in mal]
            r[f"auc_{nome}"] = _auc(hon, ruins)
        trolls = [a for a in ag if a.persona == "troll"]
        r["troll_abaixo_tau"] = (sum(g[a.cid] < prm.tau for a in trolls) / len(trolls)) if trolls else None
        dias_queda = []
        for a in trolls:
            d = next((d for d in sorted(fim_dia) if traj[a.cid].get(d, a.g0) < prm.tau), None)
            if d:
                dias_queda.append(d)
        r["troll_dia_queda_medio"] = (sum(dias_queda) / len(dias_queda)) if dias_queda else None
        r["honestos_abaixo_tau"] = sum(x < prm.tau for x in hon) / len(hon)

        # sinalizações: itens sinalizados por persona do autor (falsos positivos entre honestos)
        flag_por = Counter()
        for h in hist:
            itens = (h.detalhes or {}).get("itens") or []
            nflag = sum(i.get("flag", 0) for i in itens)
            if nflag:
                flag_por[self.por_cid[h.cid].persona] += nflag
        for per in ("assiduo", "passivo", "rotativo", "sai_meio", "troll", "conluio"):
            r[f"itens_sinalizados_{per}"] = flag_por.get(per, 0)
        alvo = next((a for a in ag if a.alvo), None)
        if alvo:
            r["alvo_gf"] = g[alvo.cid]
            r["alvo_delta"] = g[alvo.cid] - alvo.g0
            r["alvo_itens_sinalizados"] = sum(
                sum(i.get("flag", 0) for i in (h.detalhes or {}).get("itens") or [])
                for h in hist if h.cid == alvo.cid)
            outros = [g[a.cid] - a.g0 for a in ag if a.persona == "assiduo" and not a.alvo]
            r["assiduo_delta_sem_alvo"] = sum(outros) / len(outros) if outros else None

        # presença
        cac = {a.cid for a in ag if a.persona == "cacador"}
        r["cacador_presencas"] = sum(len(p & cac) for p in presentes.values())
        r["cacador_presencas_por_agente"] = r["cacador_presencas"] / len(cac) if cac else None
        lot = [len(p) for p in presentes.values()]
        r["lotacao_media"] = sum(lot) / len(lot)
        r["lotacao_max"] = max(lot)
        r["descartadas"] = sum((a.resumo or {}).get("avaliacoes_descartadas", 0) for a in aps)
        r["itens"] = sum((a.resumo or {}).get("itens", 0) for a in aps)
        for k, v in recusas.items():
            r[f"recusa_{k}"] = v
        for k, v in self.cont.items():
            r[f"acao_{k}"] = v
        return r


def _auc(pos: list[float], neg: list[float]) -> float | None:
    """P(honesto > malicioso), empates valem 1/2 (Mann-Whitney)."""
    if not pos or not neg:
        return None
    gan = sum((p > q) + 0.5 * (p == q) for p in pos for q in neg)
    return gan / (len(pos) * len(neg))


def simular(cen: Cenario, semente: int) -> dict:
    return Simulacao(cen, semente).executar()
