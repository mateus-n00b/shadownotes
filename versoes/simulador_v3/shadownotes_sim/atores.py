"""Atores do protocolo: balcão, PWA, agente, nó da sessão, serviço,
coordenador e verificador.

Regra de ouro do simulador: cada ator só recebe o que receberia na solução
real. O serviço nunca recebe ``sid``, nomes ou o escore dos informados; o
voto chega ao serviço sem a conta de quem votou.
"""

from __future__ import annotations

import random
import secrets
from dataclasses import dataclass, field

from . import circuitos as C
from .cripto import (TAMANHO_CT, H, Merkle, Prova, SnarkEmulado, Violacao,
                     aleatorio, curto, fhe_cifrar, fhe_eval_add)
from .regra import Item, Parametros, Registro, atualizar


class Rejeitado(Exception):
    """O serviço (ou o verificador) recusou a operação."""


# ====================================================================== trace

class Trace:
    def __init__(self, nivel: int = 1):
        self.nivel = nivel
        self.linhas: list[str] = []

    def __call__(self, ator: str, msg: str, nivel: int = 1):
        if nivel <= self.nivel:
            linha = f"  {ator:<14} {msg}"
            self.linhas.append(linha)
            print(linha)

    def titulo(self, msg: str):
        linha = f"\n== {msg}"
        self.linhas.append(linha)
        print(linha)


# ====================================================================== balcão

class Balcao:
    """Confere o crachá e entrega um token de uso único, sem guardar o nome."""

    def __init__(self, servico: "Servico"):
        self.servico = servico

    def emitir_token(self) -> bytes:
        token = secrets.token_bytes(16)
        self.servico.tokens_validos.add(H(token))
        return token


# ====================================================================== nó da sessão

@dataclass
class Rotacao:
    b: int
    inicio: float
    fim: float
    h: int | None = None


class NoSessao:
    """Gera os nonces do QR em intervalos aleatórios (e o ct, na variante B1)."""

    def __init__(self, variante: str, rng: random.Random, trace: Trace):
        self.variante, self.rng, self.trace = variante, rng, trace

    def preparar(self, duracao: float):
        ct, x = None, None
        if self.variante == "B1":
            x = aleatorio()
            ct = fhe_cifrar(x)
        rotacoes, t = [], 0.0
        while t < duracao:
            dt = self.rng.uniform(30, 60)
            b = aleatorio()
            rot = Rotacao(b, t, min(t + dt, duracao))
            if ct is not None:
                rot.h = H(fhe_eval_add(ct, b), b)
            rotacoes.append(rot)
            t += dt
        return ct, rotacoes


class Agente:
    """Agente do participante no servidor (ACA-Py + nó bbyor), usado em B1."""

    def __init__(self):
        self.bytes_recebidos = 0
        self.ct = None

    def receber_ct(self, ct: bytes):
        self.ct = ct
        self.bytes_recebidos += TAMANHO_CT

    def responder(self, b: int) -> int:
        return fhe_eval_add(self.ct, b)


# ====================================================================== serviço

@dataclass
class Conta:
    cid: int
    grupo: str
    C: int
    custodia: tuple | None = None          # (Γ, s) apenas para cegos
    pendentes: list = field(default_factory=list)   # registros a aplicar
    rotulos_pedidos: int = 0


@dataclass
class ItemPublicado:
    id: int
    p: str
    tipo: str          # "nota" ou "pergunta"
    tag: int
    autor: int         # conta autora (o serviço sabe; o público não)
    pseudonimo: str
    votos: int = 0
    flags: int = 0
    top: int = 0


@dataclass
class Apresentacao:
    id: str
    sessao: str
    ordem: int
    duracao: float
    estado: str = "criada"
    ct: bytes | None = None
    rotacoes: list = field(default_factory=list)
    leituras: dict = field(default_factory=dict)     # cid -> [instantes]
    aptos: Merkle = field(default_factory=Merkle)    # quem pode votar
    nullifiers: set = field(default_factory=set)
    arvore_nullifiers: Merkle | None = None
    creditos: set = field(default_factory=set)       # nullifiers de crédito
    votou: set = field(default_factory=set)          # contas com crédito
    itens: list = field(default_factory=list)

    def presentes(self) -> set:
        """Presença plena: leituras nas duas metades da apresentação."""
        meio = self.duracao / 2
        return {cid for cid, ts in self.leituras.items()
                if any(t < meio for t in ts) and any(t >= meio for t in ts)}

    def beta(self) -> int:
        return max(1, len(self.aptos.folhas))


class Servico:
    """Camada 1: serviço confiável."""

    def __init__(self, prm: Parametros, snark: SnarkEmulado, trace: Trace,
                 variante: str = "B1", rng: random.Random | None = None):
        self.prm, self.snark, self.trace, self.variante = prm, snark, trace, variante
        self.rng = rng or random.Random()
        self.tokens_validos: set[int] = set()
        self.tokens_usados: set[int] = set()
        self.contas: dict[int, Conta] = {}
        self.apresentacoes: dict[str, Apresentacao] = {}
        self.participantes_sessao: dict[str, set] = {}
        self.registros_publicados: list[tuple[int, str, int]] = []
        self.historico_cegos: dict[int, list] = {}
        self.dia = 1

    # ------------------------------------------------------------ credenciamento
    def credenciar(self, token: bytes, cid: int, grupo_forcado: str | None = None,
                   g0_fixo: int | None = None) -> str:
        th = H(token)
        if th in self.tokens_usados:
            raise Rejeitado("token de inscrição já utilizado (Sybil)")
        if th not in self.tokens_validos:
            raise Rejeitado("token desconhecido")
        self.tokens_usados.add(th)
        grupo = grupo_forcado or self.rng.choice(["informado", "cego"])
        self.contas[cid] = Conta(cid, grupo, C=0)
        self.trace("Serviço", f"conta {curto(cid)} criada; grupo sorteado: {grupo}")
        if grupo == "cego":
            g0 = g0_fixo if g0_fixo is not None else self.rng.randint(self.prm.g0_min, self.prm.g0_max)
            s0 = aleatorio()
            c0 = H(g0, s0)
            prova = self.snark.provar(C.INICIO, self._pub_inicio(c0), {"g": g0, "s": s0})
            self._aceitar_inicio(cid, prova)
            self.contas[cid].custodia = (g0, s0)
            self.trace("Serviço", f"sorteou Γ0 do cego em custódia; publicou C0={curto(c0)} e prova Inicio")
        return grupo

    def _pub_inicio(self, c0):
        return {"C": c0, "g0_min": self.prm.g0_min, "g0_max": self.prm.g0_max}

    def registrar_inicio(self, cid: int, prova: Prova):
        if self.contas[cid].grupo != "informado":
            raise Rejeitado("só informados inicializam o próprio escore")
        self._aceitar_inicio(cid, prova)
        self.trace("Serviço", f"C0={curto(prova.pub('C'))} do informado aceito (Γ0 desconhecido do serviço)")

    def _aceitar_inicio(self, cid, prova):
        if not self.snark.verificar(prova, "Inicio"):
            raise Rejeitado("prova Inicio inválida")
        if prova.pub("g0_min") != self.prm.g0_min or prova.pub("g0_max") != self.prm.g0_max:
            raise Rejeitado("faixa de Γ0 incorreta")
        self.contas[cid].C = prova.pub("C")

    # ------------------------------------------------------------ apresentações
    def criar_apresentacao(self, pid: str, sessao: str, ordem: int, duracao: float = 720):
        self.apresentacoes[pid] = Apresentacao(pid, sessao, ordem, duracao)
        self.participantes_sessao.setdefault(sessao, set())

    def abrir(self, pid: str, no: NoSessao):
        a = self.apresentacoes[pid]
        a.ct, a.rotacoes = no.preparar(a.duracao)
        a.estado = "aberta"
        info = f"{len(a.rotacoes)} rotações do QR (30–60 s)"
        if a.ct is not None:
            info += "; ct BFV publicado (≈385 KiB)"
        self.trace("Serviço", f"{pid} aberta: {info}")

    def nonce_em(self, pid: str, t: float) -> Rotacao:
        for rot in self.apresentacoes[pid].rotacoes:
            if rot.inicio <= t < rot.fim:
                return rot
        return self.apresentacoes[pid].rotacoes[-1]

    def registrar_presenca(self, pid: str, prova: Prova, t: float):
        a = self.apresentacoes[pid]
        if a.estado not in ("aberta", "perguntas"):
            raise Rejeitado("apresentação não está aberta")
        if not self.snark.verificar(prova, "Presenca"):
            raise Rejeitado("prova de presença inválida")
        b = prova.pub("b")
        rot = next((r for r in a.rotacoes if r.b == b), None)
        if rot is None:
            raise Rejeitado("nonce desconhecido")
        if not (rot.inicio <= t <= rot.fim + self.prm.tolerancia_qr):
            raise Rejeitado("nonce fora da janela de exibição (QR vencido)")
        if self.variante == "B1" and prova.pub("h") != rot.h:
            raise Rejeitado("h_i não confere")
        cid = prova.pub("cid")
        if cid not in self.contas:
            raise Rejeitado("conta inexistente")
        primeira = cid not in a.leituras
        a.leituras.setdefault(cid, []).append(t)
        if primeira:
            a.aptos.inserir(cid)
            self.participantes_sessao[a.sessao].add(cid)

    # ------------------------------------------------------------ itens e votos
    def publicar(self, pid: str, cid: int, tipo: str, item_id: int, prova: Prova,
                 pseudonimo: str) -> ItemPublicado:
        a = self.apresentacoes[pid]
        if a.estado != "aberta":
            raise Rejeitado("publicação fora da janela")
        if cid not in a.leituras:
            raise Rejeitado("autor sem presença na apresentação")
        if not self.snark.verificar(prova, "Autoria") or prova.pub("cid") != cid \
                or prova.pub("item") != item_id:
            raise Rejeitado("prova de autoria inválida")
        it = ItemPublicado(item_id, pid, tipo, prova.pub("tag"), cid, pseudonimo)
        a.itens.append(it)
        return it

    def item(self, pid: str, item_id: int) -> ItemPublicado:
        return next(i for i in self.apresentacoes[pid].itens if i.id == item_id)

    def avaliar(self, pid: str, item_id: int, prova: Prova, sinal: str):
        """Voto ou sinalização anônima: o serviço não recebe a conta."""
        a = self.apresentacoes[pid]
        if a.estado not in ("aberta", "perguntas"):
            raise Rejeitado("votação encerrada")
        if not self.snark.verificar(prova, "Voto"):
            raise Rejeitado("prova de voto inválida")
        it = self.item(pid, item_id)
        if prova.pub("raiz") != a.aptos.raiz() or prova.pub("p") != H(pid) \
                or prova.pub("item") != item_id or prova.pub("tag") != it.tag:
            raise Rejeitado("entradas públicas do voto não conferem")
        n = prova.pub("nullifier")
        if n in a.nullifiers:
            raise Rejeitado("nullifier repetido (voto duplo)")
        a.nullifiers.add(n)
        if sinal == "voto":
            it.votos += 1
        else:
            it.flags += 1

    # ------------------------------------------------------------ coordenador
    def perguntas(self, pid: str):
        a = self.apresentacoes[pid]
        a.estado = "perguntas"
        pergs = sorted((i for i in a.itens if i.tipo == "pergunta"), key=lambda i: -i.votos)
        for i in pergs[: self.prm.top_n]:
            i.top = 1
        lista = ", ".join(f"{i.pseudonimo} ({i.votos} votos)" for i in pergs[: self.prm.top_n])
        self.trace("Coordenador", f"{pid}: Top {self.prm.top_n} projetado: {lista or 'nenhuma pergunta'}")

    def encerrar(self, pid: str):
        a = self.apresentacoes[pid]
        a.estado = "encerrada"
        a.arvore_nullifiers = Merkle()
        for n in sorted(a.nullifiers):
            a.arvore_nullifiers.inserir(n)
        self.trace("Coordenador", f"{pid} encerrada; votos congelados; raiz dos nullifiers publicada")

    def reivindicar_credito(self, pid: str, cid: int, prova: Prova):
        a = self.apresentacoes[pid]
        if not self.snark.verificar(prova, "Credito") or prova.pub("cid") != cid \
                or prova.pub("raiz_nullifiers") != a.arvore_nullifiers.raiz() \
                or prova.pub("p") != H(pid):
            raise Rejeitado("prova de crédito inválida")
        nc = prova.pub("nullifier_credito")
        if nc in a.creditos:
            raise Rejeitado("crédito de curadoria já reivindicado")
        a.creditos.add(nc)
        a.votou.add(cid)

    def _sinalizado(self, it: ItemPublicado) -> int:
        aval = it.votos + it.flags
        return int(aval >= self.prm.quorum_min and 3 * it.flags >= 2 * aval)

    def publicar_registros(self, pid: str) -> dict[int, Registro]:
        a = self.apresentacoes[pid]
        presentes, beta = a.presentes(), a.beta()
        regs = {}
        for cid in sorted(self.participantes_sessao[a.sessao]):
            pres = int(cid in presentes)
            meus = [i for i in a.itens if i.autor == cid][: self.prm.M]
            itens = tuple(Item(i.votos, i.top, self._sinalizado(i)) for i in meus) if pres else ()
            reg = Registro(cid, pid, pres=pres, voto=int(pres and cid in a.votou),
                           beta=beta, itens=itens)
            self._publicar(reg)
            regs[cid] = reg
        self.trace("Serviço", f"{pid}: β={beta}; {len(regs)} registros publicados (só os hashes são públicos)")
        return regs

    def virar_dia(self) -> dict[int, Registro]:
        self.dia += 1
        regs = {}
        for cid in self.contas:
            reg = Registro(cid, f"dia{self.dia}", d=1)
            self._publicar(reg)
            regs[cid] = reg
        self.trace("Serviço", f"virada para o dia {self.dia}: registro de decaimento para todas as {len(regs)} contas")
        return regs

    def _publicar(self, reg: Registro):
        h = reg.hash(self.prm.M)
        self.registros_publicados.append((reg.conta, reg.ref, h))
        self.contas[reg.conta].pendentes.append(reg)

    # ------------------------------------------------------------ transições
    def aceitar_transicao(self, cid: int, prova: Prova):
        conta = self.contas[cid]
        if not self.snark.verificar(prova, "Transicao"):
            raise Rejeitado("prova de transição inválida")
        if not conta.pendentes:
            raise Rejeitado("nenhum registro pendente")
        reg = conta.pendentes[0]
        if prova.pub("C_ant") != conta.C:
            raise Rejeitado("C_ant não é o commitment corrente da conta")
        if prova.pub("registro") != reg.hash(self.prm.M):
            raise Rejeitado("transição não usa o próximo registro publicado")
        if prova.pub("params") != self.prm.hash():
            raise Rejeitado("parâmetros incorretos")
        conta.C = prova.pub("C_novo")
        conta.pendentes.pop(0)

    def processar_cegos(self):
        """O serviço aplica, para os cegos, os registros pendentes."""
        n = 0
        for conta in self.contas.values():
            while conta.grupo == "cego" and conta.pendentes:
                g, s = conta.custodia
                reg = conta.pendentes[0]
                s2 = aleatorio()
                w = C.testemunha_transicao(g, s, s2, reg, self.prm)
                pub = {"C_ant": conta.C, "C_novo": H(w["g2"], s2),
                       "registro": reg.hash(self.prm.M), "params": self.prm.hash()}
                assert w["g2"] == atualizar(g, reg, self.prm)
                prova = self.snark.provar(C.TRANSICAO, pub, w)
                self.aceitar_transicao(conta.cid, prova)
                conta.custodia = (w["g2"], s2)
                self.historico_cegos.setdefault(conta.cid, []).append((reg.ref, g, w["g2"]))
                n += 1
        return n

    def rotulo_cego(self, cid: int) -> str:
        conta = self.contas[cid]
        if conta.pendentes:
            self.processar_cegos()
        return "boa" if conta.custodia[0] >= self.prm.tau else "ruim"

    def provar_rotulo_cego(self, cid: int, desafio: int) -> Prova | None:
        conta = self.contas[cid]
        conta.rotulos_pedidos += 1
        if conta.rotulos_pedidos > 3:
            raise Rejeitado("limite de pedidos de rótulo atingido")
        if conta.pendentes:
            self.processar_cegos()
        g, s = conta.custodia
        try:
            return self.snark.provar(C.ROTULO, {"C": conta.C, "tau": self.prm.tau,
                                                "desafio": desafio}, {"g": g, "s": s})
        except Violacao:
            return None

    def commitment_corrente(self, c: int) -> bool:
        """Responde ao verificador se C é o commitment atual de alguma conta,
        sem dizer qual."""
        return any(ct.C == c and not ct.pendentes for ct in self.contas.values())


# ====================================================================== PWA

class Participante:
    """Carteira no aparelho (PWA). ``nome`` é só um rótulo do simulador."""

    def __init__(self, nome: str, servico: Servico, trace: Trace, rng: random.Random):
        self.nome, self.srv, self.trace, self.rng = nome, servico, trace, rng
        self.snark = servico.snark
        self.sid = aleatorio()
        self.cid = H(self.sid)
        self.grupo = None
        self.abertura: tuple | None = None   # (Γ, s) só para informados
        self.agente = Agente()
        self.meus_votos: dict[str, int] = {}  # apresentação -> item votado
        self.pseudonimos: dict[str, str] = {}
        self.nv = 1   # nível de detalhe do trace para este participante

    def log(self, msg):
        self.trace(self.nome, msg, self.nv)

    # ------------------------------------------------------------ credenciamento
    def credenciar(self, balcao: Balcao, grupo_forcado: str | None = None, verbose=True,
                   g0_fixo: int | None = None):
        """g0_fixo serve só ao teste de mesa, para reproduzir valores conhecidos."""
        token = balcao.emitir_token()
        self.grupo = self.srv.credenciar(token, self.cid, grupo_forcado, g0_fixo)
        if self.grupo == "informado":
            g0 = g0_fixo if g0_fixo is not None else self.rng.randint(self.srv.prm.g0_min, self.srv.prm.g0_max)
            s0 = aleatorio()
            c0 = H(g0, s0)
            prova = self.snark.provar(C.INICIO, self.srv._pub_inicio(c0), {"g": g0, "s": s0})
            self.srv.registrar_inicio(self.cid, prova)
            self.abertura = (g0, s0)
            if verbose:
                self.trace(self.nome, f"PWA sorteou Γ0={g0} no aparelho e provou Γ0 ∈ "
                           f"[{self.srv.prm.g0_min}, {self.srv.prm.g0_max}]")
        return token

    # ------------------------------------------------------------ presença
    def ler_qr(self, pid: str, t: float, nonce: int | None = None):
        rot = self.srv.nonce_em(pid, t)
        b = rot.b if nonce is None else nonce
        a = self.srv.apresentacoes[pid]
        pub = {"cid": self.cid, "b": b, "variante": self.srv.variante}
        priv = {"sid": self.sid}
        if self.srv.variante == "B1":
            if self.agente.ct is not a.ct:
                self.agente.receber_ct(a.ct)
            r = self.agente.responder(b)          # PWA -> agente -> PWA
            pub["h"] = next((x.h for x in a.rotacoes if x.b == b), 0)
            priv["r"] = r
        prova = self.snark.provar(C.PRESENCA, pub, priv)
        self.srv.registrar_presenca(pid, prova, t)
        extra = "; agente fez EvalAdd(ct, b_i) e devolveu r_i" if self.srv.variante == "B1" else ""
        self.log(f"leu o QR em t={t:.0f}s (b_i={curto(b)}){extra}; prova Presenca aceita")

    # ------------------------------------------------------------ publicar
    def publicar(self, pid: str, tipo: str) -> ItemPublicado:
        item_id = aleatorio()
        tag = H(self.sid, item_id)
        prova = self.snark.provar(C.AUTORIA, {"cid": self.cid, "item": item_id, "tag": tag},
                                  {"sid": self.sid})
        pseud = self.pseudonimos.setdefault(
            self.srv.apresentacoes[pid].sessao, f"anon-{secrets.token_hex(2)}")
        it = self.srv.publicar(pid, self.cid, tipo, item_id, prova, pseud)
        self.log(f"publicou {tipo} como {pseud}; marca t_k={curto(tag)} + prova Autoria")
        return it

    # ------------------------------------------------------------ votar
    def avaliar(self, pid: str, it: ItemPublicado, sinal: str = "voto"):
        a = self.srv.apresentacoes[pid]
        irmaos, bits = a.aptos.caminho(a.aptos.indice(self.cid))
        w = C.testemunha_voto(self.sid, it.tag, it.id, irmaos, bits)
        pub = {"raiz": a.aptos.raiz(), "p": H(pid), "item": it.id, "tag": it.tag,
               "nullifier": H(self.sid, H(H(pid), it.id))}
        prova = self.snark.provar(C.VOTO, pub, w)
        self.srv.avaliar(pid, it.id, prova, sinal)   # sem a conta do votante
        self.meus_votos.setdefault(pid, it.id)
        acao = "votou" if sinal == "voto" else "sinalizou"
        self.log(f"{acao} anonimamente em {it.pseudonimo}; nullifier={curto(pub['nullifier'])}")

    def reivindicar_credito(self, pid: str):
        if pid not in self.meus_votos:
            return False
        a = self.srv.apresentacoes[pid]
        item = self.meus_votos[pid]
        n = H(self.sid, H(H(pid), item))
        irmaos, bits = a.arvore_nullifiers.caminho(a.arvore_nullifiers.indice(n))
        pub = {"raiz_nullifiers": a.arvore_nullifiers.raiz(), "p": H(pid), "cid": self.cid,
               "nullifier_credito": H(self.sid, H(C.CRED, H(pid)))}
        prova = self.snark.provar(C.CREDITO, pub, {"sid": self.sid, "item": item,
                                                    "irmaos": irmaos, "bits": bits})
        self.srv.reivindicar_credito(pid, self.cid, prova)
        self.log("reivindicou o crédito de curadoria (prova Credito, sem revelar o item)")
        return True

    # ------------------------------------------------------------ transição
    def aplicar_pendentes(self) -> list[int]:
        """Informados: o PWA aplica os registros pendentes, em ordem."""
        if self.grupo != "informado":
            return []
        conta = self.srv.contas[self.cid]
        historico = []
        while conta.pendentes:
            reg = conta.pendentes[0]       # conteúdo enviado em privado à conta
            g, s = self.abertura
            s2 = aleatorio()
            w = C.testemunha_transicao(g, s, s2, reg, self.srv.prm)
            assert w["g2"] == atualizar(g, reg, self.srv.prm)
            pub = {"C_ant": conta.C, "C_novo": H(w["g2"], s2),
                   "registro": reg.hash(self.srv.prm.M), "params": self.srv.prm.hash()}
            prova = self.snark.provar(C.TRANSICAO, pub, w)
            self.srv.aceitar_transicao(self.cid, prova)
            self.abertura = (w["g2"], s2)
            historico.append(w["g2"])
            self.log(f"aplicou {reg.ref}: Γ {g} → {w['g2']} (prova Transicao; serviço vê só "
                     f"C {curto(pub['C_ant'])} → {curto(pub['C_novo'])})")
        return historico

    # ------------------------------------------------------------ visão do usuário
    def ver_escore(self):
        """O que a tela do PWA mostra."""
        if self.grupo == "informado":
            g = self.abertura[0]
            return g, ("boa" if g >= self.srv.prm.tau else "ruim")
        return None, self.srv.rotulo_cego(self.cid)

    def provar_rotulo(self, desafio: int) -> Prova | None:
        if self.grupo == "cego":
            return self.srv.provar_rotulo_cego(self.cid, desafio)
        g, s = self.abertura
        conta = self.srv.contas[self.cid]
        try:
            return self.snark.provar(C.ROTULO, {"C": conta.C, "tau": self.srv.prm.tau,
                                                "desafio": desafio}, {"g": g, "s": s})
        except Violacao:
            return None


# ====================================================================== verificador

class Verificador:
    """Balcão de brindes: pede a prova de reputação boa."""

    def __init__(self, servico: Servico):
        self.srv = servico

    def checar(self, participante: Participante) -> str:
        desafio = aleatorio()
        prova = participante.provar_rotulo(desafio)
        if prova is None:
            return "sem prova (reputação ruim)"
        if not self.srv.snark.verificar(prova, "Rotulo") or prova.pub("desafio") != desafio \
                or prova.pub("tau") != self.srv.prm.tau:
            return "prova inválida"
        if not self.srv.commitment_corrente(prova.pub("C")):
            return "commitment desatualizado (registros pendentes)"
        return "boa"
