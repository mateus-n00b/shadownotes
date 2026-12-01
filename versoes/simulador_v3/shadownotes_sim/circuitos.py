"""Os sete circuitos, escritos como restrições sobre o corpo.

Cada função ``restricoes`` recebe entradas públicas e a testemunha privada e
levanta ``Violacao`` se alguma restrição falhar, imitando o que o Circom
exige. ``faixa(x, n)`` imita o ``Num2Bits(n)``: o elemento do corpo precisa
caber em n bits. É isso que impede um valor negativo (que no corpo é um
número enorme) de passar por uma comparação.

As funções ``testemunha_*`` são o lado honesto do provador: calculam a
testemunha que satisfaz as restrições.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .cripto import H, P, Violacao, f
from .regra import Parametros, Registro

CRED = "credito-curadoria"


class R:
    def __init__(self, nome: str):
        self.nome, self.n = nome, 0

    def eq(self, a, b, msg):
        self.n += 1
        if f(a) != f(b):
            raise Violacao(f"[{self.nome}] {msg}")

    def booleano(self, x, msg):
        self.eq(f(x) * (f(x) - 1), 0, f"{msg} não é booleano")

    def faixa(self, x, bits, msg):
        self.n += bits + 1
        if f(x) >= 2 ** bits:
            raise Violacao(f"[{self.nome}] {msg}: fora da faixa de {bits} bits")

    def merkle(self, folha, irmaos, bits, raiz, msg):
        x = folha
        for s, b in zip(irmaos, bits):
            self.booleano(b, "bit do caminho")
            x = H(s, x) if b else H(x, s)
            self.n += 240  # custo aproximado de um Poseidon(2)
        self.eq(x, raiz, msg)


@dataclass(frozen=True)
class Circuito:
    nome: str
    restricoes: Callable[[dict, dict], int]


# ----------------------------------------------------------------- Início

def _inicio(pub, priv):
    r = R("Inicio")
    r.eq(H(priv["g"], priv["s"]), pub["C"], "C0 não abre para (Γ0, s0)")
    r.faixa(priv["g"] - pub["g0_min"], 10, "Γ0 abaixo do mínimo")
    r.faixa(pub["g0_max"] - priv["g"], 10, "Γ0 acima do máximo")
    return r.n


# ----------------------------------------------------------------- Presença

def _presenca(pub, priv):
    r = R("Presenca")
    r.eq(H(priv["sid"]), pub["cid"], "sid não corresponde a C_id")
    if pub["variante"] == "B1":
        r.eq(H(priv["r"], pub["b"]), pub["h"], "r_i não corresponde a h_i")
    return r.n


# ----------------------------------------------------------------- Autoria

def _autoria(pub, priv):
    r = R("Autoria")
    r.eq(H(priv["sid"]), pub["cid"], "sid não corresponde a C_id")
    r.eq(H(priv["sid"], pub["item"]), pub["tag"], "marca de autoria incorreta")
    return r.n


# ----------------------------------------------------------------- Voto

def _voto(pub, priv):
    r = R("Voto")
    sid = priv["sid"]
    r.merkle(H(sid), priv["irmaos"], priv["bits"], pub["raiz"],
             "votante não pertence à árvore dos presentes")
    r.eq(H(sid, H(pub["p"], pub["item"])), pub["nullifier"], "nullifier incorreto")
    x = H(sid, pub["item"])
    r.eq((x - pub["tag"]) * priv["inv"], 1, "auto-voto: votante é o autor do item")
    return r.n


def testemunha_voto(sid, tag, item, irmaos, bits):
    x = H(sid, item)
    dif = f(x - tag)
    inv = pow(dif, P - 2, P) if dif else 0  # sem inverso quando o votante é o autor
    return {"sid": sid, "irmaos": irmaos, "bits": bits, "inv": inv}


# ----------------------------------------------------------------- Crédito

def _credito(pub, priv):
    r = R("Credito")
    sid = priv["sid"]
    n = H(sid, H(pub["p"], priv["item"]))
    r.merkle(n, priv["irmaos"], priv["bits"], pub["raiz_nullifiers"],
             "não há voto desta pessoa na apresentação")
    r.eq(H(sid, H(CRED, pub["p"])), pub["nullifier_credito"], "nullifier de crédito incorreto")
    r.eq(H(sid), pub["cid"], "sid não corresponde à conta")
    return r.n


# ----------------------------------------------------------------- Transição

def _transicao(pub, priv):
    r = R("Transicao")
    prm: Parametros = priv["prm"]
    r.eq(prm.hash(), pub["params"], "parâmetros diferentes dos publicados")
    g, s = priv["g"], priv["s"]
    r.eq(H(g, s), pub["C_ant"], "C_ant não abre para (Γ, s)")
    r.faixa(g, 10, "Γ")
    r.faixa(prm.teto - g, 10, "Γ acima do teto")

    pres, voto, d, beta = priv["pres"], priv["voto"], priv["d"], priv["beta"]
    itens = priv["itens"]  # M tuplas (alpha, top, flag, usado)
    r.booleano(pres, "pres")
    r.booleano(voto, "voto")
    r.eq(voto * (1 - pres), 0, "voto sem presença")
    r.booleano(d, "d")
    r.faixa(beta - 1, 11, "β deve ser ≥ 1")

    campos = [pres, voto, d, beta]
    for a, t, fl, u in itens:
        campos += [a, t, fl, u]
    r.eq(H("registro", priv["conta"], priv["ref"], *campos), pub["registro"],
         "registro diferente do publicado pelo serviço")

    # Decaimento proporcional: Γa = ⌊Γ·(1000 − λ·d)/1000⌋, provado por
    # Γa·1000 + resto = Γ·(1000 − λ·d), com 0 ≤ resto < 1000
    resto_dec = priv["resto_dec"]
    r.eq(priv["ga"] * 1000 + resto_dec, g * (1000 - prm.lam * d), "decaimento incorreto")
    r.faixa(resto_dec, 10, "resto do decaimento")
    r.faixa(999 - resto_dec, 10, "resto do decaimento ≥ 1000")
    r.faixa(priv["ga"], 10, "Γa")

    # Ganhos por item, com divisão inteira provada por q·β + r = δ·α
    ganho = 0
    for (a, t, fl, u), (q, resto) in zip(itens, priv["divs"]):
        for x, nome in ((t, "top"), (fl, "flag"), (u, "usado")):
            r.booleano(x, nome)
        r.eq((t + fl + a) * (1 - u), 0, "posição vazia com conteúdo")
        r.eq(u * (1 - pres), 0, "item sem presença")
        r.faixa(a, 11, "α")
        r.faixa(beta - a, 11, "α > β")
        r.eq(q * beta + resto, prm.delta * a * (1 - fl), "divisão inteira incorreta")
        r.faixa(resto, 11, "resto")
        r.faixa(beta - 1 - resto, 11, "resto ≥ β")
        r.faixa(q, 11, "quociente")
        ganho += q + prm.b_top * t * (1 - fl)

    # Penalidade: se houve item sinalizado, Γb é dividido por 2
    algum = priv["algum_flag"]
    r.booleano(algum, "algum_flag")
    sem_flag = 1
    for a, t, fl, u in itens:
        r.eq(fl * (1 - algum), 0, "flag ignorado")
        sem_flag = sem_flag * (1 - fl)
    r.eq(algum * sem_flag, 0, "algum_flag sem item sinalizado")
    gb = priv["ga"] + prm.pi * pres + prm.c * voto + ganho
    h, hb = priv["metade"], priv["bit_metade"]
    r.booleano(hb, "bit da metade")
    r.faixa(h, 12, "metade")
    r.eq(2 * h + hb, gb, "divisão por 2 incorreta")
    gc = algum * h + (1 - algum) * gb

    # Teto: Γ' = min(teto, Γc)
    acima = priv["acima"]
    r.booleano(acima, "acima")
    r.faixa(acima * (gc - prm.teto - 1) + (1 - acima) * (prm.teto - gc), 12, "seleção do min")
    r.eq(priv["g2"], acima * prm.teto + (1 - acima) * gc, "Γ' diferente da regra")
    r.eq(H(priv["g2"], priv["s2"]), pub["C_novo"], "C_novo não abre para Γ'")
    return r.n


def testemunha_transicao(g, s, s2, reg: Registro, prm: Parametros) -> dict:
    campos = reg.campos(prm.M)
    pres, voto, d, beta = campos[:4]
    itens = [tuple(campos[4 + 4 * j: 8 + 4 * j]) for j in range(prm.M)]
    ga, resto_dec = divmod(g * (1000 - prm.lam * d), 1000)
    divs, ganho = [], 0
    for a, t, fl, u in itens:
        num = prm.delta * a * (1 - fl)
        q, resto = divmod(num, beta)
        divs.append((q, resto))
        ganho += q + prm.b_top * t * (1 - fl)
    algum = 1 if any(it[2] for it in itens) else 0
    gb = ga + prm.pi * pres + prm.c * voto + ganho
    metade, bit = divmod(gb, 2)
    gc = metade if algum else gb
    acima = 1 if gc > prm.teto else 0
    g2 = prm.teto if acima else gc
    return {"prm": prm, "g": g, "s": s, "g2": g2, "s2": s2, "conta": reg.conta,
            "ref": reg.ref, "pres": pres, "voto": voto, "d": d, "beta": beta,
            "itens": itens, "resto_dec": resto_dec, "ga": ga, "divs": divs, "algum_flag": algum,
            "metade": metade, "bit_metade": bit, "acima": acima}


# ----------------------------------------------------------------- Rótulo

def _rotulo(pub, priv):
    r = R("Rotulo")
    r.eq(H(priv["g"], priv["s"]), pub["C"], "C não abre para (Γ, s)")
    r.faixa(priv["g"] - pub["tau"], 10, "Γ < τ (reputação não é boa)")
    return r.n


INICIO = Circuito("Inicio", _inicio)
PRESENCA = Circuito("Presenca", _presenca)
AUTORIA = Circuito("Autoria", _autoria)
VOTO = Circuito("Voto", _voto)
CREDITO = Circuito("Credito", _credito)
TRANSICAO = Circuito("Transicao", _transicao)
ROTULO = Circuito("Rotulo", _rotulo)
