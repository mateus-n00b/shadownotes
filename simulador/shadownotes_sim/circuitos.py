"""Circuito de predicado sobre a reputação ancorada no contrato global.

O titular prova, sem revelar qual folha é a sua, que conhece (Γ, s, sid)
tais que a folha Poseidon(Γ, s, Poseidon(sid)) pertence à raiz publicada no
contrato global e que Γ ≥ τ. O desafio do verificador entra como entrada
pública, o que amarra a prova àquela verificação.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .cripto import H, Violacao, f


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
        self.eq(x, raiz, msg)


@dataclass(frozen=True)
class Circuito:
    nome: str
    restricoes: Callable[[dict, dict], int]


def folha(g: int, s: int, cid: int) -> int:
    return H(g, s, cid)


def _predicado(pub, priv):
    r = R("Predicado")
    cid = H(priv["sid"])
    r.faixa(priv["g"], 10, "Γ")
    r.merkle(folha(priv["g"], priv["s"], cid), priv["irmaos"], priv["bits"], pub["raiz"],
             "folha não pertence à raiz publicada")
    r.faixa(priv["g"] - pub["tau"], 10, "Γ < τ")
    return r.n


PREDICADO = Circuito("Predicado", _predicado)
