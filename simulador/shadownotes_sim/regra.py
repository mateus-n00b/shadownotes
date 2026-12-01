"""Parâmetros, registro de resultados e regra de reputação de referência."""

from __future__ import annotations

from dataclasses import dataclass, field

from .cripto import H


@dataclass(frozen=True)
class Parametros:
    tau: int = 300          # limiar do rótulo boa/ruim
    g0_min: int = 300       # faixa do escore inicial sorteado
    g0_max: int = 450
    pi: int = 3             # crédito por apresentação assistida
    c: int = 3              # crédito de curadoria por apresentação
    delta: int = 50         # ganho de um item aprovado por todos os presentes
    b_top: int = 30         # bônus por pergunta no Top N
    lam: int = 192          # decaimento diário proporcional, em milésimos:
                            # Γ ← ⌊Γ·(1000 − lam)/1000⌋
    M: int = 4              # máximo de itens por pessoa por apresentação
    teto: int = 1000
    top_n: int = 3
    quorum_min: int = 3     # avaliações mínimas para uma sinalização valer
    tolerancia_qr: int = 5  # segundos aceitos após a troca do nonce
    janela: int = 120       # duração de uma janela de verificação (s)
    desloc_min: int = 90    # intervalo mínimo entre leituras em salas diferentes (s)

    def hash(self) -> int:
        return H("params", self.tau, self.pi, self.c, self.delta, self.b_top,
                 self.lam, self.M, self.teto)

    @classmethod
    def calibrar(cls, P_dia: int, **kw) -> "Parametros":
        """λ tal que quem assiste e vota em todas as P_dia apresentações, com o
        escore no meio da faixa inicial, apenas mantém o escore."""
        base = cls(**kw)
        medio = (base.g0_min + base.g0_max) / 2
        ganho_dia = (base.pi + base.c) * P_dia
        # equilíbrio: (medio + ganho_dia)·(1 − λ) = medio
        lam = round(ganho_dia * 1000 / (medio + ganho_dia))
        return cls(lam=lam, **kw)


@dataclass(frozen=True)
class Item:
    alpha: int   # votos recebidos
    top: int     # 1 se entrou no Top N
    flag: int    # 1 se foi sinalizado por quórum


@dataclass(frozen=True)
class Registro:
    """Registro de uma conta para uma apresentação (ou virada de dia)."""
    conta: int
    ref: str
    pres: int = 0
    voto: int = 0
    d: int = 0
    beta: int = 1
    itens: tuple = field(default_factory=tuple)

    def campos(self, M: int) -> list[int]:
        """Serialização de tamanho fixo (M itens), com zeros nas posições vazias."""
        out = [self.pres, self.voto, self.d, self.beta]
        for j in range(M):
            if j < len(self.itens):
                it = self.itens[j]
                out += [it.alpha, it.top, it.flag, 1]
            else:
                out += [0, 0, 0, 0]
        return out

    def hash(self, M: int) -> int:
        return H("registro", self.conta, self.ref, *self.campos(M))


def atualizar(g: int, reg: Registro, prm: Parametros) -> int:
    """Regra de referência (fora do circuito), para conferência."""
    ga = g * (1000 - prm.lam * reg.d) // 1000
    ganho = sum(prm.delta * it.alpha // reg.beta + prm.b_top * it.top
                for it in reg.itens[:prm.M] if not it.flag)
    gb = ga + prm.pi * reg.pres + prm.c * reg.voto + ganho
    if any(it.flag for it in reg.itens[:prm.M]):
        gb //= 2
    return min(prm.teto, gb)
