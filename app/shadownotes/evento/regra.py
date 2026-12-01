"""Regra de reputação (escala 0..1000), igual à do simulador e da proposta v4.

    Γa = ⌊Γ·(1000 − λ·d)/1000⌋                       decaimento proporcional (d = 1 por unidade de decaimento)
    Γb = Γa + π·pres + c·voto + Σ ⌊δ·α/β⌋ + b_top·top  itens não sinalizados (até M por apresentação)
    Γ' = min(1000, ⌊ρ·Γb⌋ se algum item foi sinalizado, senão Γb), com ρ = 1/2
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Parametros:
    tau: int = 300          # limiar do rótulo boa/ruim
    g0_min: int = 300       # faixa do escore inicial sorteado
    g0_max: int = 450
    pi: int = 3             # crédito por apresentação assistida
    c: int = 3              # crédito de curadoria (votou em algo)
    delta: int = 50         # ganho de um item aprovado por todos os presentes
    b_top: int = 30         # bônus por pergunta no Top N
    lam: int = 16           # decaimento por unidade, em milésimos (por trabalho: 16‰; por dia, P_dia = 4: 60‰)
    decaimento: str = "trabalho"   # "trabalho": uma unidade por (bloco, ordem do trabalho); "dia": na virada do dia
    M: int = 4              # máximo de itens por pessoa por apresentação
    teto: int = 1000
    top_n: int = 3
    quorum_min: int = 3     # avaliações válidas mínimas para uma sinalização valer
    tolerancia_qr: int = 5  # segundos aceitos depois da troca do nonce
    janela: int = 120       # duração de uma janela de verificação (s)
    janela_surpresa: int = 60
    rot_min: int = 30       # intervalo de rotação do nonce (s), sorteado em [rot_min, rot_max]
    rot_max: int = 60
    desloc_min: int = 90    # intervalo mínimo entre leituras em salas diferentes (s)

    @classmethod
    def calibrar(cls, P_dia: int = 1, **kw) -> "Parametros":
        """λ tal que quem assiste e vota em tudo, com o escore no meio da faixa
        inicial, apenas mantém o escore.

        - por trabalho (decai e depois ganha): Γ̄0·(1 − λ) + (π + c) = Γ̄0 → λ = (π + c)/Γ̄0,
          independente de quantos trabalhos o dia tem;
        - por dia (ganha o dia todo e decai na virada): (Γ̄0 + (π + c)·P_dia)(1 − λ) = Γ̄0,
          que só é justo se todo dia tiver P_dia trabalhos.
        """
        base = cls(**kw)
        medio = (base.g0_min + base.g0_max) / 2
        if base.decaimento == "trabalho":
            return cls(**{**kw, "lam": round((base.pi + base.c) * 1000 / medio)})
        ganho = (base.pi + base.c) * P_dia
        return cls(**{**kw, "lam": round(ganho * 1000 / (medio + ganho))})

    def regra(self) -> dict:
        """Só os campos que afetam o cálculo (vão para o hash publicado)."""
        return {k: v for k, v in asdict(self).items()
                if k in ("tau", "pi", "c", "delta", "b_top", "lam", "decaimento", "M", "teto", "top_n",
                         "quorum_min")}

    def hash(self) -> bytes:
        return hashlib.sha256(json.dumps(self.regra(), sort_keys=True).encode()).digest()


@dataclass(frozen=True)
class ItemRes:
    alpha: int   # votos válidos (de presentes)
    top: int     # 1 se entrou no Top N
    flag: int    # 1 se foi sinalizado por quórum de 2/3


@dataclass(frozen=True)
class Registro:
    pres: int = 0
    voto: int = 0
    d: int = 0
    beta: int = 1
    itens: tuple[ItemRes, ...] = field(default_factory=tuple)


def atualizar(g: int, reg: Registro, prm: Parametros) -> int:
    ga = g * (1000 - prm.lam * reg.d) // 1000
    itens = reg.itens[:prm.M]
    ganho = sum(prm.delta * it.alpha // reg.beta + prm.b_top * it.top for it in itens if not it.flag)
    gb = ga + prm.pi * reg.pres + prm.c * reg.voto + ganho
    if any(it.flag for it in itens):
        gb //= 2
    return min(prm.teto, gb)


def sinalizado(votos: int, sinalizacoes: int, prm: Parametros) -> int:
    total = votos + sinalizacoes
    return int(total >= prm.quorum_min and 3 * sinalizacoes >= 2 * total)


def rotulo(g: int, prm: Parametros) -> str:
    return "boa" if g >= prm.tau else "ruim"
