"""Personas como estratégias (sem LLM).

Cada persona fixa as médias dos parâmetros de comportamento; cada indivíduo sorteia
os seus valores de uma Beta em torno dessas médias (heterogeneidade dentro da
persona). Todas as probabilidades são suposições declaradas, a recalibrar com os
dados do piloto PGCOMP (ver README).

Parâmetros (probabilidades):
  fora      não entra em nenhuma sala no bloco (workshops, corredor, almoço longo)
  sair      sai no meio da sessão (lê a abertura de um trabalho e não volta)
  trocar    troca de sala no meio do bloco (só o rotativo)
  ler       lê o QR de cada janela enquanto está na sala
  nota      publica uma nota por trabalho assistido
  perg      publica uma pergunta por trabalho assistido
  aval      avalia cada item visível
  sinal     sinaliza um item ruim (qualidade < 0,3) que decidiu avaliar e não aprovou
  q_a, q_b  qualidade latente dos itens ~ Beta(q_a, q_b)
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

KAPPA = 20.0   # concentração da Beta individual (maior → indivíduos mais parecidos com a persona)

PERSONAS: dict[str, dict] = {
    "assiduo":   dict(fora=.15, sair=.05, trocar=0, ler=.95, nota=.15, perg=.12, aval=.50, sinal=.40, q_a=6, q_b=2),
    "passivo":   dict(fora=.30, sair=.15, trocar=0, ler=.85, nota=.02, perg=.02, aval=.10, sinal=.20, q_a=4, q_b=3),
    "curador":   dict(fora=.25, sair=.08, trocar=0, ler=.92, nota=0, perg=0, aval=.80, sinal=.70, q_a=4, q_b=3),
    "rotativo":  dict(fora=.20, sair=.10, trocar=.60, ler=.90, nota=.08, perg=.10, aval=.40, sinal=.30, q_a=5, q_b=3),
    "sai_meio":  dict(fora=.30, sair=.60, trocar=0, ler=.85, nota=.05, perg=.05, aval=.30, sinal=.20, q_a=4, q_b=3),
    "troll":     dict(fora=.30, sair=.20, trocar=0, ler=.80, nota=.35, perg=.25, aval=.30, sinal=0, q_a=1, q_b=6),
    "conluio":   dict(fora=0, sair=.05, trocar=0, ler=.95, nota=.20, perg=.15, aval=.50, sinal=0, q_a=3, q_b=3),
    "cacador":   dict(fora=1, sair=0, trocar=0, ler=.95, nota=0, perg=0, aval=0, sinal=0, q_a=3, q_b=3),
    # referência de equilíbrio: assiste a tudo e vota em um item por trabalho (fora da população)
    "sentinela": dict(fora=0, sair=0, trocar=0, ler=1, nota=0, perg=0, aval=1, sinal=0, q_a=3, q_b=3),
}

# proporções da população (o conluio é um número fixo de agentes, controlado como fator)
PROPORCOES = {"assiduo": .25, "passivo": .30, "curador": .15, "rotativo": .10, "sai_meio": .10,
              "troll": .05, "cacador": .02}
MALICIOSAS = {"troll", "conluio", "cacador"}
PROBS = ("fora", "sair", "trocar", "ler", "nota", "perg", "aval", "sinal")


@dataclass
class Agente:
    idx: int
    persona: str
    p: dict
    afinidade: dict
    cid: str | None = None
    grupo: str | None = None
    g0: int = 0
    alvo: bool = False                 # alvo do conluio
    extra: dict = field(default_factory=dict)


def _beta_media(rng: random.Random, media: float) -> float:
    if media <= 0:
        return 0.0
    if media >= 1:
        return 1.0
    return rng.betavariate(media * KAPPA, (1 - media) * KAPPA)


def sortear_parametros(rng: random.Random, persona: str, ajustes: dict | None = None) -> dict:
    base = {**PERSONAS[persona], **((ajustes or {}).get(persona, {}))}
    p = {k: _beta_media(rng, base[k]) for k in PROBS}
    p["q_a"], p["q_b"] = base["q_a"], base["q_b"]
    return p


def populacao(rng: random.Random, n: int, temas: list[str], conluio: int = 6, sentinelas: int = 2,
              proporcoes: dict | None = None, ajustes: dict | None = None) -> list[Agente]:
    """``n`` participantes: ``conluio`` agentes fixos e os demais sorteados (multinomial)
    pelas proporções; mais ``sentinelas`` de referência, fora da contagem."""
    props = proporcoes or PROPORCOES
    nomes, pesos = list(props), [props[k] for k in props]
    personas = ["conluio"] * conluio + rng.choices(nomes, weights=pesos, k=n - conluio)
    personas += ["sentinela"] * sentinelas
    agentes = []
    for i, per in enumerate(personas):
        # afinidade por tema ~ Dirichlet(0,5): interesses concentrados em poucos temas
        bruto = {t: rng.gammavariate(0.5, 1.0) for t in temas}
        soma = sum(bruto.values()) or 1.0
        afin = {t: v * len(temas) / soma for t, v in bruto.items()}
        agentes.append(Agente(idx=i, persona=per, p=sortear_parametros(rng, per, ajustes), afinidade=afin))
    honestos = [a for a in agentes if a.persona == "assiduo"]
    if conluio and honestos:
        rng.choice(honestos).alvo = True
    return agentes
