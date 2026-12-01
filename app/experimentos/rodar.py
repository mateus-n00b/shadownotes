"""Executa cenários × sementes em paralelo e agrega os resultados.

    uv run python -m experimentos.rodar --cenarios trabalho,dia12,dia10 --sementes 30 --procs 6
    uv run python -m experimentos.rodar --cenarios trabalho --sementes 10 --set conluio=10 --set quorum_min=5

Saída em experimentos/resultados/<rótulo>/: por_semente.csv, resumo.json e resumo.md.
"""
from __future__ import annotations

import argparse
import csv
import dataclasses
import json
import math
import statistics
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from .simulacao import Cenario, simular

RESULTADOS = Path(__file__).parent / "resultados"

CENARIOS: dict[str, dict] = {
    "trabalho": dict(decaimento="trabalho"),
    "dia12": dict(decaimento="dia", p_dia=12),     # calibração da proposta v4
    "dia10": dict(decaimento="dia", p_dia=10),     # média real do SBRC 2026 (40 trabalhos assistíveis em 4 dias)
}

PERSONAS_TAB = ["assiduo", "curador", "rotativo", "passivo", "sai_meio", "troll", "conluio", "cacador", "sentinela"]
METRICAS = ["auc_troll", "auc_maliciosos", "troll_abaixo_tau", "troll_dia_queda_medio", "honestos_abaixo_tau",
            "alvo_delta", "assiduo_delta_sem_alvo", "alvo_itens_sinalizados", "itens_sinalizados_assiduo",
            "cacador_presencas_por_agente", "descartadas", "itens", "lotacao_media", "lotacao_max",
            "recusa_sem_confirmacao", "recusa_deslocamento", "segundos"]


def _valor(txt: str):
    for conv in (int, float):
        try:
            return conv(txt)
        except ValueError:
            pass
    return txt


def _tarefa(args):
    cen, semente = args
    return simular(cen, semente)


def estat(xs: list[float]) -> dict:
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"media": None, "dp": None, "ic95": None, "n": 0}
    media = statistics.fmean(xs)
    dp = statistics.stdev(xs) if len(xs) > 1 else 0.0
    return {"media": media, "dp": dp, "ic95": 1.96 * dp / math.sqrt(len(xs)), "n": len(xs)}


def _fmt(e: dict, casas=1) -> str:
    if e["media"] is None:
        return "–"
    return f"{e['media']:.{casas}f} ± {e['ic95']:.{casas}f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cenarios", default="trabalho,dia12,dia10")
    ap.add_argument("--sementes", type=int, default=30)
    ap.add_argument("--semente-inicial", type=int, default=1)
    ap.add_argument("--procs", type=int, default=6)
    ap.add_argument("--set", action="append", default=[], help="campo do Cenario=valor (vale para todos)")
    ap.add_argument("--rotulo", default=None)
    a = ap.parse_args()

    extra = {k: _valor(v) for k, v in (x.split("=", 1) for x in a.set)}
    nomes = a.cenarios.split(",")
    cens = {n: Cenario(nome=n, **{**CENARIOS.get(n, {}), **extra}) for n in nomes}
    sementes = list(range(a.semente_inicial, a.semente_inicial + a.sementes))
    rotulo = a.rotulo or datetime.now().strftime("%Y%m%d-%H%M%S")
    saida = RESULTADOS / rotulo
    saida.mkdir(parents=True, exist_ok=True)

    tarefas = [(cens[n], s) for n in nomes for s in sementes]
    print(f"{len(tarefas)} repetições ({len(nomes)} cenários × {len(sementes)} sementes) em {a.procs} processos")
    t0 = time.time()
    linhas = []
    with ProcessPoolExecutor(a.procs) as ex:
        futuros = [ex.submit(_tarefa, t) for t in tarefas]
        for i, f in enumerate(as_completed(futuros), 1):
            linhas.append(f.result())
            if i % max(1, len(tarefas) // 20) == 0 or i == len(tarefas):
                print(f"  {i}/{len(tarefas)} ({time.time() - t0:.0f} s)", flush=True)
    linhas.sort(key=lambda r: (r["cenario"], r["semente"]))

    campos = sorted({k for r in linhas for k in r})
    with open(saida / "por_semente.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=campos)
        w.writeheader()
        w.writerows(linhas)

    resumo = {}
    for n in nomes:
        rs = [r for r in linhas if r["cenario"] == n]
        resumo[n] = {"cenario": dataclasses.asdict(cens[n]), "lam": rs[0]["lam"],
                     "metricas": {k: estat([r.get(k) for r in rs]) for k in campos
                                  if all(isinstance(r.get(k), (int, float, type(None))) for r in rs)}}
    (saida / "resumo.json").write_text(json.dumps(resumo, indent=1, ensure_ascii=False))

    md = [f"# Experimento {rotulo}", "",
          f"{len(sementes)} sementes por cenário (média ± IC95). Extra: `{extra or '—'}`.", ""]
    md += ["## Γ final por persona (Γ0 → Γf)", "",
           "| Persona | " + " | ".join(f"{n} (λ={resumo[n]['lam']}‰)" for n in nomes) + " |",
           "|---|" + "---|" * len(nomes)]
    for p in PERSONAS_TAB:
        cel = []
        for n in nomes:
            mm = resumo[n]["metricas"]
            if f"gf_{p}" not in mm:
                cel.append("–")
                continue
            cel.append(f"{mm[f'g0_{p}']['media']:.0f} → {_fmt(mm[f'gf_{p}'], 0)} (boa {mm[f'boa_{p}']['media']:.0%})")
        md.append(f"| {p} | " + " | ".join(cel) + " |")
    md += ["", "## Trajetória por dia (fim de cada dia)", "",
           "| Persona | Cenário | Dia 1 | Dia 2 | Dia 3 | Dia 4 |", "|---|---|---|---|---|---|"]
    for p in ("sentinela", "assiduo", "passivo", "troll"):
        for n in nomes:
            mm = resumo[n]["metricas"]
            if f"g_dia1_{p}" in mm:
                md.append(f"| {p} | {n} | " + " | ".join(_fmt(mm[f"g_dia{d}_{p}"], 0) for d in (1, 2, 3, 4)) + " |")
    md += ["", "## Métricas", "", "| Métrica | " + " | ".join(nomes) + " |", "|---|" + "---|" * len(nomes)]
    for k in METRICAS:
        casas = 3 if k.startswith(("auc", "troll_abaixo", "honestos")) else 1
        md.append(f"| {k} | " + " | ".join(_fmt(resumo[n]["metricas"].get(k, {"media": None}), casas)
                                           for n in nomes) + " |")
    (saida / "resumo.md").write_text("\n".join(md) + "\n")
    print(f"resultados em {saida} ({time.time() - t0:.0f} s)")
    print("\n".join(md))


if __name__ == "__main__":
    main()
