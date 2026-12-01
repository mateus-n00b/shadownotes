"""Uso: python3 -m shadownotes_sim [exemplo|ataques|aleatorio|tudo] [opções]"""

import argparse
import sys

from . import cenarios


def main():
    ap = argparse.ArgumentParser(prog="shadownotes_sim",
                                 description="Teste de mesa da jornada criptográfica do ShadowNotes")
    ap.add_argument("cenario", nargs="?", default="tudo",
                    choices=["exemplo", "ataques", "aleatorio", "tudo"])
    ap.add_argument("--variante", choices=["B0", "B1"], default="B1",
                    help="prova de presença sem FHE (B0) ou com PoE-FHE (B1)")
    ap.add_argument("--nivel", type=int, default=1,
                    help="detalhe do trace: 0 resumo, 1 protagonistas, 3 todos")
    ap.add_argument("--participantes", type=int, default=40)
    ap.add_argument("--dias", type=int, default=2)
    ap.add_argument("--sessoes", type=int, default=2, help="sessões por dia")
    ap.add_argument("--trabalhos", type=int, default=4, help="trabalhos por sessão")
    ap.add_argument("--semente", type=int, default=42)
    ap.add_argument("--saida", help="grava o trace num arquivo de texto")
    a = ap.parse_args()

    ok, traces = True, []
    if a.cenario in ("exemplo", "tudo"):
        ok &= cenarios.exemplo_proposta(a.nivel, a.variante)
    if a.cenario in ("ataques", "tudo"):
        ok &= cenarios.ataques(a.nivel)
    if a.cenario in ("aleatorio", "tudo"):
        ok &= cenarios.aleatorio_evento(a.participantes, a.dias, a.sessoes, a.trabalhos,
                                        a.variante, a.semente, nivel=0 if a.nivel < 3 else a.nivel)
    print("\nRESULTADO:", "todas as conferências passaram" if ok else "HÁ FALHAS")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
