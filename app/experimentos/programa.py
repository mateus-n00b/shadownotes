"""Programação oficial da trilha principal do SBRC 2026 (dados/sbrc2026_trilha_principal.txt,
copiada de referencias/st1.txt)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ARQUIVO = Path(__file__).parent / "dados" / "sbrc2026_trilha_principal.txt"
ANO = 2026


@dataclass
class SessaoProg:
    id: str               # ST1 ... ST21, BP
    tema: str             # normalizado (afinidade dos agentes)
    sala: str
    dia: str              # "25/05"
    inicio: float         # epoch (s)
    fim: float
    trabalhos: list[str] = field(default_factory=list)

    @property
    def bloco(self) -> str:
        return f"{self.dia} {datetime.fromtimestamp(self.inicio).strftime('%H:%M')}"


@dataclass
class Bloco:
    chave: str
    dia: str
    inicio: float
    fim: float
    sessoes: list[SessaoProg]


def _tema(nome: str) -> str:
    t = nome.split(" - ")[-1].strip().lower()
    return "best papers" if "best papers" in t else t


def _epoch(dia: str, hora: str) -> float:
    return datetime.strptime(f"{dia}/{ANO} {hora}", "%d/%m/%Y %H:%M").timestamp()


def carregar(arquivo: Path = ARQUIVO) -> list[Bloco]:
    sessoes: list[SessaoProg] = []
    cur, meta, linhas = None, {}, []

    def fechar():
        if cur is None:
            return
        dia = meta["Data"][:5]
        h0, h1 = [x.strip() for x in meta["Horário"].split("-")]
        sessoes.append(SessaoProg(id=cur[0], tema=cur[1], sala=meta["Local"].replace(" (Escola)", ""), dia=dia,
                                  inicio=_epoch(dia, h0), fim=_epoch(dia, h1), trabalhos=linhas[0::2]))

    for bruta in arquivo.read_text(encoding="utf-8").splitlines():
        l = bruta.strip()
        if re.match(r"^(ST\d+ - |Sessão Técnica - )", l):
            fechar()
            cur = ("BP" if l.startswith("Sessão Técnica - ") else l.split(" - ")[0], _tema(l))
            meta, linhas = {}, []
            continue
        if l.startswith("Praia do Forte"):
            fechar()
            cur = None
            continue
        if cur is None:
            continue
        m = re.match(r"^(Data|Horário|Local|Moderador):\s*(.*)", l)
        if m:
            meta[m[1]] = m[2]
        elif l and "Moderador" in meta:
            linhas.append(l)   # título e autores alternam
    fechar()

    blocos: dict[str, Bloco] = {}
    for s in sorted(sessoes, key=lambda x: (x.inicio, x.id)):
        b = blocos.setdefault(s.bloco, Bloco(s.bloco, s.dia, s.inicio, s.fim, []))
        b.sessoes.append(s)
    return list(blocos.values())


def temas(blocos: list[Bloco]) -> list[str]:
    return sorted({s.tema for b in blocos for s in b.sessoes})


def resumo(blocos: list[Bloco]) -> str:
    out = []
    for b in blocos:
        out.append(f"{b.chave}: " + "; ".join(f"{s.id}({len(s.trabalhos)}) {s.sala}" for s in b.sessoes))
    n_s = sum(len(b.sessoes) for b in blocos)
    n_t = sum(len(s.trabalhos) for b in blocos for s in b.sessoes)
    unidades = sum(max(len(s.trabalhos) for s in b.sessoes) for b in blocos)
    out.append(f"{n_s} sessões, {n_t} trabalhos, {len(blocos)} blocos, {unidades} unidades de decaimento")
    return "\n".join(out)


if __name__ == "__main__":
    print(resumo(carregar()))
