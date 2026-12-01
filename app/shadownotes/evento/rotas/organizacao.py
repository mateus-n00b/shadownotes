"""Organizador do evento, informações públicas e entrega da abertura à carteira."""
from __future__ import annotations

import asyncio
import logging
import secrets
from collections import Counter
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .. import db as m
from .. import servico as sv
from ..auth import estado, organizador
from ..encerramento import emitir_credenciais, encerrar_evento
from ..estado import Estado
from .participante import JwsReq, _conta_por_jws

r = APIRouter()
log = logging.getLogger("shadownotes.org")
ORG = [Depends(organizador)]


# ---------------------------------------------------------------- público

@r.get("/api/evento", tags=["público"], summary="Metadados públicos: emissor, cred defs, contrato, raiz e regra")
def evento(st: Estado = Depends(estado)):
    with st.tx() as s:
        return {"evento_id": st.cfg.evento_id, "nome": st.cfg.evento_nome, "fase": sv.fase(s),
                "dia": sv.cfg(s, "dia", 1), "aries": sv.cfg(s, "aries"), "raiz": sv.cfg(s, "raiz"),
                "contrato": st.cadeia.info() if st.cadeia else None,
                "federacao": st.cfg.federacao if st.fhe else None,
                "parametros": st.prm.regra(), "regra_hash": "0x" + st.prm.hash().hex()}


@r.get("/saude", tags=["público"])
def saude():
    return {"ok": True}


# ---------------------------------------------------------------- organizador

class ConvitesReq(BaseModel):
    quantidade: int = Field(ge=1, le=1000)


@r.post("/api/org/convites", tags=["organizador"], dependencies=ORG,
        summary="Gera códigos de convite de uso único (exibidos uma única vez)")
def convites(req: ConvitesReq, st: Estado = Depends(estado)):
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codigos = ["".join(secrets.choice(alfabeto) for _ in range(8)) for _ in range(req.quantidade)]
    with st.tx() as s:
        for c in codigos:
            s.add(m.Convite(codigo_hash=sv.sha(c), criado_em=st.agora()))
    return {"codigos": codigos}


class SessaoReq(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,16}$")
    nome: str
    sala: str
    dia: int = 1
    bloco: str | None = Field(None, max_length=64,
                              description="horário da programação; sessões paralelas usam o mesmo bloco")
    apresentacoes: list[str] = Field(min_length=1, max_length=20)


@r.post("/api/org/sessoes", tags=["organizador"], dependencies=ORG,
        summary="Cria sessão e trabalhos; devolve os links do coordenador e do projetor")
def criar_sessao(req: SessaoReq, st: Estado = Depends(estado)):
    with st.tx() as s:
        tc, tp = sv.criar_sessao(s, req.id, req.nome, req.sala, req.dia, req.apresentacoes, req.bloco)
    base = st.cfg.portal_url
    return {"sessao": req.id, "token_coordenador": tc, "token_projetor": tp,
            "link_coordenador": f"{base}/coordenador/{req.id}?token={tc}",
            "link_projetor": f"{base}/projetor/{req.id}?token={tp}"}


class FaseReq(BaseModel):
    fase: Literal["andamento"]


@r.post("/api/org/fase", tags=["organizador"], dependencies=ORG, summary="Inicia o evento (inscricao → andamento)")
def mudar_fase(req: FaseReq, st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.exigir_fase(s, "inscricao")
        sv.set_cfg(s, "fase", req.fase)
    return {"fase": req.fase}


@r.post("/api/org/virar-dia", tags=["organizador"], dependencies=ORG,
        summary="Virada de dia: decaimento proporcional em todas as contas")
def virar_dia(st: Estado = Depends(estado)):
    with st.tx() as s:
        n = sv.virar_dia(s, st.prm, st.agora())
        return {"dia": sv.cfg(s, "dia"), "contas": n}


@r.post("/api/org/encerrar-evento", tags=["organizador"], dependencies=ORG, status_code=202,
        summary="Encerra o evento: raiz no contrato e emissão das credenciais (em segundo plano)")
async def encerrar(st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.exigir_fase(s, "andamento")
    tarefa = st.tarefas.get("encerramento")
    if tarefa and not tarefa.done():
        raise sv.Recusado("em_andamento", "encerramento já em andamento", 409)

    async def rodar():
        try:
            await encerrar_evento(st)
        except Exception as e:
            log.exception("encerramento falhou")
            with st.tx() as s:
                atual = sv.cfg(s, "encerramento", {}) or {}
                atual["falha"] = str(e)[:300]
                sv.set_cfg(s, "encerramento", atual)

    st.tarefas["encerramento"] = asyncio.create_task(rodar())
    return {"iniciado": True}


@r.get("/api/org/encerramento", tags=["organizador"], dependencies=ORG, summary="Progresso do encerramento")
def progresso(st: Estado = Depends(estado)):
    with st.tx() as s:
        return {"fase": sv.fase(s), **(sv.cfg(s, "encerramento", {}) or {})}


@r.post("/api/org/reemitir", tags=["organizador"], dependencies=ORG,
        summary="Reemite credenciais que faltaram (idempotente)")
async def reemitir(st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.exigir_fase(s, "encerrado")
    return await emitir_credenciais(st)


@r.get("/api/org/painel", tags=["organizador"], dependencies=ORG, summary="Indicadores do evento e do experimento")
def painel(st: Estado = Depends(estado)):
    with st.tx() as s:
        contas = list(s.scalars(select(m.Conta)))
        recusas = Counter(r.motivo for r in s.scalars(select(m.Recusa)))
        aps = [{"id": a.id, "estado": a.estado, **(a.resumo or {})}
               for a in s.scalars(select(m.Apresentacao).order_by(m.Apresentacao.sessao_id, m.Apresentacao.ordem))]
        emissoes = Counter((e.tipo, e.estado) for e in s.scalars(select(m.Emissao)))
        return {
            "fase": sv.fase(s), "dia": sv.cfg(s, "dia", 1),
            "contas": len(contas), "grupos": Counter(c.grupo for c in contas),
            "com_conexao": sum(1 for c in contas if c.conn_id), "optaram_cifrar": sum(1 for c in contas if c.cifrar),
            "convites": {"total": s.scalar(select(func.count()).select_from(m.Convite)),
                         "usados": s.scalar(select(func.count()).where(m.Convite.usado_em.is_not(None)))},
            "leituras": s.scalar(select(func.count()).select_from(m.Leitura)),
            "leituras_por_codigo": s.scalar(select(func.count()).where(m.Leitura.via == "codigo")),
            "recusas": dict(recusas), "mudancas_de_sala": s.scalar(select(func.count()).select_from(m.Mudanca)),
            "itens": s.scalar(select(func.count()).select_from(m.Item)),
            "avaliacoes": s.scalar(select(func.count()).select_from(m.Avaliacao)),
            "apresentacoes": aps,
            "reputacao": {"media": round(sum(c.g for c in contas) / len(contas), 1) if contas else None,
                          "boa": sum(1 for c in contas if c.g >= st.prm.tau)},
            "emissoes": {f"{t}:{e}": n for (t, e), n in emissoes.items()},
        }


@r.get("/api/org/metricas", tags=["organizador"], dependencies=ORG,
       summary="Exportação pseudonimizada para a análise do experimento")
def metricas(st: Estado = Depends(estado)):
    with st.tx() as s:
        return {
            "parametros": st.prm.regra(),
            "contas": [{"cid": c.cid, "grupo": c.grupo, "g0": c.g0, "g": c.g, "mudancas": c.mudancas,
                        "cifrar": c.cifrar} for c in s.scalars(select(m.Conta))],
            "historico": [{"cid": h.cid, "ref": h.ref, "antes": h.g_antes, "depois": h.g_depois, "det": h.detalhes,
                           "em": h.em} for h in s.scalars(select(m.Historico).order_by(m.Historico.id))],
            "leituras": [{"cid": x.cid, "janela": x.janela_id, "sessao": x.sessao_id, "estadia": x.estadia,
                          "em": x.em, "via": x.via} for x in s.scalars(select(m.Leitura))],
            "recusas": [{"cid": x.cid, "motivo": x.motivo, "em": x.em} for x in s.scalars(select(m.Recusa))],
            "apresentacoes": [{"id": a.id, "sessao": a.sessao_id, "aberta_em": a.aberta_em,
                               "encerrada_em": a.encerrada_em, "resumo": a.resumo}
                              for a in s.scalars(select(m.Apresentacao))],
        }


# ---------------------------------------------------------------- carteira (DID-auth)

@r.post("/api/carteira/abertura", tags=["carteira"],
        summary="Entrega em privado a abertura (Γ, s, caminho) e os textos cifrados da conta")
def abertura(req: JwsReq, st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.exigir_fase(s, "encerrado")
        conta = _conta_por_jws(s, st, req.jws, "abertura")
        ab = s.get(m.Abertura, conta.cid)
        if ab is None:
            raise sv.Recusado("abertura", "abertura ainda não disponível", 404)
        ab.entregue_em = st.agora()
        cts = [{"hash_ct": x.hash_ct, "ct": x.ct}
               for x in s.scalars(select(m.TextoCifrado).where(m.TextoCifrado.cid == conta.cid))]
        raiz = sv.cfg(s, "raiz", {})
        return {"evento_id": st.cfg.evento_id, "g": ab.g, "s": ab.s, "indice": ab.indice, "irmaos": ab.irmaos,
                "bits": ab.bits, "raiz": raiz.get("raiz"), "publicacao": raiz.get("publicacao"),
                "contrato": st.cadeia.info() if st.cadeia else None, "textos_cifrados": cts,
                "federacao": st.cfg.federacao}
