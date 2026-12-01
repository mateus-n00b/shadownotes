"""Painel do coordenador de sessão e tela do projetor."""
from __future__ import annotations

import io

import segno
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select

from .. import db as m
from .. import servico as sv
from ..auth import estado, token_sessao
from ..estado import Estado

r = APIRouter()


def _qr_svg(url: str) -> str:
    buf = io.BytesIO()
    segno.make(url, error="m").save(buf, kind="svg", scale=10, border=2, xmldecl=False, svgns=True)
    return buf.getvalue().decode()


def _estado_sessao(s, st: Estado, sid: str) -> dict:
    t = st.agora()
    j = sv.janela_ativa(s, sid, t)
    janela = None
    if j:
        leitores = s.scalar(select(func.count(func.distinct(m.Leitura.cid))).where(m.Leitura.janela_id == j.id))
        janela = {"id": j.id, "tipo": j.tipo, "fim": j.fim, "leitores": leitores}
    aps = []
    for a in sv.apresentacoes(s, sid):
        n_itens = s.scalar(select(func.count()).where(m.Item.apresentacao_id == a.id))
        aps.append({"id": a.id, "ordem": a.ordem, "titulo": a.titulo, "estado": a.estado, "itens": n_itens,
                    "presentes_ate_agora": len(sv.presentes(s, a.id)), "resumo": a.resumo})
    return {"sessao": sid, "fase": sv.fase(s), "agora": t, "janela": janela, "apresentacoes": aps}


@r.get("/api/coord/{sid}", tags=["coordenador"], summary="Estado da sessão para o coordenador")
def coord_estado(sid: str, token: str = Depends(token_sessao), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.autorizar_sessao(s, sid, token, "coordenador")
        return _estado_sessao(s, st, sid)


class TrocaReq(BaseModel):
    fecha: str | None = None
    abre: str | None = None


@r.post("/api/coord/{sid}/troca", tags=["coordenador"],
        summary="Abre a janela da troca de apresentador (encerramento de um trabalho e abertura do próximo)")
def coord_troca(sid: str, req: TrocaReq, token: str = Depends(token_sessao), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.autorizar_sessao(s, sid, token, "coordenador")
        j = sv.abrir_troca(s, st.prm, sid, req.fecha, req.abre, st.agora())
        return {"janela": j.id, "inicio": j.inicio, "fim": j.fim, "nonces": len(j.rotacoes)}


class ApresentacaoReq(BaseModel):
    apresentacao: str


@r.post("/api/coord/{sid}/surpresa", tags=["coordenador"], summary="Verificação surpresa durante a palestra")
def coord_surpresa(sid: str, req: ApresentacaoReq, token: str = Depends(token_sessao), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.autorizar_sessao(s, sid, token, "coordenador")
        j = sv.abrir_surpresa(s, st.prm, sid, req.apresentacao, st.agora())
        return {"janela": j.id, "fim": j.fim}


@r.post("/api/coord/{sid}/perguntas", tags=["coordenador"], summary="Fecha publicações e projeta o Top N")
def coord_perguntas(sid: str, req: ApresentacaoReq, token: str = Depends(token_sessao), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.autorizar_sessao(s, sid, token, "coordenador")
        a = s.get(m.Apresentacao, req.apresentacao)
        if not a or a.sessao_id != sid:
            raise sv.Recusado("apresentacao", "apresentação de outra sessão", 404)
        return {"top": sv.projetar_perguntas(s, st.prm, req.apresentacao, st.agora())}


@r.get("/api/projetor/{sid}", tags=["projetor"], summary="QR vigente (SVG), código curto e Top N para o telão")
def projetor(sid: str, token: str = Depends(token_sessao), st: Estado = Depends(estado)):
    t = st.agora()
    with st.tx() as s:
        ses = sv.autorizar_sessao(s, sid, token, "projetor")
        qr = sv.qr_atual(s, sid, t)
        if qr:
            qr["url"] = f"{st.cfg.portal_url}/l/{qr['nonce']}"
            qr["svg"] = _qr_svg(qr["url"])
        atual = next((a for a in sv.apresentacoes(s, sid) if a.estado in ("aberta", "perguntas")), None)
        top = []
        if atual and atual.estado == "perguntas":
            top = [x for x in sv.feed(s, atual.id, None) if x["top"]]
        return {"sessao": sid, "nome": ses.nome, "sala": ses.sala, "agora": t, "qr": qr,
                "apresentacao": {"id": atual.id, "titulo": atual.titulo, "estado": atual.estado} if atual else None,
                "top": top}
