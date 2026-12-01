"""Webhooks do ACA-Py do evento (--webhook-url http://.../webhooks/<segredo>)."""
from __future__ import annotations

import hmac
import logging

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from .. import db as m
from .. import servico as sv
from ..auth import estado
from ..estado import Estado
from ..integracoes import revelados

r = APIRouter()
log = logging.getLogger("shadownotes.webhooks")


@r.post("/webhooks/{segredo}/topic/{topico}/", tags=["webhooks"], include_in_schema=True,
        summary="Eventos do ACA-Py: conexões, emissões e verificações")
async def webhook(segredo: str, topico: str, request: Request, st: Estado = Depends(estado)):
    if not hmac.compare_digest(segredo, st.cfg.segredo_webhook):
        raise sv.Recusado("webhook", "segredo inválido", 403)
    corpo = await request.json()
    with st.tx() as s:
        if topico == "issue_credential_v2_0":
            e = s.scalar(select(m.Emissao).where(m.Emissao.cred_ex_id == corpo.get("cred_ex_id")))
            if e:
                e.estado = corpo.get("state", e.estado)
        elif topico == "present_proof_v2_0":
            p = s.scalar(select(m.PedidoVerificacao).where(
                m.PedidoVerificacao.pres_ex_id == corpo.get("pres_ex_id", "")))
            if p:
                p.estado = corpo.get("state", p.estado)
                if corpo.get("verified") is not None:
                    p.verificado = corpo.get("verified") == "true"
                rev = revelados(corpo)
                if rev:
                    p.revelado = rev
        elif topico == "connections" and corpo.get("state") == "active":
            log.info("conexão ativa %s", corpo.get("connection_id"))
    return {}
