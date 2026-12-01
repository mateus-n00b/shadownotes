"""Papéis consumidores (usos depois do evento), hospedados no mesmo processo no piloto.

- Verificador AnonCreds: pede Γ >= mínimo (e, opcionalmente, Γ <= máximo) sem ver Γ.
- Verificador Groth16: contrato de outro evento confere a prova contra a raiz publicada.
- Evento federado: importa textos cifrados cujo hash está numa credencial e
  soma votos ponderados pela reputação, decifrando só o agregado.

Num cenário real cada papel é uma organização com o próprio agente; aqui eles
reutilizam o ACA-Py do evento, e por isso não há ganho de privacidade frente ao
próprio evento nesta demonstração.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
import time

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...comum.zkcli import P
from .. import db as m
from .. import servico as sv
from ..auth import estado
from ..estado import Estado

r = APIRouter()


def _hoje() -> int:
    return int(time.strftime("%Y%m%d"))


async def _ids(st: Estado) -> dict:
    with st.tx() as s:
        ids = sv.cfg(s, "aries")
    if not ids:
        raise sv.Recusado("aries", "cred defs ainda não publicadas", 503)
    return ids


# ---------------------------------------------------------------- AnonCreds

class PredicadoReq(BaseModel):
    minimo: int = Field(ge=0, le=1000)
    maximo: int | None = Field(None, ge=0, le=1000)


@r.post("/api/verificador/anoncreds", tags=["verificador"],
        summary="Cria pedido de prova (Γ ≥ mínimo, opcionalmente Γ ≤ máximo) como convite OOB")
async def anoncreds_pedido(req: PredicadoReq, st: Estado = Depends(estado)):
    ids = await _ids(st)
    restr = [{"cred_def_id": ids["creddef_rep"]}]
    pedidos = [{"name": "Reputação ShadowNotes (mínimo)", "version": "1.0", "nonce": str(secrets.randbits(80)),
                "requested_attributes": {"evento": {"name": "evento", "restrictions": restr}},
                "requested_predicates": {
                    "rep_min": {"name": "reputacao", "p_type": ">=", "p_value": req.minimo, "restrictions": restr},
                    "validade": {"name": "valida_ate", "p_type": ">=", "p_value": _hoje(), "restrictions": restr}}}]
    if req.maximo is not None:  # faixa: segundo pedido na mesma conexão (limitação do ACA-Py 1.2)
        pedidos.append({"name": "Reputação ShadowNotes (máximo)", "version": "1.0", "nonce": str(secrets.randbits(80)),
                        "requested_attributes": {},
                        "requested_predicates": {"rep_max": {"name": "reputacao", "p_type": "<=",
                                                             "p_value": req.maximo, "restrictions": restr}}})
    pedido = pedidos
    o = await st.aries.pedido_oob(pedidos, "Verificador de reputação")
    with st.tx() as s:
        s.add(m.PedidoVerificacao(pedido_id=o["pedido_id"], tipo="predicado", parametros=req.model_dump(),
                                  estado="aguardando-conexao", criado_em=st.agora()))
    return {"pedido_id": o["pedido_id"], "convite_url": o["invitation_url"], "etapas": len(pedido), "pedidos": pedido}


@r.get("/api/verificador/anoncreds/{pedido_id}", tags=["verificador"], summary="Resultado do pedido de prova")
async def anoncreds_resultado(pedido_id: str, st: Estado = Depends(estado)):
    with st.tx() as s:
        if s.get(m.PedidoVerificacao, pedido_id) is None:
            raise sv.Recusado("pedido", "pedido inexistente", 404)
    reg = await st.aries.registro_prova(pedido_id)
    with st.tx() as s:
        p = s.get(m.PedidoVerificacao, pedido_id)
        p.estado, p.verificado, p.revelado = reg["estado"], reg["verificado"], reg["revelado"]
        p.pres_ex_id = reg.get("pres_ex_id") or p.pres_ex_id
        return {"pedido_id": pedido_id, "tipo": p.tipo, "parametros": p.parametros, "estado": p.estado,
                "verificado": p.verificado, "revelado": p.revelado}


# ---------------------------------------------------------------- Groth16 no contrato

class DesafioG16Req(BaseModel):
    tau: int | None = Field(None, ge=0, le=1000)


@r.post("/api/verificador/groth16/desafio", tags=["verificador"],
        summary="Desafio para a prova Groth16 de Γ ≥ τ contra a raiz do contrato")
def groth16_desafio(req: DesafioG16Req, st: Estado = Depends(estado)):
    if not st.cadeia:
        raise sv.Recusado("cadeia", "contrato não configurado", 503)
    d = secrets.randbelow(P - 1) + 1
    tau = req.tau if req.tau is not None else st.prm.tau
    with st.tx() as s:
        s.add(m.DesafioGroth16(desafio=str(d), tau=tau, evento_id=st.cfg.evento_id, criado_em=st.agora()))
    return {"desafio": str(d), "tau": tau, "evento_id": st.cfg.evento_id, **st.cadeia.info()}


class ProvaG16Req(BaseModel):
    desafio: str
    prova: dict = Field(description="{a, b, c} já no formato do verificador Solidity")


@r.post("/api/verificador/groth16", tags=["verificador"],
        summary="Confere a prova no contrato (consumirPredicado) e consome o desafio")
async def groth16_verificar(req: ProvaG16Req, st: Estado = Depends(estado)):
    with st.tx() as s:
        d = s.get(m.DesafioGroth16, req.desafio)
        if d is None or d.resultado is not None:
            raise sv.Recusado("desafio", "desafio desconhecido ou já usado", 401)
        d.resultado = {"estado": "verificando"}
        tau, evento_id = d.tau, d.evento_id
    try:
        res = await st.cadeia.consumir_predicado(evento_id, tau, int(req.desafio), req.prova)
    except Exception as e:
        res = {"aceito": False, "motivo": str(e)[:200]}
    with st.tx() as s:
        s.get(m.DesafioGroth16, req.desafio).resultado = res
    return {"tau": tau, **res}


# ---------------------------------------------------------------- evento federado (FHE)

@r.post("/api/federado/pedido", tags=["evento federado"],
        summary="Pede a credencial ReputacaoCifrada (revela hash_ct, evento e federação)")
async def federado_pedido(st: Estado = Depends(estado)):
    ids = await _ids(st)
    restr = [{"cred_def_id": ids["creddef_ct"]}]
    pedido = {"name": "Reputação cifrada", "version": "1.0", "nonce": str(secrets.randbits(80)),
              "requested_attributes": {"ct": {"names": ["hash_ct", "evento", "federacao"], "restrictions": restr}},
              "requested_predicates": {"validade": {"name": "valida_ate", "p_type": ">=", "p_value": _hoje(),
                                                    "restrictions": restr}}}
    o = await st.aries.pedido_oob([pedido], "Evento federado")
    with st.tx() as s:
        s.add(m.PedidoVerificacao(pedido_id=o["pedido_id"], tipo="cifrada", parametros={},
                                  estado="aguardando-conexao", criado_em=st.agora()))
    return {"pedido_id": o["pedido_id"], "convite_url": o["invitation_url"]}


class ImportarReq(BaseModel):
    pedido_id: str
    ct: str = Field(description="texto cifrado em base64")
    pseudonimo: str | None = Field(None, max_length=32)


@r.post("/api/federado/importar", tags=["evento federado"],
        summary="Importa o texto cifrado se o hash bate com a credencial apresentada")
async def federado_importar(req: ImportarReq, st: Estado = Depends(estado)):
    if not st.fhe:
        raise sv.Recusado("fhe", "serviço FHE não configurado", 503)
    reg = await st.aries.registro_prova(req.pedido_id)
    if reg["estado"] != "done" or not reg["verificado"]:
        raise sv.Recusado("apresentacao", "apresentação da credencial ainda não verificada", 409)
    rev = reg["revelado"]
    if rev.get("federacao") != st.cfg.federacao:
        raise sv.Recusado("federacao", "texto cifrado de outra federação", 403)
    try:
        bruto = base64.b64decode(req.ct, validate=True)
    except binascii.Error:
        raise sv.Recusado("ct", "texto cifrado não está em base64")
    h = hashlib.sha256(bruto).hexdigest()
    if h != rev.get("hash_ct"):
        raise sv.Recusado("hash", "hash do texto cifrado não confere com a credencial", 403)
    with st.tx() as s:
        p = s.get(m.PedidoVerificacao, req.pedido_id)
        if p is None or p.tipo != "cifrada":
            raise sv.Recusado("pedido", "pedido inexistente", 404)
        if s.get(m.VotoFederado, h):
            raise sv.Recusado("repetido", "texto cifrado já importado neste evento", 409)
        if s.scalar(select(m.VotoFederado).where(m.VotoFederado.pedido_id == req.pedido_id)):
            raise sv.Recusado("repetido", "esta apresentação já foi usada", 409)
        pseud = req.pseudonimo or f"fed-{secrets.token_hex(3)}"
        if s.scalar(select(m.VotoFederado).where(m.VotoFederado.pseudonimo == pseud)):
            raise sv.Recusado("pseudonimo", "pseudônimo em uso", 409)
        s.add(m.VotoFederado(hash_ct=h, pseudonimo=pseud, ct=req.ct, pedido_id=req.pedido_id, em=st.agora()))
    return {"pseudonimo": pseud, "hash_ct": h, "evento_origem": rev.get("evento")}


@r.get("/api/federado", tags=["evento federado"], summary="Participantes com reputação importada (sem valores)")
def federado_lista(st: Estado = Depends(estado)):
    with st.tx() as s:
        return {"participantes": [{"pseudonimo": v.pseudonimo, "hash_ct": v.hash_ct[:16]}
                                  for v in s.scalars(select(m.VotoFederado))],
                "min_votantes": st.cfg.min_votantes_federado}


class PlacarReq(BaseModel):
    pseudonimos: list[str] = Field(min_length=1)


@r.post("/api/federado/placar", tags=["evento federado"],
        summary="Soma cifrada das reputações dos votantes; decifra só o agregado (mínimo de votantes)")
async def federado_placar(req: PlacarReq, st: Estado = Depends(estado)):
    votantes = sorted(set(req.pseudonimos))
    if len(votantes) < st.cfg.min_votantes_federado:
        raise sv.Recusado("minimo", f"agregado com {len(votantes)} votante(s): abaixo do mínimo de "
                                    f"{st.cfg.min_votantes_federado}, não é decifrado", 409)
    with st.tx() as s:
        cts = []
        for p in votantes:
            v = s.scalar(select(m.VotoFederado).where(m.VotoFederado.pseudonimo == p))
            if v is None:
                raise sv.Recusado("pseudonimo", f"{p} não importou reputação", 404)
            cts.append(v.ct)
    soma = await st.fhe.somar(cts)
    info = await st.fhe.info()
    valor = await st.fhe.decifrar(soma["ct"], list(range(info["membros"])))
    return {"votantes": len(votantes), "soma_ponderada": valor, "hash_agregado": soma["hash_ct"]}
