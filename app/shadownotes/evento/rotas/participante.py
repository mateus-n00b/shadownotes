"""Inscrição, credenciamento, sessão do portal e participação nas apresentações."""
from __future__ import annotations

import secrets
from typing import Literal

import jwt as pyjwt
from fastapi import APIRouter, Depends
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...comum.didauth import ErroDidAuth, chave_de_did_key, verificar_jws
from ...comum.zkcli import P
from .. import db as m
from .. import servico as sv
from ..auth import COOKIE, DURACAO_SESSAO, cid_obrigatorio, cid_opcional, emitir_cookie, estado
from ..estado import Estado

r = APIRouter()


# ---------------------------------------------------------------- sistema de inscrição

class InscricaoReq(BaseModel):
    codigo: str = Field(min_length=4, max_length=64, description="código de convite de uso único")
    did: str = Field(description="DID do agente do participante (did:key Ed25519)")


@r.post("/api/inscricao", tags=["inscrição"], summary="Troca um código de convite por um JWT atrelado ao DID")
def inscricao(req: InscricaoReq, st: Estado = Depends(estado)):
    try:
        chave_de_did_key(req.did)
    except ErroDidAuth as e:
        raise sv.Recusado("did", str(e))
    t = st.agora()
    with st.tx() as s:
        conv = s.get(m.Convite, sv.sha(req.codigo.strip().upper()))
        if conv is None or conv.usado_em is not None:
            raise sv.Recusado("convite", "código de convite inválido ou já usado", 403)
        conv.usado_em = t
    claims = {"iss": st.cfg.inscricao_iss, "aud": st.cfg.evento_id, "jti": secrets.token_hex(16),
              "iat": int(t), "exp": int(t + st.cfg.inscricao_validade_s), "cnf": {"kid": req.did}}
    return {"jwt": pyjwt.encode(claims, st.cfg.segredo_inscricao, algorithm="HS256"), "expira_em": claims["exp"]}


# ---------------------------------------------------------------- DID-auth e credenciamento

class DesafioReq(BaseModel):
    finalidade: Literal["credenciamento", "login", "abertura"]


@r.post("/api/didauth/desafio", tags=["credenciamento"], summary="Desafio de uso único para a carteira assinar")
async def desafio(req: DesafioReq, st: Estado = Depends(estado)):
    t = st.agora()
    dados, convite = None, None
    if req.finalidade == "credenciamento":
        convite = await st.aries.convite(f"{st.cfg.evento_nome}")
        dados = {"invi_msg_id": convite["invi_msg_id"]}
    with st.tx() as s:
        if req.finalidade == "credenciamento":
            sv.exigir_fase(s, "inscricao", "andamento")
        v = sv.novo_desafio(s, req.finalidade, t, 300, dados)
    out = {"desafio": v, "aud": st.cfg.evento_id, "expira_em": t + 300}
    if convite:
        out["convite"] = convite
    return out


class CredenciamentoReq(BaseModel):
    jwt: str = Field(description="JWT de inscrição (cnf.kid = DID do agente)")
    jws: str = Field(description="JWS EdDSA do agente sobre {desafio, aud, invi_msg_id, c_id}")
    c_id: str = Field(description="compromisso de conta C_id = Poseidon(sid), decimal")


@r.post("/api/credenciamento", tags=["credenciamento"], summary="Cria a conta: JWT + posse do DID + conexão DIDComm")
async def credenciamento(req: CredenciamentoReq, st: Estado = Depends(estado)):
    try:
        claims = pyjwt.decode(req.jwt, st.cfg.segredo_inscricao, algorithms=["HS256"],
                              audience=st.cfg.evento_id, issuer=st.cfg.inscricao_iss,
                              options={"require": ["exp", "iat", "jti", "aud", "iss"],
                                       "verify_exp": False, "verify_iat": False})
    except pyjwt.PyJWTError as e:
        raise sv.Recusado("jwt", f"JWT de inscrição inválido: {e}", 401)
    # validade conferida com o relógio do servidor (o mesmo das janelas de QR)
    if not (claims["iat"] - 60 <= st.agora() <= claims["exp"]):
        raise sv.Recusado("jwt", "JWT de inscrição expirado ou emitido no futuro", 401)
    did = (claims.get("cnf") or {}).get("kid")
    try:
        corpo, did_jws = verificar_jws(req.jws, did_esperado=did)
    except ErroDidAuth as e:
        raise sv.Recusado("posse_did", f"o agente não provou posse do DID do JWT: {e}", 401)
    if corpo.get("aud") != st.cfg.evento_id or corpo.get("c_id") != req.c_id:
        raise sv.Recusado("jws", "JWS de outro evento ou de outro compromisso", 401)
    try:
        c_id = int(req.c_id)
        assert 0 < c_id < P
    except Exception:
        raise sv.Recusado("c_id", "C_id fora do campo")
    t = st.agora()
    with st.tx() as s:
        d = s.get(m.Desafio, corpo.get("desafio", ""))
        if d is None or d.finalidade != "credenciamento" or d.usado_em or t > d.expira_em:
            raise sv.Recusado("desafio", "desafio inválido, usado ou expirado", 401)
        invi = (d.dados or {}).get("invi_msg_id")
        if corpo.get("invi_msg_id") != invi:
            raise sv.Recusado("conexao", "o JWS não corresponde ao convite deste desafio", 401)
    # espera a conexão DIDComm aberta pela carteira (fora da transação)
    conn_id = await st.aries.conexao_do_convite(invi)
    if not conn_id:
        raise sv.Recusado("conexao", "a carteira não abriu a conexão DIDComm com o evento", 409)
    with st.tx() as s:
        sv.exigir_fase(s, "inscricao", "andamento")
        sv.consumir_desafio(s, corpo["desafio"], "credenciamento", t)
        if s.get(m.JtiUsado, claims["jti"]):
            raise sv.Recusado("jti", "JWT de inscrição já utilizado", 409)
        s.add(m.JtiUsado(jti=claims["jti"], em=t))
        conta = sv.criar_conta(s, st.prm, did_jws, req.c_id, conn_id, t)
        return {"cid": conta.cid, "grupo": conta.grupo, "conexao": conn_id}


# ---------------------------------------------------------------- sessão do portal (login pela carteira)

class JwsReq(BaseModel):
    jws: str


def _conta_por_jws(s, st: Estado, jws: str, finalidade: str) -> m.Conta:
    try:
        corpo, did = verificar_jws(jws)
    except ErroDidAuth as e:
        raise sv.Recusado("did_auth", str(e), 401)
    if corpo.get("aud") != st.cfg.evento_id:
        raise sv.Recusado("did_auth", "JWS de outro evento", 401)
    sv.consumir_desafio(s, corpo.get("desafio", ""), finalidade, st.agora())
    conta = s.scalar(select(m.Conta).where(m.Conta.did == did))
    if conta is None:
        raise sv.Recusado("conta", "DID não credenciado neste evento", 404)
    return conta


@r.post("/api/sessao/carteira", tags=["sessão"], summary="Login iniciado pela carteira: devolve um link de uso único")
def sessao_carteira(req: JwsReq, st: Estado = Depends(estado)):
    with st.tx() as s:
        conta = _conta_por_jws(s, st, req.jws, "login")
        codigo = sv.novo_desafio(s, "entrar", st.agora(), 120, {"cid": conta.cid})
    return {"codigo": codigo, "url": f"{st.cfg.portal_url}/entrar?c={codigo}"}


@r.get("/entrar", tags=["sessão"], summary="Consome o link de uso único e grava o cookie de sessão")
def entrar(c: str, st: Estado = Depends(estado)):
    with st.tx() as s:
        d = sv.consumir_desafio(s, c, "entrar", st.agora())
        cid = d.dados["cid"]
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE, emitir_cookie(st, cid), max_age=DURACAO_SESSAO, httponly=True, samesite="lax")
    return resp


@r.post("/api/sessao/sair", tags=["sessão"])
def sair():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


@r.get("/api/eu", tags=["participante"], summary="Tela da conta (o servidor decide o que cada grupo vê)")
def eu(cid: str = Depends(cid_obrigatorio), st: Estado = Depends(estado)):
    with st.tx() as s:
        return sv.tela(s, st.prm, s.get(m.Conta, cid))


class CifrarReq(BaseModel):
    cifrar: bool


@r.post("/api/eu/cifrar", tags=["participante"], summary="Opta por receber textos cifrados da federação no encerramento")
def optar_cifrar(req: CifrarReq, cid: str = Depends(cid_obrigatorio), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.exigir_fase(s, "inscricao", "andamento")
        s.get(m.Conta, cid).cifrar = req.cifrar
    return {"cifrar": req.cifrar}


# ---------------------------------------------------------------- programação e participação

@r.get("/api/programacao", tags=["participante"], summary="Sessões, apresentações e estado de cada uma")
def programacao(st: Estado = Depends(estado)):
    t = st.agora()
    with st.tx() as s:
        out = []
        for ses in s.scalars(select(m.Sessao).order_by(m.Sessao.dia, m.Sessao.id)):
            j = sv.janela_ativa(s, ses.id, t)
            out.append({"id": ses.id, "nome": ses.nome, "sala": ses.sala, "dia": ses.dia,
                        "janela_aberta": bool(j), "janela_fim": j.fim if j else None,
                        "apresentacoes": [{"id": a.id, "ordem": a.ordem, "titulo": a.titulo, "estado": a.estado}
                                          for a in sv.apresentacoes(s, ses.id)]})
        return {"fase": sv.fase(s), "dia": sv.cfg(s, "dia", 1), "sessoes": out, "agora": t}


@r.get("/api/apresentacoes/{pid}", tags=["participante"], summary="Apresentação e feed de notas e perguntas")
def apresentacao(pid: str, cid: str | None = Depends(cid_opcional), st: Estado = Depends(estado)):
    with st.tx() as s:
        a = s.get(m.Apresentacao, pid)
        if a is None:
            raise sv.Recusado("apresentacao", "apresentação inexistente", 404)
        conta = s.get(m.Conta, cid) if cid else None
        out = {"id": a.id, "titulo": a.titulo, "sessao": a.sessao_id, "estado": a.estado, "resumo": a.resumo,
               "itens": sv.feed(s, pid, conta)}
        if conta:
            out["leu"] = sv.leu(s, pid, conta.cid)
            out["janelas_lidas"] = len(sv.janelas_lidas(s, pid, conta))
            out["na_sessao"] = conta.sessao_corrente == a.sessao_id
        return out


class LeituraReq(BaseModel):
    nonce: str | None = Field(None, max_length=32, description="nonce do QR (vem na URL /l/{nonce})")
    codigo: str | None = Field(None, max_length=8, description="código curto digitável")
    confirmar_mudanca: bool = False


@r.post("/api/leituras", tags=["presença"], summary="Registra a leitura do QR rotativo (ou do código curto)")
def leitura(req: LeituraReq, cid: str = Depends(cid_obrigatorio), st: Estado = Depends(estado)):
    if not req.nonce and not req.codigo:
        raise sv.Recusado("leitura", "informe o nonce ou o código")
    with st.tx() as s:
        return sv.registrar_leitura(s, st.prm, s.get(m.Conta, cid), st.agora(), req.nonce, req.codigo,
                                    req.confirmar_mudanca)


class ItemReq(BaseModel):
    tipo: Literal["nota", "pergunta"]
    texto: str = Field(min_length=1, max_length=500)


@r.post("/api/apresentacoes/{pid}/itens", tags=["participante"], summary="Publica nota ou pergunta anônima")
def publicar(pid: str, req: ItemReq, cid: str = Depends(cid_obrigatorio), st: Estado = Depends(estado)):
    with st.tx() as s:
        it = sv.publicar(s, st.prm, st.cfg.segredo_sessao, s.get(m.Conta, cid), pid, req.tipo, req.texto, st.agora())
        return {"id": it.id, "pseudonimo": it.pseudonimo}


class AvaliacaoReq(BaseModel):
    sinal: Literal["voto", "sinalizar"] = "voto"


@r.post("/api/itens/{item_id}/avaliacoes", tags=["participante"], summary="Vota ou sinaliza um item")
def avaliar(item_id: str, req: AvaliacaoReq, cid: str = Depends(cid_obrigatorio), st: Estado = Depends(estado)):
    with st.tx() as s:
        sv.avaliar(s, s.get(m.Conta, cid), item_id, req.sinal, st.agora())
    return {"ok": True}

