"""Autenticação do portal: cookie de sessão do participante, chave do organizador
e tokens por sessão (coordenador e projetor)."""
from __future__ import annotations

import hmac

from fastapi import Depends, Request

from .estado import Estado
from .servico import Recusado

COOKIE = "sn_sessao"
DURACAO_SESSAO = 12 * 3600


def estado(request: Request) -> Estado:
    return request.app.state.st


def _assinar(segredo: str, msg: str) -> str:
    return hmac.new(segredo.encode(), msg.encode(), "sha256").hexdigest()[:32]


def emitir_cookie(st: Estado, cid: str) -> str:
    exp = int(st.agora() + DURACAO_SESSAO)
    return f"{cid}.{exp}.{_assinar(st.cfg.segredo_sessao, f'{cid}.{exp}')}"


def cid_do_cookie(st: Estado, valor: str | None) -> str | None:
    try:
        cid, exp, sig = (valor or "").split(".")
        if not hmac.compare_digest(sig, _assinar(st.cfg.segredo_sessao, f"{cid}.{exp}")):
            return None
        if int(exp) < st.agora():
            return None
        return cid
    except ValueError:
        return None


def cid_opcional(request: Request, st: Estado = Depends(estado)) -> str | None:
    return cid_do_cookie(st, request.cookies.get(COOKIE))


def cid_obrigatorio(cid: str | None = Depends(cid_opcional)) -> str:
    if not cid:
        raise Recusado("sessao", "entre pelo botão “Abrir portal” da sua carteira", 401)
    return cid


def organizador(request: Request, st: Estado = Depends(estado)) -> None:
    chave = request.headers.get("X-Chave-Organizador") or request.cookies.get("sn_org") or ""
    if not hmac.compare_digest(chave, st.cfg.chave_organizador):
        raise Recusado("organizador", "chave do organizador inválida", 403)


def token_sessao(request: Request) -> str:
    return request.headers.get("X-Token") or request.query_params.get("token") or ""

