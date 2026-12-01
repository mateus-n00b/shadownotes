"""API e página da carteira em nuvem (porta 8200)."""
from __future__ import annotations

import hmac
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator

from ..comum.acapy import Acapy, ErroAcapy
from ..comum.zkcli import ZkCliente
from .modelo import ConfigCarteira, criar_banco
from .servico import ErroCarteira, ServicoCarteira

ESTATICO = Path(__file__).parent / "static"
COOKIE = "sn_carteira"


def _assinar(seg: str, msg: str) -> str:
    return hmac.new(seg.encode(), msg.encode(), "sha256").hexdigest()[:32]


def _normalizar(v: str) -> str:
    return (v or "").strip().lower()


class Credenciais(BaseModel):
    """Criação: o apelido é normalizado (minúsculas, sem espaços) antes da validação."""
    apelido: str = Field(pattern=r"^[a-z0-9._-]{3,32}$")
    senha: str = Field(min_length=8, max_length=200)

    @field_validator("apelido", mode="before")
    @classmethod
    def _apelido(cls, v):
        return _normalizar(v)


class Login(BaseModel):
    """Entrada: sem regras de formato; só confere apelido e senha."""
    apelido: str = Field(max_length=64)
    senha: str = Field(max_length=200)


class CredenciarReq(BaseModel):
    portal_url: str
    jwt: str


class ConviteReq(BaseModel):
    url: str


class Groth16Req(BaseModel):
    evento_id: str
    verificador_url: str
    tau: int = Field(300, ge=0, le=1000)


class FederadoReq(BaseModel):
    evento_id: str
    federado_url: str


class ExportarReq(BaseModel):
    senha: str


class ConferirReq(BaseModel):
    pacote: str
    senha: str


def criar_app(sv: ServicoCarteira) -> FastAPI:
    @asynccontextmanager
    async def ciclo(app):
        yield
        await sv.zk.fechar()

    app = FastAPI(title="ShadowNotes · carteira em nuvem", version="0.1.0", lifespan=ciclo,
                  description="Carteira custodial sobre ACA-Py multi-tenant (piloto). Ver docs/SDD.md.")

    def titular(request: Request) -> str:
        try:
            ap, exp, sig = (request.cookies.get(COOKIE) or "").rsplit(".", 2)
            if hmac.compare_digest(sig, _assinar(sv.cfg.segredo_mestre, f"{ap}.{exp}")) and int(exp) > time.time():
                return ap
        except ValueError:
            pass
        raise ErroCarteira("entre na carteira", 401)

    @app.exception_handler(ErroCarteira)
    async def erro(_, e: ErroCarteira):
        return JSONResponse({"erro": e.mensagem, **e.extra}, status_code=e.status)

    @app.exception_handler(RequestValidationError)
    async def validacao(_, e: RequestValidationError):
        campos = {"apelido": "apelido: 3 a 32 caracteres entre a-z, 0-9, ponto, hífen e sublinhado",
                  "senha": "senha: pelo menos 8 caracteres"}
        msgs = []
        for err in e.errors():
            campo = next((str(x) for x in reversed(err.get("loc", [])) if str(x) in campos), None)
            msgs.append(campos.get(campo) or f"{'.'.join(map(str, err.get('loc', [])))}: {err.get('msg')}")
        return JSONResponse({"erro": "; ".join(dict.fromkeys(msgs))}, status_code=422)

    @app.exception_handler(ErroAcapy)
    async def erro_acapy(_, e: ErroAcapy):
        return JSONResponse({"erro": str(e)}, status_code=502)


    def _entrar(resp: JSONResponse, apelido: str):
        exp = int(time.time() + 12 * 3600)
        resp.set_cookie(COOKIE, f"{apelido}.{exp}.{_assinar(sv.cfg.segredo_mestre, f'{apelido}.{exp}')}",
                        httponly=True, samesite="lax", max_age=12 * 3600)
        return resp

    @app.post("/api/titulares", tags=["titular"], summary="Cria a carteira: subcarteira ACA-Py, did:key e sid")
    async def criar(req: Credenciais):
        return _entrar(JSONResponse(await sv.criar_titular(req.apelido, req.senha)), req.apelido)

    @app.post("/api/sessao", tags=["titular"], summary="Entra na carteira")
    async def entrar(req: Login):
        apelido = _normalizar(req.apelido)
        if not sv.autenticar(apelido, req.senha):
            raise ErroCarteira("apelido ou senha incorretos (ainda não tem carteira? use “Criar carteira”)", 401)
        return _entrar(JSONResponse({"apelido": apelido}), apelido)

    @app.post("/api/sessao/sair", tags=["titular"])
    async def sair():
        r = JSONResponse({"ok": True})
        r.delete_cookie(COOKIE)
        return r

    @app.get("/api/eu", tags=["titular"], summary="DID, eventos, credenciais, pedidos pendentes e diário")
    async def eu(ap: str = Depends(titular)):
        return await sv.resumo(ap)


    @app.post("/api/eventos/credenciar", tags=["eventos"],
              summary="Credenciamento: conexão DIDComm + JWS do DID + C_id no portal do evento")
    async def credenciar(req: CredenciarReq, ap: str = Depends(titular)):
        return await sv.credenciar(ap, req.portal_url, req.jwt)

    @app.post("/api/eventos/{evento_id}/portal", tags=["eventos"], summary="Gera o link de login de uso único no portal")
    async def portal(evento_id: str, ap: str = Depends(titular)):
        return {"url": await sv.link_portal(ap, evento_id)}

    @app.post("/api/eventos/{evento_id}/abertura", tags=["eventos"],
              summary="Busca a abertura (Γ, s, caminho) e os textos cifrados após o encerramento")
    async def abertura(evento_id: str, ap: str = Depends(titular)):
        return await sv.buscar_abertura(ap, evento_id)


    @app.post("/api/convites", tags=["provas"], summary="Recebe um convite OOB (por exemplo, de um verificador)")
    async def convite(req: ConviteReq, ap: str = Depends(titular)):
        return await sv.receber_convite_url(ap, req.url)

    @app.get("/api/pendencias", tags=["provas"], summary="Pedidos de prova aguardando decisão")
    async def pendencias(ap: str = Depends(titular)):
        return await sv.pendencias(ap)

    @app.post("/api/pendencias/{pres_ex_id}/aceitar", tags=["provas"], summary="Monta e envia a apresentação AnonCreds")
    async def aceitar(pres_ex_id: str, ap: str = Depends(titular)):
        return await sv.aceitar(ap, pres_ex_id)

    @app.post("/api/pendencias/{pres_ex_id}/recusar", tags=["provas"])
    async def recusar(pres_ex_id: str, ap: str = Depends(titular)):
        return await sv.recusar(ap, pres_ex_id)


    @app.post("/api/provas/groth16", tags=["provas"],
              summary="Gera a prova Groth16 (Γ ≥ τ, folha na raiz) e entrega ao verificador")
    async def groth16(req: Groth16Req, ap: str = Depends(titular)):
        return await sv.provar_groth16(ap, req.evento_id, req.verificador_url, req.tau)


    @app.post("/api/federado/importar", tags=["provas"],
              summary="Apresenta ReputacaoCifrada e entrega o texto cifrado a um evento federado")
    async def federado(req: FederadoReq, ap: str = Depends(titular)):
        return await sv.importar_federado(ap, req.evento_id, req.federado_url)


    @app.post("/api/exportar", tags=["titular"], summary="Pacote cifrado com a senha (sid, aberturas, textos cifrados)")
    async def exportar(req: ExportarReq, ap: str = Depends(titular)):
        return {"pacote": sv.exportar(ap, req.senha)}


    @app.post("/api/pacote/conferir", tags=["titular"], summary="Abre um pacote exportado e mostra o conteúdo")
    async def conferir(req: ConferirReq):
        try:
            return sv.conferir_pacote(req.pacote, req.senha)
        except Exception:
            raise ErroCarteira("pacote inválido ou senha incorreta", 400)

    @app.post("/webhooks/topic/{topico}/", include_in_schema=False)
    async def webhook(topico: str):
        return {}

    @app.get("/", include_in_schema=False)
    async def pagina():
        return FileResponse(ESTATICO / "carteira.html")

    @app.get("/saude", tags=["público"])
    async def saude():
        return {"ok": True}

    return app


def main():
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    cfg = ConfigCarteira()
    sv = ServicoCarteira(cfg=cfg, sessoes=criar_banco(cfg.banco), acapy=Acapy(cfg.acapy_admin, cfg.acapy_api_key),
                         zk=ZkCliente(cfg.zk_script, cfg.zk_build))
    porta = int(cfg.url.rsplit(":", 1)[-1])
    uvicorn.run(criar_app(sv), host="0.0.0.0", port=porta)


if __name__ == "__main__":
    main()
