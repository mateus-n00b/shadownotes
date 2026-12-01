"""Aplicação FastAPI do servidor do evento (portal + API + controlador do ACA-Py)."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ..comum.zkcli import ZkCliente
from . import servico as sv
from .config import ConfigEvento
from .db import criar_banco
from .estado import Estado
from .rotas import consumidores, coordenacao, organizacao, participante, webhooks

log = logging.getLogger("shadownotes.evento")
ESTATICO = Path(__file__).parent / "static"

PAGINAS = {
    "/": "portal.html",
    "/inscricao": "inscricao.html",
    "/organizador": "organizador.html",
    "/verificador": "verificador.html",
}


async def preparar_infra(st: Estado):
    """Schemas, cred defs e registro das cred defs no contrato (idempotente)."""
    ids = await st.aries.preparar(st.cfg.evento_id, st.cfg.creddef_tag)
    with st.tx() as s:
        antigos = sv.cfg(s, "aries") or {}
        sv.set_cfg(s, "aries", {**antigos, **ids})
        ja = antigos.get("onchain")
    if st.cadeia and not ja:
        await st.cadeia.registrar_creddef(st.cfg.evento_id, "ReputacaoEvento", ids["creddef_rep"])
        await st.cadeia.registrar_creddef(st.cfg.evento_id, "ReputacaoCifrada", ids["creddef_ct"])
        with st.tx() as s:
            sv.set_cfg(s, "aries", {**ids, "onchain": True})
    log.info("infraestrutura pronta: %s", ids)


async def laco_tick(st: Estado):
    while True:
        try:
            with st.tx() as s:
                fechadas = sv.tick(s, st.prm, st.agora())
            if fechadas:
                log.info("apresentações encerradas: %s", fechadas)
        except Exception:
            log.exception("tick falhou")
        await asyncio.sleep(st.cfg.tick_s)


def criar_app(st: Estado, preparar: bool = True, tick: bool = True) -> FastAPI:
    @asynccontextmanager
    async def ciclo(app: FastAPI):
        tarefas = []
        if preparar:
            await preparar_infra(st)
        if tick:
            tarefas.append(asyncio.create_task(laco_tick(st)))
        yield
        for t in tarefas:
            t.cancel()
        await st.zk.fechar()

    app = FastAPI(title="ShadowNotes · servidor do evento", version="0.1.0", lifespan=ciclo,
                  description="Portal, API e controlador do ACA-Py do evento (piloto). "
                              "Documentação completa em docs/SDD.md.")
    app.state.st = st

    @app.exception_handler(sv.Recusado)
    async def recusado(_: Request, e: sv.Recusado):
        return JSONResponse({"erro": e.codigo, "mensagem": e.mensagem, **e.extra}, status_code=e.status)

    for mod in (participante, coordenacao, organizacao, consumidores, webhooks):
        app.include_router(mod.r)

    for rota, arquivo in PAGINAS.items():
        app.add_api_route(rota, (lambda a=arquivo: FileResponse(ESTATICO / a)), include_in_schema=False)
    app.add_api_route("/l/{nonce}", lambda nonce: FileResponse(ESTATICO / "leitura.html"), include_in_schema=False)
    app.add_api_route("/projetor/{sid}", lambda sid: FileResponse(ESTATICO / "projetor.html"), include_in_schema=False)
    app.add_api_route("/coordenador/{sid}", lambda sid: FileResponse(ESTATICO / "coordenador.html"),
                      include_in_schema=False)
    app.mount("/static", StaticFiles(directory=ESTATICO), name="static")
    return app


def estado_padrao(cfg: ConfigEvento | None = None) -> Estado:
    from .integracoes import AriesEvento, Cadeia, ClienteFHE

    cfg = cfg or ConfigEvento()
    cadeia = None
    if cfg.implantacao.exists():
        cadeia = Cadeia(cfg.rpc_url, cfg.implantacao, cfg.chave_emissor, cfg.chave_verificador)
    else:
        log.warning("sem %s: contrato desligado (rode make implantar)", cfg.implantacao)
    return Estado(cfg=cfg, sessoes=criar_banco(cfg.banco), aries=AriesEvento(cfg.acapy_admin, cfg.acapy_api_key),
                  cadeia=cadeia, fhe=ClienteFHE(cfg.fhe_url) if cfg.fhe_url else None,
                  zk=ZkCliente(cfg.zk_script, cfg.zk_build))


def main():
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cfg = ConfigEvento()
    porta = int(cfg.portal_url.rsplit(":", 1)[-1].split("/")[0]) if cfg.portal_url.count(":") == 2 else 8100
    uvicorn.run(criar_app(estado_padrao(cfg)), host="0.0.0.0", port=porta)


if __name__ == "__main__":
    main()
