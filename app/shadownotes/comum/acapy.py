"""Cliente assíncrono mínimo da API administrativa do ACA-Py (1.2 LTS).

Usado pelo evento (agente emissor/verificador, com X-API-Key) e pela carteira
(agente multi-tenant: chave de admin para criar subcarteiras e token Bearer
de cada subcarteira para agir em nome dela).
"""
from __future__ import annotations

import asyncio

import httpx

DIDEXCHANGE = "https://didcomm.org/didexchange/1.1"


class ErroAcapy(RuntimeError):
    def __init__(self, status: int, corpo: str, rota: str):
        super().__init__(f"ACA-Py {rota} → {status}: {corpo[:300]}")
        self.status = status


class Acapy:
    def __init__(self, admin_url: str, api_key: str | None = None, token: str | None = None,
                 timeout: float = 30.0, cliente: httpx.AsyncClient | None = None):
        cab = {}
        if api_key:
            cab["X-API-Key"] = api_key
        if token:
            cab["Authorization"] = f"Bearer {token}"
        self.admin_url = admin_url
        self._http = cliente or httpx.AsyncClient(base_url=admin_url, timeout=timeout)
        self._cab = cab

    def como(self, token: str) -> "Acapy":
        """Mesma conexão HTTP, agindo como uma subcarteira (multi-tenant)."""
        novo = Acapy.__new__(Acapy)
        novo.admin_url, novo._http = self.admin_url, self._http
        novo._cab = {**self._cab, "Authorization": f"Bearer {token}"}
        return novo

    async def fechar(self):
        await self._http.aclose()

    async def _req(self, metodo: str, rota: str, **kw):
        r = await self._http.request(metodo, rota, headers=self._cab, **kw)
        if r.status_code >= 400:
            raise ErroAcapy(r.status_code, r.text, rota)
        return r.json() if r.content else {}

    async def get(self, rota, **params):
        return await self._req("GET", rota, params={k: v for k, v in params.items() if v is not None})

    async def post(self, rota, json=None, **params):
        return await self._req("POST", rota, json=json if json is not None else {},
                               params={k: v for k, v in params.items() if v is not None})

    async def delete(self, rota):
        return await self._req("DELETE", rota)

    # ------------------------------------------------------------ estado
    async def pronto(self, timeout: float = 120.0) -> None:
        async with asyncio.timeout(timeout):
            while True:
                try:
                    if (await self.get("/status/ready")).get("ready"):
                        return
                except (httpx.TransportError, ErroAcapy):
                    pass
                await asyncio.sleep(1)

    async def did_publico(self) -> str | None:
        r = await self.get("/wallet/did/public")
        return (r.get("result") or {}).get("did")

    # ------------------------------------------------------------ schemas e cred defs (carteira askar-anoncreds)
    async def garantir_schema(self, did: str, nome: str, versao: str, atributos: list[str]) -> str:
        r = await self.get("/anoncreds/schemas", schema_name=nome, schema_version=versao, schema_issuer_id=did)
        if r.get("schema_ids"):
            return r["schema_ids"][0]
        try:
            r = await self.post("/anoncreds/schema", {"schema": {"attrNames": atributos, "issuerId": did,
                                                                 "name": nome, "version": versao}, "options": {}})
            return r["schema_state"]["schema_id"]
        except ErroAcapy as e:
            # já publicado no ledger por uma carteira anterior do mesmo DID: reaproveita
            # (o Indy recusa reescrever um schema existente com "The action is forbidden")
            sid = f"{did}:2:{nome}:{versao}"
            try:
                r = await self.get(f"/anoncreds/schema/{sid}")
            except ErroAcapy:
                raise e
            if (r.get("schema") or {}).get("attrNames") and sorted(r["schema"]["attrNames"]) == sorted(atributos):
                return sid
            raise e

    async def garantir_cred_def(self, did: str, schema_id: str, tag: str) -> str:
        r = await self.get("/anoncreds/credential-definitions", schema_id=schema_id, issuer_id=did)
        for cid in r.get("credential_definition_ids", []):
            if cid.endswith(f":{tag}"):
                return cid
        try:
            r = await self.post("/anoncreds/credential-definition", {
                "credential_definition": {"issuerId": did, "schemaId": schema_id, "tag": tag},
                "options": {"support_revocation": False}})
        except ErroAcapy as e:
            if "on ledger but not in wallet" in str(e):
                raise RuntimeError(f"a cred def {tag} está no ledger mas a chave privada se perdeu com a carteira "
                                   "anterior: use outra SN_CREDDEF_TAG ou recomece o ledger (make limpar)") from e
            raise
        return r["credential_definition_state"]["credential_definition_id"]

    # ------------------------------------------------------------ conexões
    async def criar_convite(self, rotulo: str, anexos: list[dict] | None = None,
                            handshake: bool = True) -> dict:
        corpo = {"alias": rotulo, "my_label": rotulo}
        if handshake:
            corpo["handshake_protocols"] = [DIDEXCHANGE]
        if anexos:
            corpo["attachments"] = anexos
        return await self.post("/out-of-band/create-invitation", corpo, auto_accept="true")

    async def receber_convite(self, convite: dict, rotulo: str | None = None) -> dict:
        return await self.post("/out-of-band/receive-invitation", convite,
                               alias=rotulo, auto_accept="true", use_existing_connection="true")

    async def conexoes(self, **params) -> list[dict]:
        return (await self.get("/connections", **params)).get("results", [])

    async def conexao(self, conn_id: str) -> dict:
        return await self.get(f"/connections/{conn_id}")

    async def conexao_por_convite(self, invi_msg_id: str, timeout: float = 15.0) -> dict | None:
        """Espera a conexão criada a partir de um convite OOB ficar ativa."""
        try:
            async with asyncio.timeout(timeout):
                while True:
                    for c in await self.conexoes(invitation_msg_id=invi_msg_id):
                        if c.get("state") in ("active", "completed") or c.get("rfc23_state") == "completed":
                            return c
                    await asyncio.sleep(0.5)
        except TimeoutError:
            return None

    async def mensagem(self, conn_id: str, texto: str):
        await self.post(f"/connections/{conn_id}/send-message", {"content": texto})

    # ------------------------------------------------------------ emissão (issue-credential 2.0, formato anoncreds)
    async def emitir(self, conn_id: str, cred_def_id: str, atributos: dict[str, str | int],
                     comentario: str = "") -> str:
        corpo = {
            "connection_id": conn_id,
            "comment": comentario,
            "auto_remove": False,
            "credential_preview": {
                "@type": "issue-credential/2.0/credential-preview",
                "attributes": [{"name": k, "value": str(v)} for k, v in atributos.items()],
            },
            "filter": {"anoncreds": {"cred_def_id": cred_def_id}},
        }
        r = await self.post("/issue-credential-2.0/send", corpo)
        return r["cred_ex_id"]

    # ------------------------------------------------------------ verificação (present-proof 2.0, formato anoncreds)
    async def pedir_prova(self, conn_id: str, pedido: dict, comentario: str = "") -> str:
        r = await self.post("/present-proof-2.0/send-request", {
            "connection_id": conn_id, "comment": comentario, "auto_verify": True,
            "auto_remove": False, "presentation_request": {"anoncreds": pedido}})
        return r["pres_ex_id"]

    async def registro_prova(self, pres_ex_id: str) -> dict:
        return await self.get(f"/present-proof-2.0/records/{pres_ex_id}")

    # ------------------------------------------------------------ lado do titular
    async def credenciais(self) -> list[dict]:
        return (await self.get("/credentials")).get("results", [])

    async def credenciais_para_pedido(self, pres_ex_id: str) -> list[dict]:
        return await self.get(f"/present-proof-2.0/records/{pres_ex_id}/credentials")

    async def enviar_apresentacao(self, pres_ex_id: str, corpo: dict) -> dict:
        return await self.post(f"/present-proof-2.0/records/{pres_ex_id}/send-presentation", {"anoncreds": corpo})

    async def recusar_pedido(self, pres_ex_id: str, motivo: str) -> dict:
        return await self.post(f"/present-proof-2.0/records/{pres_ex_id}/problem-report", {"description": motivo})

    async def registros_prova(self, **params) -> list[dict]:
        return (await self.get("/present-proof-2.0/records", **params)).get("results", [])

    async def criar_did_key(self) -> str:
        r = await self.post("/wallet/did/create", {"method": "key", "options": {"key_type": "ed25519"}})
        return r["result"]["did"]

    async def assinar_jwt(self, did: str, payload: dict) -> str:
        return await self.post("/wallet/jwt/sign", {"did": did, "headers": {}, "payload": payload})

    # ------------------------------------------------------------ multi-tenant
    async def criar_subcarteira(self, nome: str, chave: str, rotulo: str, webhook: str) -> dict:
        return await self.post("/multitenancy/wallet", {
            "wallet_name": nome, "wallet_key": chave, "wallet_type": "askar-anoncreds",
            "label": rotulo, "key_management_mode": "managed",
            "wallet_webhook_urls": [webhook], "wallet_dispatch_type": "default"})

    async def token_subcarteira(self, wallet_id: str, chave: str) -> str:
        return (await self.post(f"/multitenancy/wallet/{wallet_id}/token", {"wallet_key": chave}))["token"]
