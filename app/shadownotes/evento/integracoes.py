"""Adaptadores do servidor do evento: ACA-Py, contrato global de reputação e FHE.

Cada adaptador tem a mesma interface da versão falsa usada nos testes
(tests/falsos.py), o que permite rodar a aplicação inteira sem a infraestrutura.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from ..comum.acapy import Acapy

SCHEMA_REP = ("ReputacaoEvento", "1.0", ["reputacao", "evento", "valida_ate", "regra", "raiz_ref"])
SCHEMA_CT = ("ReputacaoCifrada", "1.0", ["hash_ct", "evento", "valida_ate", "federacao"])


def formato(by: dict | None, chave: str) -> dict:
    """Conteúdo de by_format[chave] no formato anoncreds (ou indy, por compatibilidade)."""
    d = (by or {}).get(chave) or {}
    return d.get("anoncreds") or d.get("indy") or {}


def revelados(registro: dict) -> dict:
    """Atributos revelados de um registro present-proof 2.0."""
    pres = formato(registro.get("by_format"), "pres")
    rp = pres.get("requested_proof") or {}
    out = {}
    for ref, v in (rp.get("revealed_attrs") or {}).items():
        out[ref] = v.get("raw")
    for ref, g in (rp.get("revealed_attr_groups") or {}).items():
        for nome, v in (g.get("values") or {}).items():
            out[nome] = v.get("raw")
    return out


class AriesEvento:
    """ACA-Py do evento: emissor das credenciais e verificador."""

    def __init__(self, admin_url: str, api_key: str):
        self.acapy = Acapy(admin_url, api_key=api_key)
        self._envios: dict[str, asyncio.Task] = {}

    async def preparar(self, evento_id: str, tag: str = "") -> dict:
        await self.acapy.pronto(60)
        did = await self.acapy.did_publico()
        if not did:
            raise RuntimeError("o ACA-Py do evento não tem DID público (rode scripts/registrar_did.sh)")
        s_rep = await self.acapy.garantir_schema(did, *SCHEMA_REP)
        s_ct = await self.acapy.garantir_schema(did, *SCHEMA_CT)
        tag = (tag or evento_id).replace(":", "-")[:40]
        return {"did": did, "schema_rep": s_rep, "schema_ct": s_ct,
                "creddef_rep": await self.acapy.garantir_cred_def(did, s_rep, tag),
                "creddef_ct": await self.acapy.garantir_cred_def(did, s_ct, tag)}

    async def convite(self, rotulo: str) -> dict:
        r = await self.acapy.criar_convite(rotulo)
        return {"invi_msg_id": r["invi_msg_id"], "invitation_url": r["invitation_url"],
                "invitation": r["invitation"]}

    async def conexao_do_convite(self, invi_msg_id: str, timeout: float = 15.0) -> str | None:
        c = await self.acapy.conexao_por_convite(invi_msg_id, timeout)
        return c["connection_id"] if c else None

    async def emitir(self, conn_id: str, cred_def_id: str, atributos: dict) -> str:
        return await self.acapy.emitir(conn_id, cred_def_id, atributos, "ShadowNotes")

    async def pedido_oob(self, pedidos: list[dict], rotulo: str) -> dict:
        """Convite OOB simples; quando a carteira conecta, os pedidos de prova seguem
        pela conexão, um de cada vez (o próximo só depois de o anterior ser verificado).

        - Anexar o pedido ao convite falha no ACA-Py multi-tenant 1.2: a carteira cria
          a conexão, mas não processa o anexo.
        - Dois predicados sobre o mesmo atributo (faixa mín ≤ Γ ≤ máx) num único pedido
          são rejeitados pelo ACA-Py 1.2 (_check_proof_vs_proposal compara cada
          referente com a primeira ge_proof do atributo). Por isso a faixa vira dois pedidos.
        """
        conv = await self.acapy.criar_convite(rotulo)
        pedido_id = conv["invi_msg_id"]
        estado = {"total": len(pedidos), "pres": []}

        async def enviar():
            c = await self.acapy.conexao_por_convite(pedido_id, timeout=600)
            if not c:
                return
            for ped in pedidos:
                px = await self.acapy.pedir_prova(c["connection_id"], ped, rotulo)
                estado["pres"].append(px)
                async with asyncio.timeout(600):
                    while True:
                        r = await self.acapy.registro_prova(px)
                        if r.get("state") in ("done", "abandoned", "deleted"):
                            break
                        await asyncio.sleep(0.5)
                if r.get("state") != "done" or r.get("verified") != "true":
                    return

        estado["tarefa"] = asyncio.create_task(enviar())
        self._envios[pedido_id] = estado
        return {"pedido_id": pedido_id, "invitation_url": conv["invitation_url"], "invitation": conv["invitation"],
                "etapas": len(pedidos)}

    async def registro_prova(self, pedido_id: str) -> dict:
        est = self._envios.get(pedido_id)
        if est:
            pres, total = list(est["pres"]), est["total"]
        else:  # servidor reiniciado: procura pela conexão do convite
            pres = []
            for c in await self.acapy.conexoes(invitation_msg_id=pedido_id):
                pres += [r["pres_ex_id"] for r in await self.acapy.registros_prova(connection_id=c["connection_id"])]
            total = len(pres)
        if not pres:
            return {"estado": "aguardando-conexao", "verificado": None, "revelado": {}, "pres_ex_id": None}
        regs = [await self.acapy.registro_prova(px) for px in pres]
        revelado = {}
        for r in regs:
            revelado.update(revelados(r))
        estados = [r.get("state") for r in regs]
        if any(e in ("abandoned", "deleted") for e in estados) or any(r.get("verified") == "false" for r in regs):
            estado, verificado = "abandoned", False
        elif len(regs) == total and all(e == "done" for e in estados):
            estado, verificado = "done", all(r.get("verified") == "true" for r in regs)
        else:
            estado, verificado = f"etapa {len(regs)}/{total}: {estados[-1]}", None
        return {"estado": estado, "verificado": verificado, "revelado": revelado, "pres_ex_id": pres[-1]}

    async def fechar(self):
        await self.acapy.fechar()


class Cadeia:
    """Contrato ReputacaoGlobal na rede EVM local (Anvil)."""

    def __init__(self, rpc_url: str, implantacao: Path, chave_emissor: str, chave_verificador: str):
        from web3 import Web3

        self.Web3 = Web3
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        dep = json.loads(Path(implantacao).read_text())
        self.endereco = dep["endereco"]
        self.contrato = self.w3.eth.contract(address=dep["endereco"], abi=dep["abi"])
        self.emissor = self.w3.eth.account.from_key(chave_emissor)
        self.verificador = self.w3.eth.account.from_key(chave_verificador)
        self.rpc_url = rpc_url
        self._trava = asyncio.Lock()

    def evento_b32(self, evento_id: str) -> bytes:
        return self.Web3.keccak(text=evento_id)

    def _enviar(self, conta, fn) -> dict:
        tx = fn.build_transaction({"from": conta.address, "nonce": self.w3.eth.get_transaction_count(conta.address),
                                   "chainId": self.w3.eth.chain_id})
        tx["gas"] = int(tx["gas"] * 1.2)
        assinada = conta.sign_transaction(tx)
        h = self.w3.eth.send_raw_transaction(assinada.raw_transaction)
        rec = self.w3.eth.wait_for_transaction_receipt(h, timeout=30)
        if rec.status != 1:
            raise RuntimeError(f"transação revertida: {h.hex()}")
        return {"tx": "0x" + h.hex().removeprefix("0x"), "bloco": rec.blockNumber, "gas": rec.gasUsed}

    async def publicar_raiz(self, evento_id: str, raiz: int, folhas: int, regra: bytes) -> dict:
        fn = self.contrato.functions.publicarRaiz(self.evento_b32(evento_id), raiz, folhas, regra)
        async with self._trava:
            return await asyncio.to_thread(self._enviar, self.emissor, fn)

    async def registrar_creddef(self, evento_id: str, tipo: str, creddef: str) -> dict:
        fn = self.contrato.functions.registrarCredDef(self.evento_b32(evento_id),
                                                      tipo.encode().ljust(32, b"\0"), creddef)
        async with self._trava:
            return await asyncio.to_thread(self._enviar, self.emissor, fn)

    async def raiz(self, evento_id: str) -> dict:
        r = await asyncio.to_thread(self.contrato.functions.raizes(self.evento_b32(evento_id)).call)
        return {"raiz": str(r[0]), "folhas": r[1], "regra": "0x" + r[2].hex(), "emissor": r[3], "bloco": r[4]}

    async def credef_valida(self, evento_id: str, tipo: str, creddef: str) -> bool:
        return await asyncio.to_thread(self.contrato.functions.credDefValida(
            self.evento_b32(evento_id), tipo.encode().ljust(32, b"\0"), creddef).call)

    async def consumir_predicado(self, evento_id: str, tau: int, desafio: int, prova: dict) -> dict:
        a = [int(x) for x in prova["a"]]
        b = [[int(x) for x in linha] for linha in prova["b"]]
        c = [int(x) for x in prova["c"]]
        args = (self.evento_b32(evento_id), tau, desafio, a, b, c)
        ok = await asyncio.to_thread(self.contrato.functions.verificarPredicado(*args).call)
        if not ok:
            return {"aceito": False, "motivo": "prova rejeitada pelo verificador on-chain"}
        fn = self.contrato.functions.consumirPredicado(*args)
        async with self._trava:
            r = await asyncio.to_thread(self._enviar, self.verificador, fn)
        return {"aceito": True, **r}

    def info(self) -> dict:
        return {"rpc": self.rpc_url, "contrato": self.endereco, "emissor": self.emissor.address}


class ClienteFHE:
    def __init__(self, url: str, cliente: httpx.AsyncClient | None = None):
        self._http = cliente or httpx.AsyncClient(base_url=url, timeout=60)

    async def _post(self, rota, corpo):
        r = await self._http.post(rota, json=corpo)
        if r.status_code >= 400:
            raise RuntimeError(f"FHE {rota} → {r.status_code}: {r.text[:200]}")
        return r.json()

    async def info(self) -> dict:
        return (await self._http.get("/federacao")).json()

    async def cifrar(self, valor: int) -> dict:
        return await self._post("/cifrar", {"valor": valor})

    async def somar(self, cts: list[str]) -> dict:
        return await self._post("/somar", {"cts": cts})

    async def decifrar(self, ct: str, membros: list[int]) -> int:
        return (await self._post("/decifrar", {"ct": ct, "membros": membros}))["valor"]

    async def fechar(self):
        await self._http.aclose()
