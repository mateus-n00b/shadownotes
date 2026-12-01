"""Adaptadores falsos (mesma interface dos reais) para testar sem infraestrutura."""
from __future__ import annotations

import importlib.util
import os
import secrets
import sys
from pathlib import Path

import httpx

RAIZ = Path(__file__).resolve().parents[1]


class Relogio:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def avancar(self, dt: float):
        self.t += dt


class FalsoAries:
    """Simula o ACA-Py do evento e o lado das carteiras (conexões e apresentações)."""

    def __init__(self):
        self.convites: dict[str, str | None] = {}     # invi_msg_id -> conn_id
        self.emitidas: list[dict] = []                # {conn_id, cred_def_id, atributos, cred_ex_id}
        self.pedidos: dict[str, dict] = {}            # pres_ex_id -> {pedido, estado, verificado, revelado}

    async def preparar(self, evento_id, tag=""):
        return {"did": "Th7MpTaRZVRYnPiabds81Y", "schema_rep": "s:rep", "schema_ct": "s:ct",
                "creddef_rep": "Th7:3:CL:1:rep", "creddef_ct": "Th7:3:CL:2:ct"}

    async def convite(self, rotulo):
        i = secrets.token_hex(8)
        self.convites[i] = None
        return {"invi_msg_id": i, "invitation_url": f"http://falso/?oob={i}", "invitation": {"@id": i}}

    def conectar(self, invi_msg_id: str) -> str:
        self.convites[invi_msg_id] = "conn-" + secrets.token_hex(4)
        return self.convites[invi_msg_id]

    async def conexao_do_convite(self, invi_msg_id, timeout=15.0):
        return self.convites.get(invi_msg_id)

    async def emitir(self, conn_id, cred_def_id, atributos):
        cx = "cx-" + secrets.token_hex(4)
        self.emitidas.append({"conn_id": conn_id, "cred_def_id": cred_def_id,
                              "atributos": {k: str(v) for k, v in atributos.items()}, "cred_ex_id": cx})
        return cx

    async def pedido_oob(self, pedido, rotulo):
        px = "px-" + secrets.token_hex(4)
        self.pedidos[px] = {"pedido": pedido, "estado": "request-sent", "verificado": None, "revelado": {}}
        return {"pedido_id": px, "invitation_url": f"http://falso/?pres={px}", "invitation": {}}

    def responder(self, px: str, cred: dict):
        """A carteira apresenta ``cred``: o falso avalia os predicados como o AnonCreds faria."""
        p = self.pedidos[px]
        pedidos = p["pedido"]
        ok = True
        for pr in [x for ped in pedidos for x in ped["requested_predicates"].values()]:
            if pr["restrictions"][0]["cred_def_id"] != cred["cred_def_id"]:
                ok = False
                continue
            v = int(cred["atributos"][pr["name"]])
            ok &= {">=": v >= pr["p_value"], "<=": v <= pr["p_value"]}[pr["p_type"]]
        if not ok:   # o titular não consegue construir a prova
            p["estado"] = "abandoned"
            return False
        rev = {}
        for ref, at in [x for ped in pedidos for x in ped["requested_attributes"].items()]:
            for nome in at.get("names", [at.get("name")]):
                rev[nome] = cred["atributos"][nome]
        p.update(estado="done", verificado=True, revelado=rev)
        return True

    async def registro_prova(self, px):
        p = self.pedidos[px]
        return {"estado": p["estado"], "verificado": p["verificado"], "revelado": p["revelado"]}


class FalsaCadeia:
    """Contrato em memória; a prova Groth16 é conferida de verdade pelo helper ZK."""

    def __init__(self, zk):
        self.zk = zk
        self.raizes: dict[str, dict] = {}
        self.creddefs: dict[tuple, str] = {}
        self.consumidos: set = set()

    async def publicar_raiz(self, evento_id, raiz, folhas, regra):
        if evento_id in self.raizes:
            raise RuntimeError("RaizJaPublicada")
        self.raizes[evento_id] = {"raiz": raiz, "folhas": folhas, "regra": regra}
        return {"tx": "0x" + secrets.token_hex(32), "bloco": 1, "gas": 0}

    async def registrar_creddef(self, evento_id, tipo, creddef):
        self.creddefs[(evento_id, tipo)] = creddef
        return {"tx": "0x00"}

    async def consumir_predicado(self, evento_id, tau, desafio, prova):
        if (evento_id, desafio) in self.consumidos:
            raise RuntimeError("DesafioJaUsado")
        raiz = self.raizes[evento_id]["raiz"]
        ok = await self.zk.verificar(prova["bruta"], [str(raiz), str(tau), str(desafio)])
        if not ok:
            return {"aceito": False, "motivo": "prova rejeitada"}
        self.consumidos.add((evento_id, desafio))
        return {"aceito": True, "tx": "0x01"}

    def info(self):
        return {"rpc": "falso", "contrato": "0xFALSO", "emissor": "0xE1"}


def fhe_emulado():
    """Serviço FHE real (fhe/servico.py) com backend emulado, servido em processo."""
    os.environ["FHE_AUTOSTART"] = "0"
    spec = importlib.util.spec_from_file_location("fhe_servico", RAIZ / "fhe" / "servico.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fhe_servico"] = mod
    spec.loader.exec_module(mod)
    app = mod.criar_app(mod.BackendEmulado(None, 3), "federacao-sbrc")
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://fhe")
