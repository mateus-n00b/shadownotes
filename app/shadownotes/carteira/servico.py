"""Operações da carteira em nuvem sobre o ACA-Py multi-tenant.

Cada titular tem uma subcarteira (askar) no ACA-Py das carteiras, um did:key
Ed25519 para DID-auth e o segredo de conta ``sid`` (C_id = Poseidon(sid)).
O serviço guarda a chave e o token da subcarteira e o ``sid`` cifrados com a
chave mestra (custodial, como previsto no roadmap do piloto).
"""
from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import httpx
from sqlalchemy import select

from ..comum.acapy import Acapy, ErroAcapy
from ..comum.zkcli import P, ZkCliente
from ..evento.integracoes import formato
from .modelo import (Cofre, ConfigCarteira, Registro, Titular, UsoCifrado, Vinculo, abrir_pacote,
                     conferir_senha, hash_senha, pacote_cifrado)


class ErroCarteira(Exception):
    def __init__(self, mensagem: str, status: int = 400, **extra):
        super().__init__(mensagem)
        self.mensagem, self.status, self.extra = mensagem, status, extra


def convite_de_url(url: str) -> dict:
    """Extrai o convite OOB de uma URL ?oob=<base64url>."""
    q = parse_qs(urlparse(url).query)
    bruto = (q.get("oob") or q.get("c_i") or [None])[0]
    if not bruto:
        raise ErroCarteira("URL sem convite (?oob=)")
    return json.loads(base64.urlsafe_b64decode(bruto + "=" * (-len(bruto) % 4)))


@dataclass
class ServicoCarteira:
    cfg: ConfigCarteira
    sessoes: object
    acapy: Acapy
    zk: ZkCliente
    http: httpx.AsyncClient = field(default_factory=lambda: httpx.AsyncClient(timeout=60))
    relogio: object = time.time

    def __post_init__(self):
        self.cofre = Cofre(self.cfg.segredo_mestre)

    @contextmanager
    def tx(self):
        s = self.sessoes()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def _log(self, s, apelido, acao, **det):
        s.add(Registro(apelido=apelido, acao=acao, detalhes=det or None, em=self.relogio()))

    # ------------------------------------------------------------ titulares
    async def criar_titular(self, apelido: str, senha: str) -> dict:
        with self.tx() as s:
            if s.get(Titular, apelido):
                raise ErroCarteira("apelido em uso", 409)
        chave = secrets.token_urlsafe(24)
        sub = await self.acapy.criar_subcarteira(f"sn-{apelido}-{secrets.token_hex(3)}", chave, apelido,
                                                 f"{self.cfg.url}/webhooks")
        ag = self.acapy.como(sub["token"])
        did = await ag.criar_did_key()
        sid = secrets.randbelow(P - 1) + 1
        c_id = str(await self.zk.poseidon(sid))
        with self.tx() as s:
            s.add(Titular(apelido=apelido, senha_hash=hash_senha(senha), wallet_id=sub["wallet_id"],
                          segredos=self.cofre.fechar({"wallet_key": chave, "token": sub["token"], "sid": str(sid)}),
                          did=did, c_id=c_id, criado_em=self.relogio()))
            self._log(s, apelido, "carteira criada", did=did)
        return {"apelido": apelido, "did": did}

    def autenticar(self, apelido: str, senha: str) -> bool:
        with self.tx() as s:
            t = s.get(Titular, apelido)
            return bool(t and conferir_senha(senha, t.senha_hash))

    def _titular(self, s, apelido) -> tuple[Titular, dict]:
        t = s.get(Titular, apelido)
        if t is None:
            raise ErroCarteira("titular inexistente", 404)
        return t, self.cofre.abrir(t.segredos)

    def agente(self, apelido: str) -> tuple[Acapy, Titular, dict]:
        with self.tx() as s:
            t, seg = self._titular(s, apelido)
        return self.acapy.como(seg["token"]), t, seg

    async def resumo(self, apelido: str) -> dict:
        ag, t, _ = self.agente(apelido)
        with self.tx() as s:
            vinc = [{"evento_id": v.evento_id, "portal_url": v.portal_url, "cid": v.cid,
                     "tem_material": bool(v.material)} for v in s.scalars(select(Vinculo).where(Vinculo.apelido == apelido))]
            diario = [{"acao": r.acao, "detalhes": r.detalhes, "em": r.em}
                      for r in s.scalars(select(Registro).where(Registro.apelido == apelido).order_by(Registro.id.desc())
                                         .limit(30))]
            usados = set(s.scalars(select(UsoCifrado.hash_ct).where(UsoCifrado.apelido == apelido)))
        creds = []
        for c in await ag.credenciais():
            tipo = "ReputacaoCifrada" if "hash_ct" in c["attrs"] else "ReputacaoEvento"
            creds.append({"referent": c["referent"], "tipo": tipo, "cred_def_id": c["cred_def_id"],
                          "atributos": c["attrs"], "usada": c["attrs"].get("hash_ct") in usados})
        return {"apelido": apelido, "did": t.did, "c_id": t.c_id, "eventos": vinc, "credenciais": creds,
                "pendencias": await self.pendencias(apelido), "diario": diario}

    # ------------------------------------------------------------ DID-auth com o portal do evento
    async def _jws(self, apelido: str, portal: str, finalidade: str, extra: dict | None = None) -> tuple[str, dict]:
        ag, t, _ = self.agente(apelido)
        r = await self.http.post(f"{portal}/api/didauth/desafio", json={"finalidade": finalidade})
        _checar(r)
        d = r.json()
        payload = {"desafio": d["desafio"], "aud": d["aud"], "finalidade": finalidade, **(extra or {})}
        return await ag.assinar_jwt(t.did, payload), d

    async def credenciar(self, apelido: str, portal: str, jwt: str) -> dict:
        portal = portal.rstrip("/")
        ag, t, _ = self.agente(apelido)
        r = await self.http.post(f"{portal}/api/didauth/desafio", json={"finalidade": "credenciamento"})
        _checar(r)
        d = r.json()
        # 1. conexão DIDComm com o ACA-Py do evento a partir do convite
        rec = await ag.receber_convite(d["convite"]["invitation"], rotulo=d["aud"])
        conn_id = rec.get("connection_id")
        # 2. prova de posse do DID amarrada ao desafio, ao convite e ao compromisso de conta
        jws = await ag.assinar_jwt(t.did, {"desafio": d["desafio"], "aud": d["aud"],
                                           "invi_msg_id": d["convite"]["invi_msg_id"], "c_id": t.c_id})
        r = await self.http.post(f"{portal}/api/credenciamento", json={"jwt": jwt, "jws": jws, "c_id": t.c_id})
        _checar(r)
        res = r.json()
        with self.tx() as s:
            s.merge(Vinculo(apelido=apelido, evento_id=d["aud"], portal_url=portal, cid=res["cid"],
                            conn_id=conn_id, em=self.relogio()))
            self._log(s, apelido, "credenciado", evento=d["aud"], grupo=res["grupo"])
        return {"evento_id": d["aud"], **res}

    def _vinculo(self, apelido: str, evento_id: str) -> Vinculo:
        with self.tx() as s:
            v = s.get(Vinculo, (apelido, evento_id))
        if v is None:
            raise ErroCarteira("carteira não credenciada neste evento", 404)
        return v

    async def link_portal(self, apelido: str, evento_id: str) -> str:
        v = self._vinculo(apelido, evento_id)
        jws, _ = await self._jws(apelido, v.portal_url, "login")
        r = await self.http.post(f"{v.portal_url}/api/sessao/carteira", json={"jws": jws})
        _checar(r)
        with self.tx() as s:
            self._log(s, apelido, "login no portal", evento=evento_id)
        return r.json()["url"]

    async def buscar_abertura(self, apelido: str, evento_id: str) -> dict:
        v = self._vinculo(apelido, evento_id)
        jws, _ = await self._jws(apelido, v.portal_url, "abertura")
        r = await self.http.post(f"{v.portal_url}/api/carteira/abertura", json={"jws": jws})
        _checar(r)
        mat = r.json()
        with self.tx() as s:
            s.get(Vinculo, (apelido, evento_id)).material = self.cofre.fechar(mat)
            self._log(s, apelido, "abertura recebida", evento=evento_id, textos_cifrados=len(mat["textos_cifrados"]))
        return {"evento_id": evento_id, "raiz": mat["raiz"], "textos_cifrados": len(mat["textos_cifrados"]),
                "contrato": mat.get("contrato")}

    def material(self, apelido: str, evento_id: str) -> dict:
        v = self._vinculo(apelido, evento_id)
        if not v.material:
            raise ErroCarteira("busque antes a abertura do evento", 409)
        return self.cofre.abrir(v.material)

    # ------------------------------------------------------------ pedidos de prova (AnonCreds)
    async def receber_convite_url(self, apelido: str, url: str) -> dict:
        ag, _, _ = self.agente(apelido)
        rec = await ag.receber_convite(convite_de_url(url))
        with self.tx() as s:
            self._log(s, apelido, "convite recebido", rotulo=rec.get("their_label"))
        await asyncio.sleep(0.5)
        return {"conexao": rec.get("connection_id"), "pendencias": await self.pendencias(apelido)}

    async def pendencias(self, apelido: str) -> list[dict]:
        ag, _, _ = self.agente(apelido)
        out = []
        for r in await ag.registros_prova(state="request-received"):
            req = formato(r.get("by_format"), "pres_request")
            attrs = []
            for ref, a in (req.get("requested_attributes") or {}).items():
                attrs += a.get("names") or [a.get("name")]
            preds = [f"{p['name']} {p['p_type']} {p['p_value']}" for p in (req.get("requested_predicates") or {}).values()]
            out.append({"pres_ex_id": r["pres_ex_id"], "nome": req.get("name"), "revela": attrs, "predicados": preds,
                        "conexao": r.get("connection_id")})
        return out

    async def aceitar(self, apelido: str, pres_ex_id: str, destino: str = "") -> dict:
        ag, _, _ = self.agente(apelido)
        reg = await ag.registro_prova(pres_ex_id)
        req = formato(reg.get("by_format"), "pres_request")
        refs_a = list((req.get("requested_attributes") or {}).keys())
        refs_p = list((req.get("requested_predicates") or {}).keys())
        candidatas = await ag.credenciais_para_pedido(pres_ex_id)
        with self.tx() as s:
            usados = set(s.scalars(select(UsoCifrado.hash_ct).where(UsoCifrado.apelido == apelido)))
        # escolhe uma credencial que cubra todos os referentes (textos cifrados ainda não usados)
        cobertura: dict[str, dict] = {}
        for c in candidatas:
            info = c["cred_info"]
            if info["attrs"].get("hash_ct") in usados:
                continue
            ent = cobertura.setdefault(info["referent"], {"info": info, "refs": set()})
            ent["refs"].update(c.get("presentation_referents", []))
        alvo = set(refs_a + refs_p)
        escolha = next((e for e in cobertura.values() if alvo <= e["refs"]), None)
        if escolha is None:
            raise ErroCarteira("nenhuma credencial satisfaz o pedido (ou os textos cifrados já foram usados)", 409)
        cid = escolha["info"]["referent"]
        corpo = {"requested_attributes": {r: {"cred_id": cid, "revealed": True} for r in refs_a},
                 "requested_predicates": {r: {"cred_id": cid} for r in refs_p}, "self_attested_attributes": {}}
        try:
            await ag.enviar_apresentacao(pres_ex_id, corpo)
        except ErroAcapy as e:
            raise ErroCarteira(f"o agente não conseguiu montar a prova (o predicado pode ser falso): {e}", 409)
        hash_ct = escolha["info"]["attrs"].get("hash_ct")
        with self.tx() as s:
            if hash_ct:
                s.add(UsoCifrado(hash_ct=hash_ct, apelido=apelido, destino=destino, em=self.relogio()))
            self._log(s, apelido, "apresentação enviada", pedido=req.get("name"), predicados=refs_p)
        return {"enviada": True, "credencial": cid, "hash_ct": hash_ct}

    async def recusar(self, apelido: str, pres_ex_id: str) -> dict:
        ag, _, _ = self.agente(apelido)
        await ag.recusar_pedido(pres_ex_id, "recusado pelo titular")
        return {"recusado": True}

    async def _esperar_pendencia(self, apelido: str, conn_id: str | None, timeout=20) -> str:
        async with asyncio.timeout(timeout):
            while True:
                for p in await self.pendencias(apelido):
                    if conn_id is None or p["conexao"] == conn_id:
                        return p["pres_ex_id"]
                await asyncio.sleep(0.5)

    # ------------------------------------------------------------ Groth16 contra a raiz do contrato
    async def provar_groth16(self, apelido: str, evento_id: str, verificador: str, tau: int) -> dict:
        verificador = verificador.rstrip("/")
        mat = self.material(apelido, evento_id)
        _, _, seg = self.agente(apelido)
        if mat["g"] < tau:
            raise ErroCarteira(f"sua reputação não satisfaz Γ ≥ {tau}: a prova não pode ser gerada", 409)
        r = await self.http.post(f"{verificador}/api/verificador/groth16/desafio", json={"tau": tau})
        _checar(r)
        ch = r.json()
        entrada = {"raiz": mat["raiz"], "tau": ch["tau"], "desafio": ch["desafio"], "g": mat["g"], "s": mat["s"],
                   "sid": seg["sid"], "irmaos": mat["irmaos"], "bits": [str(b) for b in mat["bits"]]}
        prova = await self.zk.provar(entrada)
        r = await self.http.post(f"{verificador}/api/verificador/groth16", json={"desafio": ch["desafio"], "prova": {
            "a": prova["a"], "b": prova["b"], "c": prova["c"]}})
        _checar(r)
        res = r.json()
        with self.tx() as s:
            self._log(s, apelido, "prova Groth16", tau=tau, aceito=res.get("aceito"), ms=prova["ms"])
        return {"prova_ms": prova["ms"], **res}

    # ------------------------------------------------------------ evento federado
    async def importar_federado(self, apelido: str, evento_id: str, federado: str) -> dict:
        federado = federado.rstrip("/")
        mat = self.material(apelido, evento_id)
        with self.tx() as s:
            usados = set(s.scalars(select(UsoCifrado.hash_ct).where(UsoCifrado.apelido == apelido)))
        livres = [c for c in mat["textos_cifrados"] if c["hash_ct"] not in usados]
        if not livres:
            raise ErroCarteira("todos os textos cifrados já foram usados", 409)
        r = await self.http.post(f"{federado}/api/federado/pedido")
        _checar(r)
        ped = r.json()
        rec = await self.receber_convite_url(apelido, ped["convite_url"])
        px = await self._esperar_pendencia(apelido, rec["conexao"])
        env = await self.aceitar(apelido, px, destino=federado)
        ct = next(c for c in livres if c["hash_ct"] == env["hash_ct"])
        async with asyncio.timeout(20):
            while True:
                r = await self.http.post(f"{federado}/api/federado/importar",
                                         json={"pedido_id": ped["pedido_id"], "ct": ct["ct"]})
                if r.status_code != 409 or r.json().get("erro") != "apresentacao":
                    break
                await asyncio.sleep(0.5)
        _checar(r)
        return r.json()

    # ------------------------------------------------------------ exportação
    def exportar(self, apelido: str, senha: str) -> str:
        with self.tx() as s:
            t, seg = self._titular(s, apelido)
            if not conferir_senha(senha, t.senha_hash):
                raise ErroCarteira("senha incorreta", 403)
            vinc = [{"evento_id": v.evento_id, "portal_url": v.portal_url, "cid": v.cid,
                     "material": self.cofre.abrir(v.material) if v.material else None}
                    for v in s.scalars(select(Vinculo).where(Vinculo.apelido == apelido))]
            self._log(s, apelido, "pacote exportado")
        return pacote_cifrado(senha, {"did": t.did, "sid": seg["sid"], "c_id": t.c_id, "eventos": vinc})

    def conferir_pacote(self, pacote: str, senha: str) -> dict:
        p = abrir_pacote(senha, pacote)
        return {"did": p["did"], "c_id": p["c_id"], "eventos": [e["evento_id"] for e in p["eventos"]]}


def _checar(r: httpx.Response):
    if r.status_code >= 400:
        try:
            corpo = r.json()
            msg = corpo.get("mensagem") or corpo.get("detail") or r.text
        except Exception:
            msg = r.text
        raise ErroCarteira(f"{r.request.url.path}: {msg}", r.status_code)
