"""Jornada completa do servidor do evento sobre adaptadores falsos.

ACA-Py e contrato são falsos; o helper ZK (Poseidon, Merkle, Groth16) é real,
e o serviço FHE é o de fhe/servico.py com o backend emulado.
"""
from __future__ import annotations

import secrets

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from shadownotes.comum.didauth import assinar_jws_local
from shadownotes.comum.zkcli import P, ZkCliente
from shadownotes.evento import db as m
from shadownotes.evento import servico as sv
from shadownotes.evento.app import criar_app, preparar_infra
from shadownotes.evento.config import ConfigEvento
from shadownotes.evento.db import criar_banco
from shadownotes.evento.estado import Estado
from shadownotes.evento.integracoes import ClienteFHE
from shadownotes.evento.regra import Parametros, Registro, ItemRes, atualizar

from .falsos import FalsaCadeia, FalsoAries, Relogio, fhe_emulado

ORG = {"X-Chave-Organizador": "org-teste"}


class Pessoa:
    def __init__(self, nome, app, st):
        self.nome, self.st = nome, st
        self.chave = Ed25519PrivateKey.generate()
        self.sid = secrets.randbelow(P - 1) + 1
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
        self.did = assinar_jws_local(self.chave, {})[1]
        self.cid = None

    def jws(self, payload):
        return assinar_jws_local(self.chave, payload)[0]

    async def post(self, rota, corpo=None, **kw):
        return await self.http.post(rota, json=corpo or {}, **kw)

    async def credenciar(self, codigo, g0=380):
        jwt = (await self.post("/api/inscricao", {"codigo": codigo, "did": self.did})).json()["jwt"]
        d = (await self.post("/api/didauth/desafio", {"finalidade": "credenciamento"})).json()
        self.st.aries.conectar(d["convite"]["invi_msg_id"])
        c_id = str(await self.st.zk.poseidon(self.sid))
        r = await self.post("/api/credenciamento", {"jwt": jwt, "c_id": c_id, "jws": self.jws(
            {"desafio": d["desafio"], "aud": d["aud"], "invi_msg_id": d["convite"]["invi_msg_id"], "c_id": c_id})})
        assert r.status_code == 200, r.text
        self.cid, self.jwt = r.json()["cid"], jwt
        with self.st.tx() as s:  # escore inicial fixo para conferir a regra
            c = s.get(m.Conta, self.cid)
            c.g = c.g0 = g0
        return r.json()

    async def didauth(self, finalidade):
        d = (await self.post("/api/didauth/desafio", {"finalidade": finalidade})).json()
        return self.jws({"desafio": d["desafio"], "aud": d["aud"], "finalidade": finalidade})

    async def entrar(self):
        r = await self.post("/api/sessao/carteira", {"jws": await self.didauth("login")})
        assert r.status_code == 200, r.text
        r = await self.http.get(r.json()["url"].replace(self.st.cfg.portal_url, ""))
        assert r.status_code == 303

    async def ler(self, nonce=None, codigo=None, confirmar=False):
        return await self.post("/api/leituras", {"nonce": nonce, "codigo": codigo, "confirmar_mudanca": confirmar})


@pytest.fixture
async def mundo():
    rel = Relogio()
    cfg = ConfigEvento(banco="sqlite:///:memory:", chave_organizador="org-teste", fhe_url="",
                       portal_url="http://testserver", p_dia=4, n_cifradas=2, decaimento="dia")
    zk = ZkCliente()
    st = Estado(cfg=cfg, sessoes=criar_banco(cfg.banco), aries=FalsoAries(), cadeia=None,
                fhe=ClienteFHE("", cliente=fhe_emulado()), zk=zk, relogio=rel)
    st.cadeia = FalsaCadeia(zk)
    await preparar_infra(st)
    app = criar_app(st, preparar=False, tick=False)
    org = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=ORG)
    yield st, app, org, rel
    await zk.fechar()


def tick(st):
    with st.tx() as s:
        return sv.tick(s, st.prm, st.agora())


async def qr(org, sid, token):
    r = await org.get(f"/api/projetor/{sid}", params={"token": token})
    return r.json()["qr"]


def test_regra_e_calibracao():
    prm = Parametros.calibrar(4, decaimento="dia")
    assert prm.lam == 60
    assert Parametros.calibrar(12, decaimento="dia").lam == 161
    assert Parametros.calibrar().lam == 16          # por trabalho: (π + c)/Γ̄0
    # equilíbrio: quem assiste e vota em tudo mantém o escore médio
    g = 375
    for _ in range(4):
        g = atualizar(g, Registro(pres=1, voto=1, beta=10), prm)
    assert abs(atualizar(g, Registro(d=1), prm) - 375) <= 2
    # exemplo da proposta: T1 de Ana com pergunta no Top N (+3 +3 +20 +30)
    p = Parametros(lam=161, decaimento="dia")
    assert atualizar(380, Registro(pres=1, voto=1, beta=40, itens=(ItemRes(16, 1, 0),)), p) == 380 + 6 + 20 + 30
    assert atualizar(400, Registro(pres=1, beta=10, itens=(ItemRes(1, 0, 1),)), p) == (400 + 3) // 2  # item sinalizado não soma ganho


async def test_jornada_completa(mundo):
    st, app, org, rel = mundo
    codigos = (await org.post("/api/org/convites", json={"quantidade": 8})).json()["codigos"]
    s1 = (await org.post("/api/org/sessoes", json={"id": "S1", "nome": "Sessão 1", "sala": "Auditório",
                                                   "apresentacoes": ["P1", "P2"]})).json()
    s2 = (await org.post("/api/org/sessoes", json={"id": "S2", "nome": "Sessão 2", "sala": "Sala 2",
                                                   "apresentacoes": ["Q1"]})).json()
    tc1, tc2 = {"X-Token": s1["token_coordenador"]}, {"X-Token": s2["token_coordenador"]}

    nomes = ["ana", "bia", "carlos", "dani", "edu", "fabi", "gil"]
    p = {n: Pessoa(n, app, st) for n in nomes}
    for n, cod in zip(nomes, codigos):
        await p[n].credenciar(cod)
        await p[n].entrar()

    # ---- ataques no credenciamento
    intruso = Pessoa("intruso", app, st)
    r = await intruso.post("/api/inscricao", {"codigo": codigos[0], "did": intruso.did})
    assert r.status_code == 403  # convite já usado
    d = (await intruso.post("/api/didauth/desafio", {"finalidade": "credenciamento"})).json()
    st.aries.conectar(d["convite"]["invi_msg_id"])
    r = await intruso.post("/api/credenciamento", {"jwt": p["ana"].jwt, "c_id": "5", "jws": intruso.jws(
        {"desafio": d["desafio"], "aud": d["aud"], "invi_msg_id": d["convite"]["invi_msg_id"], "c_id": "5"})})
    assert r.json()["erro"] == "posse_did"  # JWT roubado de Ana (cnf.kid é o DID dela)
    r = await p["ana"].post("/api/credenciamento", {"jwt": p["ana"].jwt, "c_id": "5", "jws": p["ana"].jws(
        {"desafio": d["desafio"], "aud": d["aud"], "invi_msg_id": d["convite"]["invi_msg_id"], "c_id": "5"})})
    assert r.json()["erro"] in ("jti", "did_repetido")  # JWT reaproveitado

    for n in ("ana", "carlos", "dani"):
        assert (await p[n].post("/api/eu/cifrar", {"cifrar": True})).status_code == 200
    r = await p["ana"].ler(nonce="x")
    assert r.json()["erro"] == "fase"
    assert (await org.post("/api/org/fase", json={"fase": "andamento"})).status_code == 200

    # ---- abertura de P1 (S1) e de Q1 (S2), em paralelo
    assert (await org.post("/api/coord/S1/troca", json={"abre": "S1T1"}, headers=tc1)).status_code == 200
    assert (await org.post("/api/coord/S2/troca", json={"abre": "S2T1"}, headers=tc2)).status_code == 200
    r = await org.post("/api/coord/S1/troca", json={"fecha": "S1T1"}, headers=tc1)
    assert r.json()["erro"] == "janela_ativa"
    q0 = await qr(org, "S1", s1["token_projetor"])
    q0b = await qr(org, "S2", s2["token_projetor"])
    assert q0["alvos"] == [{"apresentacao": "S1T1", "papel": "abertura"}]
    r = await org.get("/api/projetor/S1", params={"token": "errado"})
    assert r.status_code == 403  # sem token não se obtém o nonce remotamente

    for n in ("ana", "bia", "carlos", "dani", "edu", "gil"):
        r = await p[n].ler(nonce=q0["nonce"])
        assert r.status_code == 200, r.text
    r = await p["ana"].ler(nonce=q0["nonce"])
    assert r.json()["repetida"] is True
    # Fabi lê dois nonces da mesma janela (por código curto) e sai antes do encerramento
    assert (await p["fabi"].ler(codigo=q0["codigo"].lower())).status_code == 200
    rel.avancar(q0["troca_em"] - rel.t + 1)
    q0n = await qr(org, "S1", s1["token_projetor"])
    assert q0n["nonce"] != q0["nonce"]
    assert (await p["fabi"].ler(nonce=q0n["nonce"])).status_code == 200
    rel.avancar(st.prm.tolerancia_qr + 2)
    r = await p["edu"].ler(nonce=q0["nonce"])  # foto do QR anterior, depois da tolerância
    assert r.json().get("erro") == "vencido"

    # Gil recebe o QR da S2 de um amigo
    r = await p["gil"].ler(nonce=(await qr(org, "S2", s2["token_projetor"]))["nonce"])
    assert r.status_code == 409 and r.json()["erro"] == "sem_confirmacao"
    r = await p["gil"].ler(nonce=(await qr(org, "S2", s2["token_projetor"]))["nonce"], confirmar=True)
    assert r.json()["erro"] == "deslocamento"
    assert q0b

    rel.avancar(st.prm.janela)  # fim da janela de abertura; palestra
    r = await p["ana"].post("/api/apresentacoes/S1T1/itens", {"tipo": "nota", "texto": "Ótimo resultado"})
    nota_ana = r.json()["id"]
    nota_bia = (await p["bia"].post("/api/apresentacoes/S1T1/itens", {"tipo": "nota", "texto": "spam"})).json()["id"]
    perg = (await p["carlos"].post("/api/apresentacoes/S1T1/itens",
                                   {"tipo": "pergunta", "texto": "E a escalabilidade?"})).json()["id"]
    zeca = Pessoa("zeca", app, st)
    await zeca.credenciar(codigos[7])
    await zeca.entrar()
    r = await zeca.post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})
    assert r.json()["erro"] == "sem_leitura"
    r = await p["ana"].post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})
    assert r.json()["erro"] == "proprio_item"
    assert (await p["dani"].post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})).status_code == 200
    r = await p["dani"].post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})
    assert r.json()["erro"] == "voto_duplo"
    assert (await p["edu"].post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})).status_code == 200
    for n in ("ana", "carlos", "dani", "fabi"):
        assert (await p[n].post(f"/api/itens/{nota_bia}/avaliacoes", {"sinal": "sinalizar"})).status_code == 200
    for n in ("ana", "dani"):
        await p[n].post(f"/api/itens/{perg}/avaliacoes", {"sinal": "voto"})
    tela_cega = [(await p[n].http.get("/api/eu")).json() for n in nomes]
    assert any(t["grupo"] == "cego" and t["reputacao"] is None for t in tela_cega)
    assert any(t["grupo"] == "informado" and t["reputacao"] == 380 for t in tela_cega)

    rel.avancar(600)
    top = (await org.post("/api/coord/S1/perguntas", json={"apresentacao": "S1T1"}, headers=tc1)).json()["top"]
    assert top[0]["id"] == perg
    r = await p["bia"].post("/api/apresentacoes/S1T1/itens", {"tipo": "nota", "texto": "tarde"})
    assert r.json()["erro"] == "estado"

    # ---- troca: encerramento de P1 e abertura de P2 (uma leitura conta para os dois)
    assert (await org.post("/api/coord/S1/troca", json={"fecha": "S1T1", "abre": "S1T2"}, headers=tc1)).status_code == 200
    q1 = await qr(org, "S1", s1["token_projetor"])
    for n in ("ana", "bia", "carlos", "dani", "gil"):
        assert (await p[n].ler(nonce=q1["nonce"])).status_code == 200, n
    # Gil lê o encerramento de P1 e, 100 s depois, confirma a mudança para a S2 (Q1 segue ativa)
    rel.avancar(100)
    q1b = await qr(org, "S2", s2["token_projetor"])
    assert q1b is None  # janela da S2 já fechou; abre outra (surpresa) para Gil conseguir ler
    assert (await org.post("/api/coord/S2/surpresa", json={"apresentacao": "S2T1"}, headers=tc2)).status_code == 200
    r = await p["gil"].ler(nonce=(await qr(org, "S2", s2["token_projetor"]))["nonce"], confirmar=True)
    assert r.status_code == 200, r.text
    r = await p["gil"].post(f"/api/itens/{nota_ana}/avaliacoes", {"sinal": "voto"})
    assert r.json()["erro"] == "mudou_de_sala"

    rel.avancar(st.prm.janela)
    fechadas = tick(st)
    assert "S1T1" in fechadas
    with st.tx() as s:
        g = {n: s.get(m.Conta, p[n].cid).g for n in nomes}
        resumo = s.get(m.Apresentacao, "S1T1").resumo
    # presentes: ana, bia, carlos, dani, gil → β = 5
    assert resumo["presentes"] == 5 and resumo["avaliacoes_descartadas"] == 2
    assert g["ana"] == 380 + 3 + 3 + 50 * 1 // 5               # nota com 1 voto válido (Edu saiu)
    assert g["bia"] == (380 + 3) // 2                          # sinalizada por 3 presentes (Fabi não conta)
    assert g["carlos"] == 380 + 3 + 3 + 50 * 2 // 5 + 30       # pergunta no Top N
    assert g["dani"] == 386
    assert g["gil"] == 383                                     # presente, não votou
    assert g["edu"] == 380 and g["fabi"] == 380                # sem duas janelas: sem presença

    # ---- virada de dia e encerramento do evento
    with st.tx() as s:
        sv.virar_dia(s, st.prm, st.agora())
        g_ana = s.get(m.Conta, p["ana"].cid).g
    assert g_ana == (380 + 3 + 3 + 10) * 940 // 1000
    r = await org.post("/api/org/encerrar-evento")
    assert r.status_code == 202
    await st.tarefas["encerramento"]
    prog = (await org.get("/api/org/encerramento")).json()
    assert prog["fase"] == "encerrado" and prog["etapa"] == "concluído", prog
    assert prog["emitidas_reputacao"] == 8 and prog["emitidas_cifradas"] == 6
    r = await p["ana"].ler(nonce="x")
    assert r.json()["erro"] == "fase"

    # ---- carteira de Ana busca a abertura e prova Γ ≥ τ ao contrato de outro evento
    ab = (await p["ana"].post("/api/carteira/abertura", {"jws": await p["ana"].didauth("abertura")})).json()
    assert ab["g"] == g_ana and len(ab["textos_cifrados"]) == 2
    ver = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
    ch = (await ver.post("/api/verificador/groth16/desafio", json={"tau": 300})).json()
    entrada = {"raiz": ab["raiz"], "tau": ch["tau"], "desafio": ch["desafio"], "g": ab["g"], "s": ab["s"],
               "sid": p["ana"].sid, "irmaos": ab["irmaos"], "bits": [str(b) for b in ab["bits"]]}
    prova = await st.zk.provar(entrada)
    r = await ver.post("/api/verificador/groth16", json={"desafio": ch["desafio"], "prova": prova})
    assert r.json()["aceito"] is True, r.text
    r = await ver.post("/api/verificador/groth16", json={"desafio": ch["desafio"], "prova": prova})
    assert r.status_code == 401  # desafio consumido
    ch2 = (await ver.post("/api/verificador/groth16/desafio", json={"tau": 300})).json()
    r = await ver.post("/api/verificador/groth16", json={"desafio": ch2["desafio"], "prova": prova})
    assert r.json()["aceito"] is False  # prova amarrada a outro desafio
    ab_bia = (await p["bia"].post("/api/carteira/abertura", {"jws": await p["bia"].didauth("abertura")})).json()
    with pytest.raises(Exception):  # Γ de Bia < τ: o circuito não deixa provar
        await st.zk.provar({**entrada, "g": ab_bia["g"], "s": ab_bia["s"], "sid": p["bia"].sid,
                            "irmaos": ab_bia["irmaos"], "bits": [str(b) for b in ab_bia["bits"]]})

    # ---- verificador AnonCreds (predicado e faixa)
    cred = {n: next(e for e in st.aries.emitidas if e["cred_def_id"] == "Th7:3:CL:1:rep"
                    and e["atributos"]["reputacao"] == str(g_n)) for n, g_n in [("ana", g_ana)]}
    o = (await ver.post("/api/verificador/anoncreds", json={"minimo": 350, "maximo": 400})).json()
    assert st.aries.responder(o["pedido_id"], cred["ana"])
    r = (await ver.get(f"/api/verificador/anoncreds/{o['pedido_id']}")).json()
    assert r["verificado"] is True and r["revelado"] == {"evento": st.cfg.evento_id}
    o = (await ver.post("/api/verificador/anoncreds", json={"minimo": 380})).json()
    assert not st.aries.responder(o["pedido_id"], cred["ana"])  # 372 < 380

    # ---- evento federado: importa os textos cifrados e pondera votos sem ver valores
    importados = []
    for n in ("ana", "carlos", "dani"):
        ab_n = ab if n == "ana" else (await p[n].post("/api/carteira/abertura",
                                                      {"jws": await p[n].didauth("abertura")})).json()
        ct = ab_n["textos_cifrados"][0]
        cred_ct = next(e for e in st.aries.emitidas if e["atributos"].get("hash_ct") == ct["hash_ct"])
        o = (await ver.post("/api/federado/pedido")).json()
        assert st.aries.responder(o["pedido_id"], cred_ct)
        r = await ver.post("/api/federado/importar", json={"pedido_id": o["pedido_id"], "ct": ct["ct"]})
        assert r.status_code == 200, r.text
        importados.append(r.json()["pseudonimo"])
        if n == "ana":
            o2 = (await ver.post("/api/federado/pedido")).json()
            st.aries.responder(o2["pedido_id"], cred_ct)
            r = await ver.post("/api/federado/importar", json={"pedido_id": o2["pedido_id"], "ct": ct["ct"]})
            assert r.status_code == 409  # mesmo texto cifrado de novo
            outro = ab_n["textos_cifrados"][1]["ct"]
            r = await ver.post("/api/federado/importar", json={"pedido_id": o2["pedido_id"], "ct": outro})
            assert r.json()["erro"] == "hash"
    r = await ver.post("/api/federado/placar", json={"pseudonimos": importados[:2]})
    assert r.status_code == 409
    r = (await ver.post("/api/federado/placar", json={"pseudonimos": importados})).json()
    with st.tx() as s:
        esperado = sum(s.get(m.Conta, p[n].cid).g for n in ("ana", "carlos", "dani"))
    assert r["soma_ponderada"] == esperado

    painel = (await org.get("/api/org/painel")).json()
    assert painel["recusas"]["sem_confirmacao"] == 1 and painel["recusas"]["deslocamento"] == 1
    assert painel["mudancas_de_sala"] == 1
    with st.tx() as s:
        assert s.scalar(select(m.Recusa).where(m.Recusa.motivo == "fase")) is not None


def test_decaimento_por_trabalho_em_sessoes_paralelas():
    """Uma unidade de decaimento por (bloco, ordem): sessões paralelas não somam decaimento,
    e quem assiste e vota em tudo, com Γ = Γ̄0, mantém o escore."""
    rel = Relogio()
    cfg = ConfigEvento(banco="sqlite:///:memory:", fhe_url="", decaimento="trabalho", janela_s=60)
    st = Estado(cfg=cfg, sessoes=criar_banco(cfg.banco), aries=None, cadeia=None, fhe=None, zk=None, relogio=rel)
    prm = st.prm
    assert prm.lam == 16
    with st.tx() as s:
        sv.set_cfg(s, "fase", "andamento")
        sv.criar_sessao(s, "A", "A", "Sala 1", 1, ["a1", "a2"], bloco="b1")
        sv.criar_sessao(s, "B", "B", "Sala 2", 1, ["b1", "b2", "b3"], bloco="b1")
        ana = sv.criar_conta(s, prm, "did:key:zana", "1", None, rel.t, g0=375).cid
        bia = sv.criar_conta(s, prm, "did:key:zbia", "2", None, rel.t, g0=375).cid
        fora = sv.criar_conta(s, prm, "did:key:zfora", "3", None, rel.t, g0=375).cid

    def janela(sid, fecha, abre, leitores, votos=()):
        with st.tx() as s:
            j = sv.abrir_troca(s, prm, sid, fecha, abre, rel.t)
            q = sv.qr_atual(s, sid, rel.t)
            for cid in leitores:
                sv.registrar_leitura(s, prm, s.get(m.Conta, cid), rel.t + 1, nonce=q["nonce"])
        return j

    # A (2 trabalhos) e B (3 trabalhos) em paralelo; Ana em A, Bia em B
    janela("A", None, "AT1", [ana]); janela("B", None, "BT1", [bia])
    for fa, aa, fb, ab in [("AT1", "AT2", "BT1", "BT2"), ("AT2", None, "BT2", "BT3")]:
        rel.avancar(600)
        janela("A", fa, aa, [ana]); janela("B", fb, ab, [bia])
        rel.avancar(cfg.janela_s + 10)
        with st.tx() as s:
            sv.tick(s, prm, rel.t)
    rel.avancar(600)
    janela("B", "BT3", None, [bia])
    rel.avancar(cfg.janela_s + 10)
    with st.tx() as s:
        sv.tick(s, prm, rel.t)
        unidades = sv.cfg(s, "unidades_decaidas")
        g = {c: s.get(m.Conta, c).g for c in (ana, bia, fora)}
    assert unidades == ["b1#1", "b1#2", "b1#3"]       # 3 unidades, não 5
    assert g[fora] == 375 * 984 // 1000 * 984 // 1000 * 984 // 1000   # 3 decaimentos sem ganho
    # Ana: 2 trabalhos assistidos (só π, não votou) e 3 decaimentos; Bia: 3 trabalhos e 3 decaimentos
    assert g[bia] == ((375 * 984 // 1000 + 3) * 984 // 1000 + 3) * 984 // 1000 + 3
    assert g[ana] == ((375 * 984 // 1000 + 3) * 984 // 1000 + 3) * 984 // 1000
