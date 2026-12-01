"""Jornada completa do piloto contra a infraestrutura real.

Requer: make infra implantar; servidor do evento (com janelas curtas, ver
README) e carteira rodando. Cria 5 carteiras, credencia no evento, simula uma
sessão com troca de apresentadores, encerra o evento e exercita os três usos
posteriores (AnonCreds, Groth16 no contrato e evento federado com OpenFHE).

    SN_JANELA_S=12 SN_ROT_MIN_S=4 SN_ROT_MAX_S=6 SN_DESLOC_MIN_S=5 make evento
    make carteira
    make demo
"""
from __future__ import annotations

import asyncio
import os
import secrets
import sys
import time

import httpx

PORTAL = os.environ.get("SN_PORTAL_URL", "http://localhost:8100")
CARTEIRA = os.environ.get("SN_CARTEIRA_URL", "http://localhost:8200")
ORG = {"X-Chave-Organizador": os.environ.get("SN_CHAVE_ORGANIZADOR", "dev-organizador")}
T0 = time.time()


def log(quem, msg):
    print(f"[{time.time() - T0:6.1f}s] {quem:<10} {msg}", flush=True)


def ok(r: httpx.Response, *esperado):
    if r.status_code not in (esperado or (200, 201, 202)):
        raise SystemExit(f"FALHOU {r.request.method} {r.request.url.path}: {r.status_code} {r.text[:400]}")
    return r.json()


class Pessoa:
    def __init__(self, nome):
        self.nome = nome
        self.apelido = f"{nome}-{secrets.token_hex(2)}"
        self.carteira = httpx.AsyncClient(base_url=CARTEIRA, timeout=120)
        self.portal = httpx.AsyncClient(base_url=PORTAL, timeout=60)

    async def preparar(self, codigo, evento_id):
        r = ok(await self.carteira.post("/api/titulares", json={"apelido": self.apelido, "senha": "senha-forte-123"}))
        self.did = r["did"]
        jwt = ok(await self.portal.post("/api/inscricao", json={"codigo": codigo, "did": self.did}))["jwt"]
        r = ok(await self.carteira.post("/api/eventos/credenciar", json={"portal_url": PORTAL, "jwt": jwt}))
        self.cid, self.grupo = r["cid"], r["grupo"]
        url = ok(await self.carteira.post(f"/api/eventos/{evento_id}/portal"))["url"]
        r = await self.portal.get(url.replace(PORTAL, ""), follow_redirects=False)
        assert r.status_code == 303 and "sn_sessao" in r.cookies, r.text
        log(self.nome, f"carteira {self.did[:24]}…, conta {self.cid} ({self.grupo}), login no portal")

    async def ler(self, nonce, confirmar=False):
        return await self.portal.post("/api/leituras", json={"nonce": nonce, "confirmar_mudanca": confirmar})


async def main():
    org = httpx.AsyncClient(base_url=PORTAL, headers=ORG, timeout=60)
    ev = ok(await org.get("/api/evento"))
    if ev["fase"] != "inscricao":
        raise SystemExit("o evento não está na fase de inscrição: rode `make limpar` e suba tudo de novo")
    evento_id = ev["evento_id"]
    log("evento", f"{evento_id}; emissor did:sov:{ev['aries']['did']}; contrato {ev['contrato']['contrato']}")

    codigos = ok(await org.post("/api/org/convites", json={"quantidade": 5}))["codigos"]
    s1 = ok(await org.post("/api/org/sessoes", json={"id": "S1", "nome": "Segurança", "sala": "Auditório",
                                                     "apresentacoes": ["Trabalho A", "Trabalho B"]}))
    s2 = ok(await org.post("/api/org/sessoes", json={"id": "S2", "nome": "Redes", "sala": "Sala 2",
                                                     "apresentacoes": ["Trabalho C"]}))
    c1, c2 = {"X-Token": s1["token_coordenador"]}, {"X-Token": s2["token_coordenador"]}
    log("org", "5 convites, sessões S1 (2 trabalhos) e S2 (1 trabalho)")

    nomes = ["ana", "bia", "carlos", "dani", "edu"]
    p = {n: Pessoa(n) for n in nomes}
    t = time.time()
    for n, cod in zip(nomes, codigos):
        await p[n].preparar(cod, evento_id)
    log("tempo", f"credenciamento + login: {(time.time() - t) / 5:.2f} s por pessoa")
    for n in ("ana", "carlos", "dani"):
        ok(await p[n].portal.post("/api/eu/cifrar", json={"cifrar": True}))
    ok(await org.post("/api/org/fase", json={"fase": "andamento"}))

    async def qr(sid, tok):
        return ok(await org.get(f"/api/projetor/{sid}", params={"token": tok}))["qr"]

    # ---- abertura do Trabalho A e, em paralelo, do Trabalho C
    ok(await org.post("/api/coord/S1/troca", json={"abre": "S1T1"}, headers=c1))
    ok(await org.post("/api/coord/S2/troca", json={"abre": "S2T1"}, headers=c2))
    q = await qr("S1", s1["token_projetor"])
    log("projetor", f"S1 janela {q['janela']}: QR {q['url']} (código {q['codigo']})")
    for n in nomes:
        ok(await p[n].ler(q["nonce"]))
    q2 = await qr("S2", s2["token_projetor"])
    r = await p["ana"].ler(q2["nonce"])
    log("ana", f"lê o QR da S2 repassado por um amigo → {r.status_code} {r.json()['erro']}")
    assert r.json()["erro"] == "sem_confirmacao"

    nota = ok(await p["ana"].portal.post("/api/apresentacoes/S1T1/itens",
                                         json={"tipo": "nota", "texto": "Boa motivação do problema"}))["id"]
    spam = ok(await p["bia"].portal.post("/api/apresentacoes/S1T1/itens", json={"tipo": "nota", "texto": "compre já"}))["id"]
    perg = ok(await p["carlos"].portal.post("/api/apresentacoes/S1T1/itens",
                                            json={"tipo": "pergunta", "texto": "Como escala para 1000 nós?"}))["id"]
    for n in ("bia", "dani", "edu"):
        ok(await p[n].portal.post(f"/api/itens/{nota}/avaliacoes", json={"sinal": "voto"}))
    for n in ("ana", "carlos", "dani"):
        ok(await p[n].portal.post(f"/api/itens/{spam}/avaliacoes", json={"sinal": "sinalizar"}))
    for n in ("ana", "dani"):
        ok(await p[n].portal.post(f"/api/itens/{perg}/avaliacoes", json={"sinal": "voto"}))
    log("sala", "3 itens, 8 avaliações; Edu vai sair antes do encerramento")
    top = ok(await org.post("/api/coord/S1/perguntas", json={"apresentacao": "S1T1"}, headers=c1))["top"]
    log("coord", f"Top N projetado: {[x['texto'] for x in top]}")

    # ---- troca: encerramento de A e abertura de B (espera a janela anterior fechar)
    while True:
        r = await org.post("/api/coord/S1/troca", json={"fecha": "S1T1", "abre": "S1T2"}, headers=c1)
        if r.status_code != 409:
            ok(r)
            break
        await asyncio.sleep(1)
    q = await qr("S1", s1["token_projetor"])
    for n in ("ana", "bia", "carlos", "dani"):
        ok(await p[n].ler(q["nonce"]))
    log("projetor", f"S1 janela {q['janela']} (encerramento de A + abertura de B): 4 leituras")
    est = ok(await org.get("/api/coord/S1", headers=c1))
    while next(a for a in est["apresentacoes"] if a["id"] == "S1T1")["estado"] != "encerrada":
        await asyncio.sleep(1)
        est = ok(await org.get("/api/coord/S1", headers=c1))
    log("servidor", f"Trabalho A encerrado: {next(a for a in est['apresentacoes'] if a['id'] == 'S1T1')['resumo']}")
    for n in nomes:
        tela = ok(await p[n].portal.get("/api/eu"))
        log(n, f"tela: grupo {tela['grupo']}, rótulo {tela['rotulo']}, reputação {tela['reputacao']}")

    # ---- encerramento do evento
    ok(await org.post("/api/org/encerrar-evento"))
    t = time.time()
    while True:
        prog = ok(await org.get("/api/org/encerramento"))
        if prog.get("etapa") == "concluído" or prog.get("falha"):
            break
        await asyncio.sleep(1)
    if prog.get("falha"):
        raise SystemExit(f"encerramento falhou: {prog['falha']}")
    ev = ok(await org.get("/api/evento"))
    log("servidor", f"encerramento em {time.time() - t:.1f} s: raiz {ev['raiz']['raiz'][:18]}… publicada "
                    f"(tx {ev['raiz']['publicacao']['tx'][:14]}…, gas {ev['raiz']['publicacao']['gas']}); "
                    f"{prog['emitidas_reputacao']} ReputacaoEvento, {prog['emitidas_cifradas']} ReputacaoCifrada")

    # espera as credenciais chegarem às carteiras
    for n in nomes:
        for _ in range(60):
            eu = ok(await p[n].carteira.get("/api/eu"))
            esperado = 3 if n in ("ana", "carlos", "dani") else 1
            if len(eu["credenciais"]) >= esperado:
                break
            await asyncio.sleep(1)
        rep = next(c for c in eu["credenciais"] if c["tipo"] == "ReputacaoEvento")
        log(n, f"credenciais na carteira: {len(eu['credenciais'])}; ReputacaoEvento.reputacao = "
               f"{rep['atributos']['reputacao']}")
        ok(await p[n].carteira.post(f"/api/eventos/{evento_id}/abertura"))

    # ---- uso 1: predicado AnonCreds (sem revelar Γ)
    for n, minimo in (("ana", 300), ("bia", 300)):
        o = ok(await org.post("/api/verificador/anoncreds", json={"minimo": minimo, "maximo": 1000}))
        conn = ok(await p[n].carteira.post("/api/convites", json={"url": o["convite_url"]}))["conexao"]
        recusou = False
        for etapa in range(o["etapas"]):  # a faixa chega em dois pedidos na mesma conexão
            pend = []
            for _ in range(40):
                pend = [x for x in ok(await p[n].carteira.get("/api/pendencias")) if x["conexao"] == conn]
                if pend:
                    break
                await asyncio.sleep(0.5)
            r = await p[n].carteira.post(f"/api/pendencias/{pend[0]['pres_ex_id']}/aceitar")
            if r.status_code != 200:
                log(n, f"AnonCreds {pend[0]['predicados']}: a carteira não consegue provar ({r.status_code})")
                recusou = True
                break
        if recusou:
            continue
        for _ in range(40):
            res = ok(await org.get(f"/api/verificador/anoncreds/{o['pedido_id']}"))
            if res["estado"] in ("done", "abandoned"):
                break
            await asyncio.sleep(0.5)
        log(n, f"AnonCreds {minimo} ≤ Γ ≤ 1000: verificado={res['verificado']}, revelado={res['revelado']}")

    # ---- uso 2: Groth16 contra a raiz do contrato
    for n in ("ana", "bia"):
        r = await p[n].carteira.post("/api/provas/groth16", json={"evento_id": evento_id, "verificador_url": PORTAL,
                                                                  "tau": 300})
        j = r.json()
        log(n, f"Groth16 Γ ≥ 300 no contrato: {j.get('aceito', False)} "
               f"{'(prova em ' + str(j.get('prova_ms')) + ' ms, gas ' + str(j.get('gas')) + ')' if r.status_code == 200 else j.get('erro')}")

    # ---- uso 3: evento federado com OpenFHE
    pseud = []
    for n in ("ana", "carlos", "dani"):
        j = ok(await p[n].carteira.post("/api/federado/importar", json={"evento_id": evento_id, "federado_url": PORTAL}))
        pseud.append(j["pseudonimo"])
        log(n, f"texto cifrado importado pelo evento federado como {j['pseudonimo']} (hash {j['hash_ct'][:12]}…)")
    r = await org.post("/api/federado/placar", json={"pseudonimos": pseud[:2]})
    log("federado", f"placar com 2 votantes: {r.status_code} ({r.json().get('mensagem', '')[:50]})")
    j = ok(await org.post("/api/federado/placar", json={"pseudonimos": pseud}))
    log("federado", f"placar com 3 votantes: soma ponderada decifrada = {j['soma_ponderada']}")

    pac = ok(await p["ana"].carteira.post("/api/exportar", json={"senha": "senha-forte-123"}))["pacote"]
    conf = ok(await p["ana"].carteira.post("/api/pacote/conferir", json={"pacote": pac, "senha": "senha-forte-123"}))
    log("ana", f"pacote exportado ({len(pac)} bytes) aberto com a senha: eventos {conf['eventos']}")
    painel = ok(await org.get("/api/org/painel"))
    log("org", f"painel: leituras {painel['leituras']}, recusas {painel['recusas']}, emissões {painel['emissoes']}")
    log("fim", "jornada completa")


if __name__ == "__main__":
    asyncio.run(main())
    sys.exit(0)
