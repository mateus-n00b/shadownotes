"""Encerramento do evento: commitments → raiz de Merkle no contrato → credenciais.

1. Fecha as apresentações em andamento (aplica a regra) e congela as contas.
2. Para cada conta i: s_i aleatório no campo e folha_i = Poseidon(Γ_i, s_i, C_id_i).
3. Árvore de Merkle (profundidade 10) e publicação da raiz no contrato global.
4. Emite ReputacaoEvento (AnonCreds) a cada conexão e, para quem optou,
   n_cifradas textos cifrados sob a chave da federação com ReputacaoCifrada(hash_ct).
5. A abertura (Γ, s, caminho) e os textos cifrados ficam disponíveis para a
   carteira buscar com DID-auth (POST /api/carteira/abertura).
"""
from __future__ import annotations

import logging
import secrets

from sqlalchemy import select

from ..comum.zkcli import P
from . import db as m
from .estado import Estado
from .servico import cfg, encerrar_apresentacao, exigir_fase, set_cfg

log = logging.getLogger("shadownotes.encerramento")


def _progresso(st: Estado, **kw):
    with st.tx() as s:
        atual = cfg(s, "encerramento", {}) or {}
        atual.update(kw)
        set_cfg(s, "encerramento", atual)


async def encerrar_evento(st: Estado) -> dict:
    t = st.agora()
    with st.tx() as s:
        exigir_fase(s, "andamento")
        set_cfg(s, "fase", "encerrando")
        set_cfg(s, "encerramento", {"etapa": "fechando apresentações", "inicio": t, "erros": []})
        for a in s.scalars(select(m.Apresentacao).where(m.Apresentacao.estado.not_in(("encerrada", "cancelada")))):
            if a.estado in ("aberta", "perguntas"):
                encerrar_apresentacao(s, st.prm, a.id, t)
            else:
                a.estado = "cancelada"
        contas = [(c.cid, c.g, c.c_id) for c in s.scalars(select(m.Conta).order_by(m.Conta.criada_em, m.Conta.cid))]
    if len(contas) > 2 ** st.cfg.profundidade_merkle:
        raise RuntimeError("mais contas que folhas na árvore")

    _progresso(st, etapa="commitments", total=len(contas))
    sais = {cid: secrets.randbelow(P - 1) + 1 for cid, _, _ in contas}
    folhas = [await st.zk.poseidon(g, sais[cid], int(c_id)) for cid, g, c_id in contas]
    raiz, caminhos = await st.zk.merkle(folhas, st.cfg.profundidade_merkle) if folhas else (0, [])

    _progresso(st, etapa="publicando raiz", raiz=str(raiz))
    publicacao = None
    if st.cadeia and folhas:
        publicacao = await st.cadeia.publicar_raiz(st.cfg.evento_id, raiz, len(folhas), st.prm.hash())

    with st.tx() as s:
        for i, (cid, g, _) in enumerate(contas):
            s.merge(m.Abertura(cid=cid, g=g, s=str(sais[cid]), indice=i,
                               irmaos=caminhos[i]["irmaos"], bits=[int(b) for b in caminhos[i]["bits"]]))
        set_cfg(s, "raiz", {"raiz": str(raiz), "folhas": len(folhas), "regra": "0x" + st.prm.hash().hex(),
                            "publicacao": publicacao})
        set_cfg(s, "fase", "encerrado")
    _progresso(st, etapa="emitindo credenciais")
    r = await emitir_credenciais(st)
    _progresso(st, etapa="concluído", fim=st.agora(), **r)
    return {"raiz": str(raiz), "folhas": len(folhas), "publicacao": publicacao, **r}


async def emitir_credenciais(st: Estado) -> dict:
    """Idempotente: emite só o que ainda não foi emitido (pode ser chamado de novo)."""
    with st.tx() as s:
        ids = cfg(s, "aries", {}) or {}
        raiz = (cfg(s, "raiz", {}) or {}).get("raiz", "0")
        pendentes = []
        for c in s.scalars(select(m.Conta).order_by(m.Conta.criada_em)):
            emitidas: dict[str, int] = {}
            for e in s.scalars(select(m.Emissao).where(m.Emissao.cid == c.cid, m.Emissao.estado != "falhou")):
                emitidas[e.tipo] = emitidas.get(e.tipo, 0) + 1
            pendentes.append((c.cid, c.g, c.conn_id, c.cifrar, emitidas))
    emitidas_rep = emitidas_ct = sem_conexao = 0
    erros = []
    regra = st.prm.hash().hex()[:16]
    for cid, g, conn_id, cifrar, ja in pendentes:
        if not conn_id:
            sem_conexao += 1
            continue
        try:
            if not ja.get("ReputacaoEvento"):
                cx = await st.aries.emitir(conn_id, ids["creddef_rep"], {
                    "reputacao": g, "evento": st.cfg.evento_id, "valida_ate": st.cfg.valida_ate,
                    "regra": regra, "raiz_ref": hex(int(raiz))})
                with st.tx() as s:
                    s.add(m.Emissao(cid=cid, tipo="ReputacaoEvento", cred_ex_id=cx, estado="enviada", em=st.agora()))
                emitidas_rep += 1
            faltam = (st.cfg.n_cifradas if (cifrar and st.fhe) else 0) - ja.get("ReputacaoCifrada", 0)
            for _ in range(max(0, faltam)):
                ct = await st.fhe.cifrar(g)
                cx = await st.aries.emitir(conn_id, ids["creddef_ct"], {
                    "hash_ct": ct["hash_ct"], "evento": st.cfg.evento_id, "valida_ate": st.cfg.valida_ate,
                    "federacao": st.cfg.federacao})
                with st.tx() as s:
                    s.add(m.TextoCifrado(hash_ct=ct["hash_ct"], cid=cid, ct=ct["ct"], cred_ex_id=cx))
                    s.add(m.Emissao(cid=cid, tipo="ReputacaoCifrada", cred_ex_id=cx, estado="enviada",
                                    hash_ct=ct["hash_ct"], em=st.agora()))
                emitidas_ct += 1
        except Exception as e:  # segue com as demais contas
            log.exception("falha ao emitir para %s", cid)
            erros.append({"cid": cid, "erro": str(e)[:200]})
    return {"emitidas_reputacao": emitidas_rep, "emitidas_cifradas": emitidas_ct,
            "sem_conexao": sem_conexao, "erros": erros}
