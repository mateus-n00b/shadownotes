"""Regras de negócio do servidor do evento (síncronas, sobre uma sessão do banco).

Cada função recebe a sessão do SQLAlchemy e o instante ``t`` (relógio injetado),
faz as checagens e grava. Erros de regra viram ``Recusado`` (HTTP 4xx), e as
leituras recusadas ficam registradas na tabela ``recusa`` para o experimento.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import db as m
from .regra import ItemRes, Parametros, Registro, atualizar, rotulo, sinalizado

FASES = ("inscricao", "andamento", "encerrando", "encerrado")


class Recusado(Exception):
    def __init__(self, codigo: str, mensagem: str, status: int = 400, **extra):
        super().__init__(mensagem)
        self.codigo, self.mensagem, self.status, self.extra = codigo, mensagem, status, extra


def sha(x: str) -> str:
    return hashlib.sha256(x.encode()).hexdigest()


# ---------------------------------------------------------------- configuração chave-valor

def cfg(s: Session, chave: str, padrao=None):
    r = s.get(m.Config, chave)
    return r.valor if r else padrao


def set_cfg(s: Session, chave: str, valor):
    r = s.get(m.Config, chave)
    if r:
        r.valor = valor
    else:
        s.add(m.Config(chave=chave, valor=valor))


def fase(s: Session) -> str:
    return cfg(s, "fase", "inscricao")


def exigir_fase(s: Session, *fases: str):
    if fase(s) not in fases:
        raise Recusado("fase", f"ação indisponível na fase atual ({fase(s)})", 409)


# ---------------------------------------------------------------- desafios de uso único

def novo_desafio(s: Session, finalidade: str, t: float, validade: float = 300, dados: dict | None = None) -> str:
    valor = secrets.token_urlsafe(24)
    s.add(m.Desafio(valor=valor, finalidade=finalidade, criado_em=t, expira_em=t + validade, dados=dados))
    return valor


def consumir_desafio(s: Session, valor: str, finalidade: str, t: float) -> m.Desafio:
    d = s.get(m.Desafio, valor)
    if d is None or d.finalidade != finalidade:
        raise Recusado("desafio", "desafio desconhecido", 401)
    if d.usado_em is not None:
        raise Recusado("desafio", "desafio já utilizado", 401)
    if t > d.expira_em:
        raise Recusado("desafio", "desafio expirado", 401)
    d.usado_em = t
    return d


# ---------------------------------------------------------------- credenciamento

def criar_conta(s: Session, prm: Parametros, did: str, c_id: str, conn_id: str | None, t: float,
                grupo: str | None = None, g0: int | None = None) -> m.Conta:
    if s.scalar(select(m.Conta).where(m.Conta.did == did)):
        raise Recusado("did_repetido", "este agente já está credenciado", 409)
    if grupo is None:
        # alterna os grupos para manter 50% / 50% (desenho experimental)
        n_inf = s.scalar(select(func.count()).where(m.Conta.grupo == "informado")) or 0
        n_cego = s.scalar(select(func.count()).where(m.Conta.grupo == "cego")) or 0
        grupo = "informado" if n_inf <= n_cego else "cego"
    if g0 is None:
        g0 = prm.g0_min + secrets.randbelow(prm.g0_max - prm.g0_min + 1)
    conta = m.Conta(cid="c" + secrets.token_hex(5), did=did, c_id=c_id, conn_id=conn_id, grupo=grupo,
                    g0=g0, g=g0, estadia=0, mudancas=0, criada_em=t)
    s.add(conta)
    s.add(m.Historico(cid=conta.cid, ref="inicio", g_antes=g0, g_depois=g0, detalhes={"g0": g0}, em=t))
    return conta


def tela(s: Session, prm: Parametros, conta: m.Conta) -> dict:
    """O que o portal mostra à conta. O servidor decide o que cada grupo vê."""
    encerrado = fase(s) == "encerrado"
    mostra = conta.grupo == "informado" or encerrado
    out = {"cid": conta.cid, "grupo": conta.grupo, "rotulo": rotulo(conta.g, prm), "fase": fase(s),
           "dia": cfg(s, "dia", 1), "sessao_corrente": conta.sessao_corrente, "cifrar": conta.cifrar,
           "reputacao": conta.g if mostra else None}
    if mostra:
        out["historico"] = [{"ref": h.ref, "antes": h.g_antes, "depois": h.g_depois, "detalhes": h.detalhes}
                            for h in s.scalars(select(m.Historico).where(m.Historico.cid == conta.cid)
                                               .order_by(m.Historico.id))]
    return out


# ---------------------------------------------------------------- programação

def criar_sessao(s: Session, sid: str, nome: str, sala: str, dia: int, titulos: list[str],
                 bloco: str | None = None) -> tuple[str, str]:
    """``bloco`` identifica o horário: sessões paralelas compartilham o bloco e,
    no decaimento por trabalho, o k-ésimo trabalho delas conta como uma única unidade."""
    if s.get(m.Sessao, sid):
        raise Recusado("sessao_existe", f"sessão {sid} já existe", 409)
    tc, tp = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    s.add(m.Sessao(id=sid, nome=nome, sala=sala, dia=dia, bloco=bloco, token_coord_hash=sha(tc),
                   token_proj_hash=sha(tp)))
    s.flush()
    for i, titulo in enumerate(titulos, 1):
        s.add(m.Apresentacao(id=f"{sid}T{i}", sessao_id=sid, ordem=i, titulo=titulo))
    return tc, tp


def autorizar_sessao(s: Session, sid: str, token: str, papel: str) -> m.Sessao:
    sessao = s.get(m.Sessao, sid)
    if sessao is None:
        raise Recusado("sessao", "sessão inexistente", 404)
    esperado = sessao.token_coord_hash if papel == "coordenador" else sessao.token_proj_hash
    # o token do coordenador também abre a tela do projetor
    ok = hmac.compare_digest(sha(token or ""), esperado) or (
        papel == "projetor" and hmac.compare_digest(sha(token or ""), sessao.token_coord_hash))
    if not ok:
        raise Recusado("token", "token inválido para esta sessão", 403)
    return sessao


def apresentacoes(s: Session, sid: str) -> list[m.Apresentacao]:
    return list(s.scalars(select(m.Apresentacao).where(m.Apresentacao.sessao_id == sid)
                          .order_by(m.Apresentacao.ordem)))


def sessao_ativa(s: Session, sid: str) -> bool:
    """Uma sessão está ativa enquanto algum trabalho dela não foi encerrado."""
    return bool(s.scalar(select(func.count()).where(
        m.Apresentacao.sessao_id == sid, m.Apresentacao.estado.not_in(("encerrada", "cancelada")))))


# ---------------------------------------------------------------- janelas de verificação

def _rotacoes(inicio: float, duracao: float, prm: Parametros) -> list[list]:
    rot, t, fim = [], inicio, inicio + duracao
    while t < fim:
        dt = prm.rot_min + secrets.randbelow((prm.rot_max - prm.rot_min) * 1000 + 1) / 1000
        nonce = secrets.token_urlsafe(9)
        codigo = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
        rot.append([t, min(t + dt, fim), nonce, codigo])
        t += dt
    return rot


def janela_ativa(s: Session, sid: str, t: float) -> m.Janela | None:
    return s.scalar(select(m.Janela).where(m.Janela.sessao_id == sid, m.Janela.inicio <= t, m.Janela.fim > t))


def abrir_troca(s: Session, prm: Parametros, sid: str, fecha: str | None, abre: str | None, t: float) -> m.Janela:
    """Janela na troca de apresentador: encerramento de ``fecha`` e abertura de ``abre``."""
    exigir_fase(s, "andamento")
    if not fecha and not abre:
        raise Recusado("troca", "informe o trabalho que fecha e/ou o que abre")
    if janela_ativa(s, sid, t):
        raise Recusado("janela_ativa", "já existe uma janela aberta nesta sessão", 409)
    alvos = []
    if fecha:
        a = s.get(m.Apresentacao, fecha)
        if not a or a.sessao_id != sid or a.estado not in ("aberta", "perguntas"):
            raise Recusado("troca", f"{fecha} não está em andamento nesta sessão")
        alvos.append((a, "encerramento"))
    if abre:
        a = s.get(m.Apresentacao, abre)
        if not a or a.sessao_id != sid or a.estado != "criada":
            raise Recusado("troca", f"{abre} não pode ser aberto")
        alvos.append((a, "abertura"))
        a.estado, a.aberta_em = "aberta", t
    return _criar_janela(s, prm, sid, alvos, t, prm.janela, "troca")


def abrir_surpresa(s: Session, prm: Parametros, sid: str, pid: str, t: float) -> m.Janela:
    exigir_fase(s, "andamento")
    if janela_ativa(s, sid, t):
        raise Recusado("janela_ativa", "já existe uma janela aberta nesta sessão", 409)
    a = s.get(m.Apresentacao, pid)
    if not a or a.sessao_id != sid or a.estado != "aberta":
        raise Recusado("surpresa", "verificação surpresa só durante a palestra")
    return _criar_janela(s, prm, sid, [(a, "surpresa")], t, prm.janela_surpresa, "surpresa")


def _criar_janela(s, prm, sid, alvos, t, duracao, tipo) -> m.Janela:
    n = s.scalar(select(func.count()).where(m.Janela.sessao_id == sid)) or 0
    j = m.Janela(id=f"{sid}J{n}", sessao_id=sid, inicio=t, fim=t + duracao,
                 rotacoes=_rotacoes(t, duracao, prm), tipo=tipo, processada=False)
    s.add(j)
    s.flush()
    for a, papel in alvos:
        s.add(m.JanelaAlvo(janela_id=j.id, apresentacao_id=a.id, papel=papel))
    return j


def qr_atual(s: Session, sid: str, t: float) -> dict | None:
    j = janela_ativa(s, sid, t)
    if not j:
        return None
    rot = next((r for r in j.rotacoes if r[0] <= t < r[1]), j.rotacoes[-1])
    alvos = [{"apresentacao": a.apresentacao_id, "papel": a.papel}
             for a in s.scalars(select(m.JanelaAlvo).where(m.JanelaAlvo.janela_id == j.id))]
    return {"janela": j.id, "nonce": rot[2], "codigo": rot[3], "troca_em": rot[1], "fim": j.fim, "alvos": alvos}


# ---------------------------------------------------------------- leituras do QR

def _recusar(s: Session, cid: str | None, motivo: str, msg: str, status: int = 400, **extra):
    # gravada mesmo que a transação da ação seja desfeita: ver rotas (commit separado)
    s.info.setdefault("recusas", []).append(dict(cid=cid, acao="leitura", motivo=motivo, detalhes=extra or None))
    raise Recusado(motivo, msg, status, **extra)


def registrar_leitura(s: Session, prm: Parametros, conta: m.Conta, t: float, nonce: str | None = None,
                      codigo: str | None = None, confirmar_mudanca: bool = False) -> dict:
    if fase(s) != "andamento":
        _recusar(s, conta.cid, "fase", "o evento não está em andamento", 409)
    janela = rot = None
    # janelas recentes (a tolerância cobre a última rotação)
    for j in s.scalars(select(m.Janela).where(m.Janela.inicio <= t + 1,
                                              m.Janela.fim >= t - prm.tolerancia_qr - 3600)):
        for r in j.rotacoes:
            if (nonce and r[2] == nonce) or (codigo and r[3] == codigo.strip().upper()):
                janela, rot = j, r
                break
        if janela:
            break
    if janela is None:
        _recusar(s, conta.cid, "nonce", "código ou QR desconhecido")
    if not (rot[0] <= t <= rot[1] + prm.tolerancia_qr):
        _recusar(s, conta.cid, "vencido", "este QR já trocou: leia o que está na tela agora")
    if s.scalar(select(m.Leitura).where(m.Leitura.cid == conta.cid, m.Leitura.nonce == rot[2])):
        return {**_estado_leitura(s, conta, janela), "repetida": True}

    sid = janela.sessao_id
    if conta.sessao_corrente != sid:
        if conta.sessao_corrente is not None and sessao_ativa(s, conta.sessao_corrente):
            if not confirmar_mudanca:
                _recusar(s, conta.cid, "sem_confirmacao",
                         f"você está na sessão {conta.sessao_corrente}. Entrar em {sid} encerra "
                         f"sua presença lá. Confirma a mudança de sala?", 409,
                         de=conta.sessao_corrente, para=sid)
            if conta.ultima_t is not None and t - conta.ultima_t < prm.desloc_min:
                _recusar(s, conta.cid, "deslocamento",
                         f"deslocamento impossível: {t - conta.ultima_t:.0f} s desde a última leitura "
                         f"em {conta.ultima_sessao} (mínimo {prm.desloc_min} s)", 409)
            conta.mudancas += 1
            s.add(m.Mudanca(cid=conta.cid, de=conta.sessao_corrente, para=sid, em=t))
        conta.estadia += 1
        conta.sessao_corrente = sid
    conta.ultima_sessao, conta.ultima_t = sid, t
    s.add(m.Leitura(cid=conta.cid, janela_id=janela.id, sessao_id=sid, nonce=rot[2],
                    estadia=conta.estadia, em=t, via="codigo" if codigo else "qr"))
    s.flush()
    return {**_estado_leitura(s, conta, janela), "repetida": False}


def _estado_leitura(s: Session, conta: m.Conta, janela: m.Janela) -> dict:
    alvos = list(s.scalars(select(m.JanelaAlvo).where(m.JanelaAlvo.janela_id == janela.id)))
    return {"sessao": janela.sessao_id, "janela": janela.id,
            "alvos": [{"apresentacao": a.apresentacao_id, "papel": a.papel,
                       "janelas_lidas": len(janelas_lidas(s, a.apresentacao_id, conta))} for a in alvos]}


def janelas_lidas(s: Session, pid: str, conta: m.Conta) -> set[str]:
    """Janelas distintas de ``pid`` lidas pela conta na estadia atual."""
    q = (select(m.Leitura.janela_id).join(m.JanelaAlvo, m.JanelaAlvo.janela_id == m.Leitura.janela_id)
         .where(m.JanelaAlvo.apresentacao_id == pid, m.Leitura.cid == conta.cid,
                m.Leitura.estadia == conta.estadia))
    return set(s.scalars(q))


def leu(s: Session, pid: str, cid: str) -> bool:
    q = (select(func.count()).select_from(m.Leitura)
         .join(m.JanelaAlvo, m.JanelaAlvo.janela_id == m.Leitura.janela_id)
         .where(m.JanelaAlvo.apresentacao_id == pid, m.Leitura.cid == cid))
    return bool(s.scalar(q))


def presentes(s: Session, pid: str) -> set[str]:
    """Presente: leituras de pelo menos duas janelas distintas de ``pid`` na mesma estadia."""
    q = (select(m.Leitura.cid, m.Leitura.estadia, m.Leitura.janela_id)
         .join(m.JanelaAlvo, m.JanelaAlvo.janela_id == m.Leitura.janela_id)
         .where(m.JanelaAlvo.apresentacao_id == pid))
    por = defaultdict(set)
    for cid, estadia, jid in s.execute(q):
        por[(cid, estadia)].add(jid)
    return {cid for (cid, _), js in por.items() if len(js) >= 2}


# ---------------------------------------------------------------- itens e avaliações

def pseudonimo(segredo: str, cid: str, pid: str) -> str:
    h = hmac.new(segredo.encode(), f"{cid}|{pid}".encode(), "sha256").hexdigest()
    return f"Anônimo-{h[:4].upper()}"


def _na_sessao(s: Session, a: m.Apresentacao, conta: m.Conta) -> bool:
    return conta.sessao_corrente == a.sessao_id


def publicar(s: Session, prm: Parametros, segredo: str, conta: m.Conta, pid: str, tipo: str,
             texto: str, t: float) -> m.Item:
    exigir_fase(s, "andamento")
    a = s.get(m.Apresentacao, pid)
    if a is None:
        raise Recusado("apresentacao", "apresentação inexistente", 404)
    if tipo not in ("nota", "pergunta"):
        raise Recusado("tipo", "tipo deve ser nota ou pergunta")
    if a.estado != "aberta":
        raise Recusado("estado", "publicação só enquanto a apresentação está aberta", 409)
    if not leu(s, pid, conta.cid):
        raise Recusado("sem_leitura", "leia o QR desta sala antes de publicar", 403)
    if not _na_sessao(s, a, conta):
        raise Recusado("mudou_de_sala", "você mudou de sala: esta sessão não aceita mais suas publicações", 403)
    n = s.scalar(select(func.count()).where(m.Item.apresentacao_id == pid, m.Item.autor == conta.cid)) or 0
    if n >= prm.M:
        raise Recusado("limite", f"limite de {prm.M} itens por apresentação", 429)
    texto = (texto or "").strip()
    if not 1 <= len(texto) <= 500:
        raise Recusado("texto", "o texto deve ter de 1 a 500 caracteres")
    it = m.Item(id="i" + secrets.token_hex(6), apresentacao_id=pid, autor=conta.cid,
                pseudonimo=pseudonimo(segredo, conta.cid, pid), tipo=tipo, texto=texto, criado_em=t, top=0)
    s.add(it)
    return it


def avaliar(s: Session, conta: m.Conta, item_id: str, sinal: str, t: float) -> None:
    exigir_fase(s, "andamento")
    it = s.get(m.Item, item_id)
    if it is None:
        raise Recusado("item", "item inexistente", 404)
    if sinal not in ("voto", "sinalizar"):
        raise Recusado("sinal", "sinal deve ser voto ou sinalizar")
    a = s.get(m.Apresentacao, it.apresentacao_id)
    if a.estado not in ("aberta", "perguntas"):
        raise Recusado("estado", "votação encerrada", 409)
    if not leu(s, a.id, conta.cid):
        raise Recusado("sem_leitura", "leia o QR desta sala antes de votar", 403)
    if not _na_sessao(s, a, conta):
        raise Recusado("mudou_de_sala", "você mudou de sala: a sessão anterior não aceita mais seus votos", 403)
    if it.autor == conta.cid:
        raise Recusado("proprio_item", "não é possível avaliar o próprio item", 403)
    if s.get(m.Avaliacao, (item_id, conta.cid)):
        raise Recusado("voto_duplo", "item já avaliado por esta conta", 409)
    s.add(m.Avaliacao(item_id=item_id, cid=conta.cid, sinal=sinal, em=t))


def feed(s: Session, pid: str, conta: m.Conta | None) -> list[dict]:
    itens = list(s.scalars(select(m.Item).where(m.Item.apresentacao_id == pid)))
    votos = dict(s.execute(select(m.Avaliacao.item_id, func.count()).where(
        m.Avaliacao.item_id.in_([i.id for i in itens]), m.Avaliacao.sinal == "voto")
        .group_by(m.Avaliacao.item_id)).all()) if itens else {}
    meus = set()
    if conta and itens:
        meus = set(s.scalars(select(m.Avaliacao.item_id).where(
            m.Avaliacao.cid == conta.cid, m.Avaliacao.item_id.in_([i.id for i in itens]))))
    out = [{"id": i.id, "tipo": i.tipo, "texto": i.texto, "pseudonimo": i.pseudonimo, "votos": votos.get(i.id, 0),
            "top": i.top, "meu": bool(conta and i.autor == conta.cid), "avaliei": i.id in meus,
            "criado_em": i.criado_em} for i in itens]
    out.sort(key=lambda x: (-x["top"], -x["votos"], x["criado_em"]))
    return out


def projetar_perguntas(s: Session, prm: Parametros, pid: str, t: float) -> list[dict]:
    a = s.get(m.Apresentacao, pid)
    if a is None or a.estado != "aberta":
        raise Recusado("estado", "só é possível projetar perguntas de uma apresentação aberta", 409)
    a.estado, a.perguntas_em = "perguntas", t
    pergs = [x for x in feed(s, pid, None) if x["tipo"] == "pergunta"]
    pergs.sort(key=lambda x: (-x["votos"], x["criado_em"]))
    top = pergs[:prm.top_n]
    for x in top:
        s.get(m.Item, x["id"]).top = 1
        x["top"] = 1
    return top


# ---------------------------------------------------------------- aplicação da regra

def _participantes_sessao(s: Session, sid: str) -> list[str]:
    return sorted(set(s.scalars(select(m.Leitura.cid).where(m.Leitura.sessao_id == sid))))


def _aplicar(s: Session, prm: Parametros, conta: m.Conta, ref: str, reg: Registro, t: float, detalhes: dict):
    novo = atualizar(conta.g, reg, prm)
    s.add(m.Historico(cid=conta.cid, ref=ref, g_antes=conta.g, g_depois=novo, detalhes=detalhes, em=t))
    conta.g = novo


def encerrar_apresentacao(s: Session, prm: Parametros, pid: str, t: float) -> dict:
    """Depois da janela de encerramento: aplica a regra em texto plano."""
    a = s.get(m.Apresentacao, pid)
    if a.estado in ("encerrada", "cancelada"):
        return a.resumo or {}
    a.estado, a.encerrada_em = "encerrada", t
    if prm.decaimento == "trabalho":
        _decair_unidade(s, prm, a, t)
    pres = presentes(s, pid)
    beta = max(1, len(pres))
    itens = list(s.scalars(select(m.Item).where(m.Item.apresentacao_id == pid).order_by(m.Item.criado_em)))
    avals = defaultdict(dict)
    for av in s.scalars(select(m.Avaliacao).where(m.Avaliacao.item_id.in_([i.id for i in itens]))):
        avals[av.item_id][av.cid] = av.sinal

    def validos(it):
        v = sum(1 for c, x in avals[it.id].items() if c in pres and x == "voto")
        f = sum(1 for c, x in avals[it.id].items() if c in pres and x != "voto")
        return v, f

    descartadas = sum(1 for it in itens for c in avals[it.id] if c not in pres)
    sinalizados = 0
    for cid in _participantes_sessao(s, a.sessao_id):
        conta = s.get(m.Conta, cid)
        p = int(cid in pres)
        meus = [i for i in itens if i.autor == cid][:prm.M]
        res = []
        if p:
            for i in meus:
                v, f = validos(i)
                res.append(ItemRes(v, i.top, sinalizado(v, f, prm)))
        votou = any(cid in avals[i.id] for i in itens)
        reg = Registro(pres=p, voto=int(p and votou), beta=beta, itens=tuple(res))
        sinalizados += sum(r.flag for r in res)
        _aplicar(s, prm, conta, pid, reg, t, {
            "pres": reg.pres, "voto": reg.voto, "beta": beta,
            "itens": [{"alpha": r.alpha, "top": r.top, "flag": r.flag} for r in res]})
    a.resumo = {"presentes": len(pres), "beta": beta, "itens": len(itens),
                "perguntas": sum(i.tipo == "pergunta" for i in itens), "notas": sum(i.tipo == "nota" for i in itens),
                "avaliacoes_descartadas": descartadas, "itens_sinalizados": sinalizados}
    return a.resumo


def _decair_unidade(s: Session, prm: Parametros, a: m.Apresentacao, t: float) -> bool:
    """Decaimento por trabalho: uma unidade por (bloco, ordem), aplicada a todas as contas
    quando o primeiro trabalho daquela posição termina. Em sessões paralelas, o k-ésimo
    trabalho de cada sala é a mesma unidade (ninguém assiste aos dois)."""
    ses = s.get(m.Sessao, a.sessao_id)
    chave = f"{ses.bloco or ses.id}#{a.ordem}"
    feitas = cfg(s, "unidades_decaidas", []) or []
    if chave in feitas:
        return False
    set_cfg(s, "unidades_decaidas", [*feitas, chave])
    for conta in s.scalars(select(m.Conta)):
        _aplicar(s, prm, conta, f"decai:{chave}", Registro(d=1), t, {"d": 1, "unidade": chave})
    return True


def tick(s: Session, prm: Parametros, t: float) -> list[str]:
    """Fecha as apresentações cuja janela de encerramento terminou."""
    fechadas = []
    for j in s.scalars(select(m.Janela).where(m.Janela.processada.is_(False),
                                              m.Janela.fim + prm.tolerancia_qr < t)):
        j.processada = True
        for alvo in s.scalars(select(m.JanelaAlvo).where(m.JanelaAlvo.janela_id == j.id,
                                                         m.JanelaAlvo.papel == "encerramento")):
            encerrar_apresentacao(s, prm, alvo.apresentacao_id, t)
            fechadas.append(alvo.apresentacao_id)
    return fechadas


def virar_dia(s: Session, prm: Parametros, t: float) -> int:
    exigir_fase(s, "andamento")
    dia = cfg(s, "dia", 1) + 1
    set_cfg(s, "dia", dia)
    n = 0
    for conta in s.scalars(select(m.Conta)):
        if prm.decaimento == "dia":
            _aplicar(s, prm, conta, f"dia{dia}", Registro(d=1), t, {"d": 1})
        conta.sessao_corrente = None
        n += 1
    return n
