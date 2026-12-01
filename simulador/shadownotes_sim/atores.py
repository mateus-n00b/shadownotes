"""Atores do cenário inicial (proposta v4).

Durante o evento, o servidor é confiável e calcula a reputação em texto
plano. Ao final, ele ancora as reputações no contrato global (raiz de Merkle dos
commitments), emite as credenciais e, para quem escolher, cifra a reputação
sob a chave da federação. Cada ator só recebe o que receberia na solução
real.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import secrets
from collections import defaultdict
from dataclasses import dataclass, field

from . import circuitos as C
from .anoncreds import AnonCredsEmulado, Apresentacao, Credencial
from .cripto import H, Merkle, Prova, SnarkEmulado, Violacao, aleatorio, curto
from .fhe import Federacao, TextoCifrado
from .contrato import ContratoReputacao
from .regra import Item, Parametros, Registro, atualizar

SCHEMA_REP = "ReputacaoEvento"
SCHEMA_CT = "ReputacaoCifrada"


class Rejeitado(Exception):
    """Operação recusada pelo servidor, verificador ou evento."""


# ====================================================================== trace

class Trace:
    def __init__(self, nivel: int = 1):
        self.nivel = nivel
        self.linhas: list[str] = []

    def __call__(self, ator: str, msg: str, nivel: int = 1):
        if nivel <= self.nivel:
            linha = f"  {ator:<14} {msg}"
            self.linhas.append(linha)
            print(linha)

    def titulo(self, msg: str):
        if self.nivel >= 0:
            linha = f"\n== {msg}"
            self.linhas.append(linha)
            print(linha)


# ====================================================================== balcão e QR

RESOLVEDOR_DID: dict[str, bytes] = {}   # emula a resolução de DID (chave pública do agente)


class AgenteACAPy:
    """Agente ACA-Py do participante: tem um DID e assina desafios com a chave dele."""

    def __init__(self):
        self._chave = secrets.token_bytes(32)
        self.did = "did:sov:" + hashlib.sha256(self._chave).hexdigest()[:22]
        RESOLVEDOR_DID[self.did] = self._chave

    def assinar(self, msg: str) -> bytes:
        return hmac.new(self._chave, msg.encode(), hashlib.sha256).digest()


def verificar_assinatura_did(did: str, msg: str, assinatura: bytes) -> bool:
    chave = RESOLVEDOR_DID.get(did)
    return chave is not None and hmac.compare_digest(
        assinatura, hmac.new(chave, msg.encode(), hashlib.sha256).digest())


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d, sort_keys=True).encode()).decode().rstrip("=")


def _deb64(x: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))


class Balcao:
    """Sistema de inscrição: confere o crachá e emite um JWT de uso único,
    atrelado ao DID do agente ACA-Py do participante (claim ``cnf``).
    O JWT não carrega nome nem e-mail."""

    def __init__(self, servidor: "ServidorEvento", chave: bytes):
        self.servidor, self._chave = servidor, chave

    def emitir_jwt(self, did_agente: str, validade: int = 3600, agora: int = 0) -> str:
        cab = _b64({"alg": "HS256", "typ": "JWT"})
        corpo = _b64({"iss": "inscricao-sbrc", "aud": self.servidor.evento,
                      "jti": secrets.token_hex(8), "iat": agora, "exp": agora + validade,
                      "cnf": {"kid": did_agente}})
        sig = base64.urlsafe_b64encode(hmac.new(self._chave, f"{cab}.{corpo}".encode(),
                                                hashlib.sha256).digest()).decode().rstrip("=")
        return f"{cab}.{corpo}.{sig}"


@dataclass
class Rotacao:
    b: int
    inicio: float
    fim: float


class NoSessao:
    """Gera os nonces do QR em intervalos aleatórios de 30 a 60 s."""

    def __init__(self, rng: random.Random):
        self.rng = rng

    def preparar(self, inicio: float, duracao: float) -> list[Rotacao]:
        rot, t, fim = [], inicio, inicio + duracao
        while t < fim:
            dt = self.rng.uniform(30, 60)
            rot.append(Rotacao(aleatorio(), t, min(t + dt, fim)))
            t += dt
        return rot


# ====================================================================== servidor do evento

@dataclass
class Conta:
    cid: int
    grupo: str
    g: int
    historico: list = field(default_factory=list)
    sessao_corrente: str | None = None
    estadia: int = 0                  # incrementa a cada entrada numa sessão
    ultima_leitura: tuple | None = None   # (sessão, instante)
    mudancas: int = 0


@dataclass
class Item_:
    id: int
    p: str
    tipo: str
    autor: int
    pseudonimo: str
    votos: int = 0                    # contagem ao vivo (ordenação e Top N)
    flags: int = 0
    top: int = 0
    avaliadores: dict = field(default_factory=dict)   # conta -> "voto" | "sinalizar"


@dataclass
class Janela:
    """Janela de verificação: QR com nonces rotativos, contando para um ou dois trabalhos."""
    id: str
    sessao: str
    inicio: float
    fim: float
    rotacoes: list
    conta_para: list          # pares (apresentação, "abertura" | "encerramento" | "surpresa")


@dataclass
class Apresentacao_:
    id: str
    sessao: str
    ordem: int
    estado: str = "criada"
    leituras: dict = field(default_factory=dict)      # conta -> [(janela, estadia)]
    itens: list = field(default_factory=list)

    def presentes(self) -> set:
        """Presente: leituras de pelo menos duas janelas distintas na mesma estadia."""
        out = set()
        for cid, ls in self.leituras.items():
            por_estadia = defaultdict(set)
            for janela, estadia in ls:
                por_estadia[estadia].add(janela)
            if any(len(js) >= 2 for js in por_estadia.values()):
                out.add(cid)
        return out

    def beta(self) -> int:
        return max(1, len(self.presentes()))


class ServidorEvento:
    """Servidor confiável do evento: calcula a reputação em texto plano."""

    def __init__(self, evento: str, did: str, prm: Parametros, anoncreds: AnonCredsEmulado,
                 trace: Trace, rng: random.Random):
        self.evento, self.did, self.prm = evento, did, prm
        self.ac, self.trace, self.rng = anoncreds, trace, rng
        self.chave_jwt = secrets.token_bytes(32)   # compartilhada com o sistema de inscrição
        self.jtis_usados: set[str] = set()
        self.agora = 0
        self.contas: dict[int, Conta] = {}
        self.apresentacoes: dict[str, Apresentacao_] = {}
        self.janelas: dict[str, Janela] = {}
        self.participantes_sessao: dict[str, set] = {}
        self.dia = 1
        self.encerrado = False
        self.aberturas: dict[int, tuple] = {}
        self.anoncreds_emitidas = 0
        self.cts_emitidos = 0
        self.mudancas_de_sala = 0
        self.leituras_recusadas = defaultdict(int)

    # ------------------------------------------------------------ credenciamento
    def desafio_credenciamento(self) -> str:
        return secrets.token_hex(16)

    def credenciar(self, jwt: str, did_agente: str, desafio: str, assinatura: bytes, cid: int,
                   grupo=None, g0=None) -> str:
        try:
            cab, corpo, sig = jwt.split(".")
            claims = _deb64(corpo)
        except Exception:
            raise Rejeitado("JWT malformado")
        esperado = base64.urlsafe_b64encode(hmac.new(self.chave_jwt, f"{cab}.{corpo}".encode(),
                                                     hashlib.sha256).digest()).decode().rstrip("=")
        if not hmac.compare_digest(sig, esperado):
            raise Rejeitado("assinatura do JWT inválida")
        if claims.get("aud") != self.evento or claims.get("exp", 0) < self.agora:
            raise Rejeitado("JWT expirado ou de outro evento")
        if claims.get("cnf", {}).get("kid") != did_agente:
            raise Rejeitado("JWT atrelado a outro agente (cnf)")
        if not verificar_assinatura_did(did_agente, desafio, assinatura):
            raise Rejeitado("agente não provou posse da chave do DID")
        if claims["jti"] in self.jtis_usados:
            raise Rejeitado("JWT de inscrição já utilizado (Sybil)")
        self.jtis_usados.add(claims["jti"])
        grupo = grupo or self.rng.choice(["informado", "cego"])
        g0 = g0 if g0 is not None else self.rng.randint(self.prm.g0_min, self.prm.g0_max)
        self.contas[cid] = Conta(cid, grupo, g0)
        return grupo

    def tela(self, cid: int):
        """O que o PWA mostra durante o evento (o servidor decide)."""
        conta = self.contas[cid]
        rotulo = "boa" if conta.g >= self.prm.tau else "ruim"
        if conta.grupo == "informado" or self.encerrado:
            return conta.g, rotulo
        return None, rotulo

    # ------------------------------------------------------------ apresentações e janelas
    def criar_apresentacao(self, pid, sessao, ordem):
        self.apresentacoes[pid] = Apresentacao_(pid, sessao, ordem)
        self.participantes_sessao.setdefault(sessao, set())

    def abrir(self, pid):
        self.apresentacoes[pid].estado = "aberta"

    def abrir_janela(self, sessao: str, conta_para: list, inicio: float, no: NoSessao,
                     duracao: float | None = None) -> Janela:
        duracao = duracao or self.prm.janela
        jid = f"{sessao}/J{len([j for j in self.janelas.values() if j.sessao == sessao])}"
        j = Janela(jid, sessao, inicio, inicio + duracao, no.preparar(inicio, duracao), conta_para)
        self.janelas[jid] = j
        alvo = ", ".join(f"{tipo} de {pid}" for pid, tipo in conta_para)
        self.trace("Coordenador", f"{sessao}: janela {jid} aberta ({alvo}); "
                   f"{len(j.rotacoes)} nonces de 30–60 s em {duracao:.0f} s")
        return j

    def nonce_em(self, janela: Janela, t: float) -> Rotacao:
        for r in janela.rotacoes:
            if r.inicio <= t < r.fim:
                return r
        return janela.rotacoes[-1]

    def _recusar(self, motivo: str, msg: str):
        self.leituras_recusadas[motivo] += 1
        raise Rejeitado(msg)

    def registrar_presenca(self, cid, b, t, confirmar_mudanca=False):
        if cid not in self.contas:
            raise Rejeitado("conta inexistente")
        janela = next((j for j in self.janelas.values() if any(r.b == b for r in j.rotacoes)), None)
        if janela is None:
            self._recusar("nonce", "nonce desconhecido")
        rot = next(r for r in janela.rotacoes if r.b == b)
        if not (rot.inicio <= t <= rot.fim + self.prm.tolerancia_qr):
            self._recusar("vencido", "nonce fora da janela de exibição (QR vencido)")
        conta = self.contas[cid]
        if conta.sessao_corrente != janela.sessao:
            if conta.sessao_corrente is not None and self.sessao_ativa(conta.sessao_corrente):
                if not confirmar_mudanca:
                    self._recusar("sem_confirmacao", f"leitura em outra sala ({janela.sessao}): "
                                  f"a mudança de sala precisa ser confirmada")
                _, t_ant = conta.ultima_leitura
                if t - t_ant < self.prm.desloc_min:
                    self._recusar("deslocamento", f"deslocamento impossível: {t - t_ant:.0f} s desde a "
                                  f"última leitura em {conta.sessao_corrente} (mínimo {self.prm.desloc_min} s)")
                conta.mudancas += 1
                self.mudancas_de_sala += 1
            conta.estadia += 1
            conta.sessao_corrente = janela.sessao
        conta.ultima_leitura = (janela.sessao, t)
        for pid, _ in janela.conta_para:
            self.apresentacoes[pid].leituras.setdefault(cid, []).append((janela.id, conta.estadia))
        self.participantes_sessao[janela.sessao].add(cid)

    def sessao_ativa(self, sessao: str) -> bool:
        """Uma sessão está ativa enquanto algum trabalho dela não foi encerrado."""
        return any(a.sessao == sessao and a.estado != "encerrada" for a in self.apresentacoes.values())

    def _na_sessao(self, a: Apresentacao_, cid) -> bool:
        return cid in a.leituras and self.contas[cid].sessao_corrente == a.sessao

    def publicar(self, pid, cid, tipo, pseudonimo) -> Item_:
        a = self.apresentacoes[pid]
        if a.estado != "aberta":
            raise Rejeitado("publicação fora da janela")
        if cid not in a.leituras:
            raise Rejeitado("autor sem leitura do QR nesta apresentação")
        if not self._na_sessao(a, cid):
            raise Rejeitado("autor mudou de sala")
        it = Item_(aleatorio(), pid, tipo, cid, pseudonimo)
        a.itens.append(it)
        return it

    def avaliar(self, pid, cid, it: Item_, sinal="voto"):
        a = self.apresentacoes[pid]
        if a.estado not in ("aberta", "perguntas"):
            raise Rejeitado("votação encerrada")
        if cid not in a.leituras:
            raise Rejeitado("votante sem leitura do QR nesta apresentação")
        if not self._na_sessao(a, cid):
            raise Rejeitado("votante mudou de sala: a sessão anterior não aceita mais seus votos")
        if it.autor == cid:
            raise Rejeitado("voto no próprio item")
        if cid in it.avaliadores:
            raise Rejeitado("item já avaliado por esta conta (voto duplo)")
        it.avaliadores[cid] = sinal
        if sinal == "voto":
            it.votos += 1
        else:
            it.flags += 1

    def perguntas(self, pid):
        a = self.apresentacoes[pid]
        a.estado = "perguntas"
        pergs = sorted((i for i in a.itens if i.tipo == "pergunta"), key=lambda i: -i.votos)
        for i in pergs[: self.prm.top_n]:
            i.top = 1
        lista = ", ".join(f"{i.pseudonimo} ({i.votos} votos)" for i in pergs[: self.prm.top_n])
        self.trace("Coordenador", f"{pid}: Top {self.prm.top_n} projetado: {lista or 'nenhuma pergunta'}")

    def _validos(self, it: Item_, presentes: set) -> tuple[int, int]:
        """Só contam avaliações de quem esteve presente no trabalho."""
        v = sum(1 for c, s in it.avaliadores.items() if c in presentes and s == "voto")
        f_ = sum(1 for c, s in it.avaliadores.items() if c in presentes and s != "voto")
        return v, f_

    def _sinalizado(self, it: Item_, presentes: set | None = None) -> int:
        presentes = presentes if presentes is not None else self.apresentacoes[it.p].presentes()
        v, f_ = self._validos(it, presentes)
        return int(v + f_ >= self.prm.quorum_min and 3 * f_ >= 2 * (v + f_))

    def encerrar(self, pid):
        """Depois da janela de encerramento: o servidor aplica a regra em texto plano."""
        a = self.apresentacoes[pid]
        a.estado = "encerrada"
        presentes = a.presentes()
        beta = max(1, len(presentes))
        descartados = 0
        for cid in sorted(self.participantes_sessao[a.sessao]):
            pres = int(cid in presentes)
            meus = [i for i in a.itens if i.autor == cid][: self.prm.M]
            itens = tuple(Item(self._validos(i, presentes)[0], i.top, self._sinalizado(i, presentes))
                          for i in meus) if pres else ()
            votou = any(cid in it.avaliadores for it in a.itens)
            reg = Registro(cid, pid, pres=pres, voto=int(pres and votou), beta=beta, itens=itens)
            self._aplicar(reg)
        for it in a.itens:
            descartados += sum(1 for c in it.avaliadores if c not in presentes)
        extra = f"; {descartados} avaliação(ões) de quem não ficou presente descartada(s)" if descartados else ""
        self.trace("Coordenador", f"{pid} encerrada; servidor aplicou a regra (β={beta} presentes){extra}")

    def virar_dia(self):
        self.dia += 1
        for cid in self.contas:
            self._aplicar(Registro(cid, f"dia{self.dia}", d=1))
        self.trace("Servidor", f"virada para o dia {self.dia}: decaimento proporcional em todas as contas")

    def _aplicar(self, reg: Registro):
        conta = self.contas[reg.conta]
        novo = atualizar(conta.g, reg, self.prm)
        conta.historico.append((reg.ref, conta.g, novo))
        conta.g = novo

    # ------------------------------------------------------------ encerramento do evento
    def encerrar_evento(self, contrato: ContratoReputacao):
        """Commitments → raiz de Merkle no contrato; aberturas entregues em privado."""
        self.encerrado = True
        arvore = Merkle(10)
        ordem = sorted(self.contas)
        sais = {cid: aleatorio() for cid in ordem}
        for cid in ordem:
            arvore.inserir(C.folha(self.contas[cid].g, sais[cid], cid))
        raiz = arvore.raiz()
        contrato.publicar_raiz(self.did, self.evento, raiz, self.prm.hash(), len(ordem))
        for i, cid in enumerate(ordem):
            irmaos, bits = arvore.caminho(i)
            self.aberturas[cid] = (self.contas[cid].g, sais[cid], irmaos, bits)
        self.trace("Servidor", f"aberturas (Γ, s, caminho) entregues em privado a {len(ordem)} contas")

    def emitir_credenciais(self, cid: int, n_cifradas: int, federacao: Federacao | None,
                           valida_ate: int = 20271231) -> tuple[Credencial, list]:
        g = self.contas[cid].g
        cred = self.ac.emitir(self.did, SCHEMA_REP, {
            "reputacao": g, "evento": self.evento, "valida_ate": valida_ate,
            "regra": f"{self.prm.hash():x}"[:16], "raiz_rbb": self.evento})
        self.anoncreds_emitidas += 1
        cifradas = []
        for _ in range(n_cifradas):
            ct = federacao.cifrar(g)         # cifrado pelo servidor, que conhece Γ
            c2 = self.ac.emitir(self.did, SCHEMA_CT, {
                "hash_ct": ct.hash(), "evento": self.evento, "valida_ate": valida_ate,
                "federacao": federacao.nome})
            cifradas.append((ct, c2))
            self.cts_emitidos += 1
            self.anoncreds_emitidas += 1
        return cred, cifradas


# ====================================================================== carteira (PWA + agente)

class Participante:
    """``nome`` é só um rótulo do simulador; o servidor nunca o recebe."""

    def __init__(self, nome, servidor: ServidorEvento, snark: SnarkEmulado, trace: Trace):
        self.nome, self.srv, self.snark, self.trace = nome, servidor, snark, trace
        self.sid = aleatorio()
        self.cid = H(self.sid)
        self.grupo = None
        self.nv = 1
        self.pseudonimos: dict[str, str] = {}
        self.abertura = None
        self.credencial: Credencial | None = None
        self.cifradas: list = []      # (TextoCifrado, Credencial), uso único

    def log(self, msg):
        self.trace(self.nome, msg, self.nv)

    def credenciar(self, balcao: Balcao, grupo=None, g0=None):
        self.agente = AgenteACAPy()
        self.jwt = balcao.emitir_jwt(self.agente.did, agora=self.srv.agora)
        desafio = self.srv.desafio_credenciamento()
        self.grupo = self.srv.credenciar(self.jwt, self.agente.did, desafio,
                                         self.agente.assinar(desafio), self.cid, grupo, g0)
        self.log(f"credenciado: JWT de uso único atrelado a {self.agente.did[:20]}…; grupo {self.grupo}")

    def ler_qr(self, janela: Janela, t, nonce=None, confirmar_mudanca=False):
        b = self.srv.nonce_em(janela, t).b if nonce is None else nonce
        self.srv.registrar_presenca(self.cid, b, t, confirmar_mudanca)
        self.log(f"leu o QR de {janela.id} em t={t:.0f}s (b_i={curto(b)})")

    def publicar(self, pid, tipo) -> Item_:
        sessao = self.srv.apresentacoes[pid].sessao
        pseud = self.pseudonimos.setdefault(sessao, f"anon-{secrets.token_hex(2)}")
        it = self.srv.publicar(pid, self.cid, tipo, pseud)
        self.log(f"publicou {tipo} como {pseud}")
        return it

    def avaliar(self, pid, it: Item_, sinal="voto"):
        self.srv.avaliar(pid, self.cid, it, sinal)
        self.log(f"{'votou' if sinal == 'voto' else 'sinalizou'} em {it.pseudonimo}")

    def ver_tela(self):
        return self.srv.tela(self.cid)

    def receber_encerramento(self, n_cifradas=0, federacao=None):
        self.abertura = self.srv.aberturas[self.cid]
        self.credencial, self.cifradas = self.srv.emitir_credenciais(self.cid, n_cifradas, federacao)
        extra = (f" e {n_cifradas} credencia{'is' if n_cifradas > 1 else 'l'} cifrada{'s' if n_cifradas > 1 else ''} de uso único"
                 if n_cifradas else "")
        self.log(f"recebeu (Γ={self.abertura[0]}, s, caminho), credencial ReputacaoEvento{extra}")

    # ------------------------------------------------------------ exportação
    def exportar(self, senha: str) -> bytes:
        """Pacote de reputação exportável, cifrado com a senha do titular.

        Leva tudo o que é preciso para usar a reputação em outra carteira: o
        segredo do titular (link secret / sid), as credenciais, a abertura
        (Γ, s, caminho de Merkle) e os textos cifrados de uso único.
        """
        def cred(c: Credencial):
            return {"schema": c.schema, "emissor": c.emissor, "atributos": list(c.atributos),
                    "assinatura": base64.b64encode(c.assinatura).decode()}
        g, s_, irmaos, bits = self.abertura
        pacote = {"formato": "shadownotes-export/1", "sid": self.sid,
                  "abertura": {"g": g, "s": s_, "irmaos": irmaos, "bits": bits},
                  "credencial": cred(self.credencial),
                  "cifradas": [{"ct": {"termos": list(map(list, ct.termos)), "valor": ct.valor},
                                "credencial": cred(c)} for ct, c in self.cifradas]}
        claro = json.dumps(pacote).encode()
        sal = secrets.token_bytes(16)
        fluxo = hashlib.shake_256(sal + senha.encode()).digest(len(claro))
        corpo = bytes(x ^ y for x, y in zip(claro, fluxo))
        mac = hmac.new(hashlib.sha256(sal + senha.encode()).digest(), corpo, hashlib.sha256).digest()
        return sal + mac + corpo

    @classmethod
    def importar(cls, dados: bytes, senha: str, nome, servidor, snark, trace) -> "Participante":
        sal, mac, corpo = dados[:16], dados[16:48], dados[48:]
        if not hmac.compare_digest(mac, hmac.new(hashlib.sha256(sal + senha.encode()).digest(),
                                                 corpo, hashlib.sha256).digest()):
            raise Rejeitado("senha incorreta ou pacote corrompido")
        fluxo = hashlib.shake_256(sal + senha.encode()).digest(len(corpo))
        pacote = json.loads(bytes(x ^ y for x, y in zip(corpo, fluxo)))

        def cred(d):
            return Credencial(d["schema"], d["emissor"], tuple(tuple(x) for x in d["atributos"]),
                              base64.b64decode(d["assinatura"]))
        p = cls(nome, servidor, snark, trace)
        p.sid = pacote["sid"]
        p.cid = H(p.sid)
        a = pacote["abertura"]
        p.abertura = (a["g"], a["s"], a["irmaos"], a["bits"])
        p.credencial = cred(pacote["credencial"])
        p.cifradas = [(TextoCifrado(tuple(tuple(t) for t in x["ct"]["termos"]), x["ct"]["valor"]),
                       cred(x["credencial"])) for x in pacote["cifradas"]]
        return p

    # ------------------------------------------------------------ usos posteriores
    def prova_predicado(self, raiz: int, tau: int, desafio: int, abertura=None) -> Prova:
        g, s, irmaos, bits = abertura or self.abertura
        pub = {"raiz": raiz, "tau": tau, "desafio": desafio}
        return self.snark.provar(C.PREDICADO, pub, {"g": g, "s": s, "sid": self.sid,
                                                     "irmaos": irmaos, "bits": bits})

    def apresentar_predicado(self, ac: AnonCredsEmulado, tau: int, nonce: int) -> Apresentacao:
        return ac.apresentar(self.credencial, ["evento"], [("reputacao", ">=", tau),
                                                           ("valida_ate", ">=", 20261231)], nonce)

    def apresentar_cifrada(self, ac: AnonCredsEmulado, nonce: int):
        if not self.cifradas:
            raise Rejeitado("sem textos cifrados de uso único disponíveis")
        ct, cred = self.cifradas.pop(0)
        ap = ac.apresentar(cred, ["hash_ct", "evento", "federacao"], [("valida_ate", ">=", 20261231)], nonce)
        return ap, ct


# ====================================================================== verificadores

class VerificadorAnonCreds:
    """Agente de outra instituição: aceita a credencial sem falar com o servidor."""

    def __init__(self, nome, ac: AnonCredsEmulado, contrato: ContratoReputacao):
        self.nome, self.ac, self.contrato = nome, ac, contrato

    def checar(self, p: Participante, tau: int) -> str:
        nonce = aleatorio()
        try:
            ap = p.apresentar_predicado(self.ac, tau, nonce)
        except Violacao:
            return "sem prova (predicado falso)"
        if not self.ac.verificar(ap) or ap.nonce != nonce:
            return "apresentação inválida"
        if not self.contrato.creddef_valida(ap.emissor, ap.schema):
            return "emissor ou credential definition não registrados no ledger"
        return f"aceita: reputação ≥ {tau} em {ap.revelado('evento')}"


    def checar_faixa(self, p: Participante, minimo: int, maximo: int) -> str:
        """Prova de intervalo bilateral: dois predicados sobre o mesmo atributo."""
        nonce = aleatorio()
        try:
            ap = self.ac.apresentar(p.credencial, ["evento"],
                                    [("reputacao", ">=", minimo), ("reputacao", "<", maximo)], nonce)
        except Violacao:
            return f"fora da faixa [{minimo}, {maximo})"
        if not self.ac.verificar(ap) or not self.contrato.creddef_valida(ap.emissor, ap.schema):
            return "apresentação inválida"
        return f"aceita: {minimo} ≤ reputação < {maximo} (valor não revelado)"


class ContratoOutroEvento:
    """Contrato de outro evento (mesma rede) que exige reputação mínima."""

    def __init__(self, contrato: ContratoReputacao, evento_origem: str, tau: int):
        self.contrato, self.origem, self.tau = contrato, evento_origem, tau
        self.inscritos = 0

    def novo_desafio(self) -> int:
        return aleatorio()

    def inscrever(self, prova: Prova, desafio: int) -> bool:
        if not self.contrato.verificar_predicado(prova, self.origem, self.tau, desafio):
            raise Rejeitado("prova de reputação rejeitada pelo contrato")
        self.inscritos += 1
        return True


class EventoFederado:
    """Evento futuro da federação: importa textos cifrados e pondera votos."""

    def __init__(self, nome, federacao: Federacao, ac: AnonCredsEmulado,
                 contrato: ContratoReputacao, trace: Trace, min_votantes: int = 3):
        self.nome, self.fed, self.ac, self.contrato, self.trace = nome, federacao, ac, contrato, trace
        self.min_votantes = min_votantes
        self.pesos: dict[str, TextoCifrado] = {}    # pseudônimo local -> ct
        self.hashes_vistos: set[str] = set()

    def importar(self, ap: Apresentacao, ct: TextoCifrado, pseudonimo: str):
        if not self.ac.verificar(ap):
            raise Rejeitado("apresentação inválida")
        if not self.contrato.creddef_valida(ap.emissor, ap.schema):
            raise Rejeitado("emissor não registrado no ledger")
        if ap.revelado("federacao") != self.fed.nome:
            raise Rejeitado("texto cifrado de outra federação")
        if ct.hash() != ap.revelado("hash_ct"):
            raise Rejeitado("hash do texto cifrado não confere com a credencial")
        if ct.hash() in self.hashes_vistos:
            raise Rejeitado("texto cifrado já importado neste evento")
        self.hashes_vistos.add(ct.hash())
        self.pesos[pseudonimo] = ct
        self.trace(self.nome, f"{pseudonimo}: hash {ct.hash()[:10]}… confere; reputação importada sem ser vista")

    def placar_cifrado(self, votantes: list[str]) -> TextoCifrado:
        total = self.fed.zero()
        for v in votantes:
            total = total + self.pesos[v]          # EvalAdd: soma ponderada pela reputação
        return total

    def decifrar_placar(self, votantes: list[str], partes: list) -> int:
        if len(votantes) < self.min_votantes:
            raise Rejeitado(f"agregado com {len(votantes)} votante(s): abaixo do mínimo "
                            f"de {self.min_votantes}, não é decifrado")
        return self.fed.decifrar(self.placar_cifrado(votantes), partes)
