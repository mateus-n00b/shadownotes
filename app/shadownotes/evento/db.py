"""Modelo de dados do servidor do evento (SQLAlchemy 2, SQLite no piloto)."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import (JSON, Boolean, Float, ForeignKey, Integer, String, Text, UniqueConstraint,
                        create_engine, event)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class Config(Base):
    """Chave-valor: fase, dia, ids de schema/cred def, raiz, transação, progresso do encerramento."""
    __tablename__ = "config"
    chave: Mapped[str] = mapped_column(String(64), primary_key=True)
    valor: Mapped[dict | list | str | int | None] = mapped_column(JSON)


class Convite(Base):
    """Código de inscrição de uso único (só o SHA-256 é guardado)."""
    __tablename__ = "convite"
    codigo_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    criado_em: Mapped[float] = mapped_column(Float)
    usado_em: Mapped[float | None] = mapped_column(Float)


class JtiUsado(Base):
    __tablename__ = "jti_usado"
    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    em: Mapped[float] = mapped_column(Float)


class Desafio(Base):
    __tablename__ = "desafio"
    valor: Mapped[str] = mapped_column(String(64), primary_key=True)
    finalidade: Mapped[str] = mapped_column(String(32))
    criado_em: Mapped[float] = mapped_column(Float)
    expira_em: Mapped[float] = mapped_column(Float)
    usado_em: Mapped[float | None] = mapped_column(Float)
    dados: Mapped[dict | None] = mapped_column(JSON)


class Conta(Base):
    __tablename__ = "conta"
    cid: Mapped[str] = mapped_column(String(32), primary_key=True)
    did: Mapped[str] = mapped_column(String(128), unique=True)
    c_id: Mapped[str] = mapped_column(String(80))          # Poseidon(sid), decimal
    conn_id: Mapped[str | None] = mapped_column(String(64))
    grupo: Mapped[str] = mapped_column(String(16))         # informado | cego
    g0: Mapped[int] = mapped_column(Integer)
    g: Mapped[int] = mapped_column(Integer)
    sessao_corrente: Mapped[str | None] = mapped_column(String(32))
    estadia: Mapped[int] = mapped_column(Integer, default=0)
    ultima_sessao: Mapped[str | None] = mapped_column(String(32))
    ultima_t: Mapped[float | None] = mapped_column(Float)
    mudancas: Mapped[int] = mapped_column(Integer, default=0)
    cifrar: Mapped[bool] = mapped_column(Boolean, default=False)
    criada_em: Mapped[float] = mapped_column(Float)


class Historico(Base):
    __tablename__ = "historico"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"))
    ref: Mapped[str] = mapped_column(String(32))
    g_antes: Mapped[int] = mapped_column(Integer)
    g_depois: Mapped[int] = mapped_column(Integer)
    detalhes: Mapped[dict | None] = mapped_column(JSON)
    em: Mapped[float] = mapped_column(Float)


class Sessao(Base):
    __tablename__ = "sessao"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    nome: Mapped[str] = mapped_column(String(200))
    sala: Mapped[str] = mapped_column(String(100))
    dia: Mapped[int] = mapped_column(Integer, default=1)
    bloco: Mapped[str | None] = mapped_column(String(64))   # horário da programação (sessões paralelas)
    token_coord_hash: Mapped[str] = mapped_column(String(64))
    token_proj_hash: Mapped[str] = mapped_column(String(64))


class Apresentacao(Base):
    __tablename__ = "apresentacao"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    sessao_id: Mapped[str] = mapped_column(ForeignKey("sessao.id"))
    ordem: Mapped[int] = mapped_column(Integer)
    titulo: Mapped[str] = mapped_column(String(300))
    estado: Mapped[str] = mapped_column(String(16), default="criada")  # criada|aberta|perguntas|encerrada|cancelada
    aberta_em: Mapped[float | None] = mapped_column(Float)
    perguntas_em: Mapped[float | None] = mapped_column(Float)
    encerrada_em: Mapped[float | None] = mapped_column(Float)
    resumo: Mapped[dict | None] = mapped_column(JSON)


class Janela(Base):
    __tablename__ = "janela"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    sessao_id: Mapped[str] = mapped_column(ForeignKey("sessao.id"))
    inicio: Mapped[float] = mapped_column(Float)
    fim: Mapped[float] = mapped_column(Float)
    rotacoes: Mapped[list] = mapped_column(JSON)   # [[inicio, fim, nonce, codigo], ...]
    tipo: Mapped[str] = mapped_column(String(16))  # troca | surpresa
    processada: Mapped[bool] = mapped_column(Boolean, default=False)


class JanelaAlvo(Base):
    __tablename__ = "janela_alvo"
    janela_id: Mapped[str] = mapped_column(ForeignKey("janela.id"), primary_key=True)
    apresentacao_id: Mapped[str] = mapped_column(ForeignKey("apresentacao.id"), primary_key=True)
    papel: Mapped[str] = mapped_column(String(16))  # abertura | encerramento | surpresa


class Leitura(Base):
    __tablename__ = "leitura"
    __table_args__ = (UniqueConstraint("cid", "nonce"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"))
    janela_id: Mapped[str] = mapped_column(ForeignKey("janela.id"))
    sessao_id: Mapped[str] = mapped_column(String(32))
    nonce: Mapped[str] = mapped_column(String(32))
    estadia: Mapped[int] = mapped_column(Integer)
    em: Mapped[float] = mapped_column(Float)
    via: Mapped[str] = mapped_column(String(8), default="qr")   # qr | codigo


class Recusa(Base):
    """Leituras e ações recusadas: auditoria e dados do experimento."""
    __tablename__ = "recusa"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cid: Mapped[str | None] = mapped_column(String(32))
    acao: Mapped[str] = mapped_column(String(16))
    motivo: Mapped[str] = mapped_column(String(32))
    em: Mapped[float] = mapped_column(Float)
    detalhes: Mapped[dict | None] = mapped_column(JSON)


class Mudanca(Base):
    __tablename__ = "mudanca"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cid: Mapped[str] = mapped_column(String(32))
    de: Mapped[str] = mapped_column(String(32))
    para: Mapped[str] = mapped_column(String(32))
    em: Mapped[float] = mapped_column(Float)


class Item(Base):
    __tablename__ = "item"
    id: Mapped[str] = mapped_column(String(24), primary_key=True)
    apresentacao_id: Mapped[str] = mapped_column(ForeignKey("apresentacao.id"))
    autor: Mapped[str] = mapped_column(ForeignKey("conta.cid"))
    pseudonimo: Mapped[str] = mapped_column(String(24))
    tipo: Mapped[str] = mapped_column(String(12))   # nota | pergunta
    texto: Mapped[str] = mapped_column(Text)
    criado_em: Mapped[float] = mapped_column(Float)
    top: Mapped[int] = mapped_column(Integer, default=0)


class Avaliacao(Base):
    __tablename__ = "avaliacao"
    item_id: Mapped[str] = mapped_column(ForeignKey("item.id"), primary_key=True)
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"), primary_key=True)
    sinal: Mapped[str] = mapped_column(String(12))  # voto | sinalizar
    em: Mapped[float] = mapped_column(Float)


class Abertura(Base):
    """Abertura do commitment entregue em privado à carteira no encerramento."""
    __tablename__ = "abertura"
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"), primary_key=True)
    g: Mapped[int] = mapped_column(Integer)
    s: Mapped[str] = mapped_column(String(80))
    indice: Mapped[int] = mapped_column(Integer)
    irmaos: Mapped[list] = mapped_column(JSON)
    bits: Mapped[list] = mapped_column(JSON)
    entregue_em: Mapped[float | None] = mapped_column(Float)


class TextoCifrado(Base):
    __tablename__ = "texto_cifrado"
    hash_ct: Mapped[str] = mapped_column(String(64), primary_key=True)
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"))
    ct: Mapped[str] = mapped_column(Text)           # base64
    cred_ex_id: Mapped[str | None] = mapped_column(String(64))


class Emissao(Base):
    __tablename__ = "emissao"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cid: Mapped[str] = mapped_column(ForeignKey("conta.cid"))
    tipo: Mapped[str] = mapped_column(String(32))
    cred_ex_id: Mapped[str | None] = mapped_column(String(64), index=True)
    estado: Mapped[str] = mapped_column(String(32))
    hash_ct: Mapped[str | None] = mapped_column(String(64))
    em: Mapped[float] = mapped_column(Float)


# ---------------------------------------------------------------- papéis consumidores

class PedidoVerificacao(Base):
    __tablename__ = "pedido_verificacao"
    pedido_id: Mapped[str] = mapped_column(String(64), primary_key=True)      # id do convite OOB
    pres_ex_id: Mapped[str | None] = mapped_column(String(64), index=True)
    tipo: Mapped[str] = mapped_column(String(16))    # predicado | cifrada
    parametros: Mapped[dict] = mapped_column(JSON)
    estado: Mapped[str] = mapped_column(String(32))
    verificado: Mapped[bool | None] = mapped_column(Boolean)
    revelado: Mapped[dict | None] = mapped_column(JSON)
    criado_em: Mapped[float] = mapped_column(Float)


class DesafioGroth16(Base):
    __tablename__ = "desafio_groth16"
    desafio: Mapped[str] = mapped_column(String(80), primary_key=True)
    tau: Mapped[int] = mapped_column(Integer)
    evento_id: Mapped[str] = mapped_column(String(64))
    criado_em: Mapped[float] = mapped_column(Float)
    resultado: Mapped[dict | None] = mapped_column(JSON)


class VotoFederado(Base):
    __tablename__ = "voto_federado"
    hash_ct: Mapped[str] = mapped_column(String(64), primary_key=True)
    pseudonimo: Mapped[str] = mapped_column(String(32), unique=True)
    ct: Mapped[str] = mapped_column(Text)
    pedido_id: Mapped[str] = mapped_column(String(64))
    em: Mapped[float] = mapped_column(Float)


def criar_banco(url: str):
    if url.startswith("sqlite:///") and not url.startswith("sqlite:///:memory:"):
        Path(url[len("sqlite:///"):]).parent.mkdir(parents=True, exist_ok=True)
    kw = {"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}
    if url == "sqlite:///:memory:":
        from sqlalchemy.pool import StaticPool
        kw["poolclass"] = StaticPool
    motor = create_engine(url, **kw)
    if url.startswith("sqlite"):
        @event.listens_for(motor, "connect")
        def _pragmas(con, _):
            cur = con.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    Base.metadata.create_all(motor)
    _migrar(motor)
    return sessionmaker(motor, expire_on_commit=False)


def _migrar(motor):
    """Migrações aditivas para bancos criados por versões anteriores."""
    from sqlalchemy import inspect, text
    colunas = {c["name"] for c in inspect(motor).get_columns("sessao")}
    if "bloco" not in colunas:
        with motor.begin() as c:
            c.execute(text("ALTER TABLE sessao ADD COLUMN bloco VARCHAR(64)"))
