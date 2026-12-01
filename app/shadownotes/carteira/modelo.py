"""Configuração, banco e cifra da carteira em nuvem (custodial no piloto)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import JSON, Float, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from ..comum.zkcli import RAIZ_APP


class ConfigCarteira(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SN_CARTEIRA_", env_file=".env", extra="ignore")

    url: str = "http://localhost:8200"
    banco: str = f"sqlite:///{RAIZ_APP / 'dados' / 'carteira.db'}"
    acapy_admin: str = "http://localhost:8231"
    acapy_api_key: str = "dev-acapy-carteiras"
    segredo_mestre: str = "dev-carteira-troque-0123456789abcdef0123456789"
    zk_script: Path = RAIZ_APP / "zk" / "zk.js"
    zk_build: Path = RAIZ_APP / "circuits" / "build"


# ---------------------------------------------------------------- cifra

def _kdf(senha: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=32, n=2 ** 14, r=8, p=1).derive(senha.encode())


def cifrar(chave: bytes, dados: bytes) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(chave).encrypt(nonce, dados, None)).decode()


def decifrar(chave: bytes, texto: str) -> bytes:
    b = base64.b64decode(texto)
    return AESGCM(chave).decrypt(b[:12], b[12:], None)


class Cofre:
    """Cifra segredos dos titulares com uma chave mestra do serviço (modelo custodial)."""

    def __init__(self, segredo: str):
        self.chave = hashlib.sha256(b"shadownotes-carteira|" + segredo.encode()).digest()

    def fechar(self, valor) -> str:
        return cifrar(self.chave, json.dumps(valor).encode())

    def abrir(self, texto: str):
        return json.loads(decifrar(self.chave, texto))


def hash_senha(senha: str) -> str:
    sal = os.urandom(16)
    return base64.b64encode(sal + _kdf(senha, sal)).decode()


def conferir_senha(senha: str, guardado: str) -> bool:
    b = base64.b64decode(guardado)
    import hmac
    return hmac.compare_digest(_kdf(senha, b[:16]), b[16:])


def pacote_cifrado(senha: str, conteudo: dict) -> str:
    """Pacote de exportação: scrypt(senha) + AES-GCM."""
    sal = os.urandom(16)
    return json.dumps({"formato": "shadownotes-pacote/1", "kdf": "scrypt-n16384-r8-p1",
                       "sal": base64.b64encode(sal).decode(),
                       "dados": cifrar(_kdf(senha, sal), json.dumps(conteudo).encode())})


def abrir_pacote(senha: str, pacote: str) -> dict:
    p = json.loads(pacote)
    return json.loads(decifrar(_kdf(senha, base64.b64decode(p["sal"])), p["dados"]))


# ---------------------------------------------------------------- banco

class Base(DeclarativeBase):
    pass


class Titular(Base):
    __tablename__ = "titular"
    apelido: Mapped[str] = mapped_column(String(32), primary_key=True)
    senha_hash: Mapped[str] = mapped_column(String(128))
    wallet_id: Mapped[str] = mapped_column(String(64))
    segredos: Mapped[str] = mapped_column(Text)     # cofre: {wallet_key, token, sid}
    did: Mapped[str] = mapped_column(String(128))
    c_id: Mapped[str] = mapped_column(String(80))
    criado_em: Mapped[float] = mapped_column(Float)


class Vinculo(Base):
    """Evento em que o titular se credenciou."""
    __tablename__ = "vinculo"
    apelido: Mapped[str] = mapped_column(ForeignKey("titular.apelido"), primary_key=True)
    evento_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    portal_url: Mapped[str] = mapped_column(String(200))
    cid: Mapped[str] = mapped_column(String(32))
    conn_id: Mapped[str | None] = mapped_column(String(64))
    material: Mapped[str | None] = mapped_column(Text)   # cofre: abertura + textos cifrados
    em: Mapped[float] = mapped_column(Float)


class UsoCifrado(Base):
    """Textos cifrados já apresentados (são de uso único)."""
    __tablename__ = "uso_cifrado"
    hash_ct: Mapped[str] = mapped_column(String(64), primary_key=True)
    apelido: Mapped[str] = mapped_column(String(32))
    destino: Mapped[str] = mapped_column(String(200))
    em: Mapped[float] = mapped_column(Float)


class Registro(Base):
    """Diário de ações do titular (exibido na carteira)."""
    __tablename__ = "registro"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    apelido: Mapped[str] = mapped_column(String(32))
    acao: Mapped[str] = mapped_column(String(48))
    detalhes: Mapped[dict | None] = mapped_column(JSON)
    em: Mapped[float] = mapped_column(Float)


def criar_banco(url: str):
    if url.startswith("sqlite:///") and ":memory:" not in url:
        Path(url[len("sqlite:///"):]).parent.mkdir(parents=True, exist_ok=True)
    kw: dict = {"connect_args": {"check_same_thread": False}}
    if ":memory:" in url:
        from sqlalchemy.pool import StaticPool
        kw["poolclass"] = StaticPool
    motor = create_engine(url, **kw)
    Base.metadata.create_all(motor)
    return sessionmaker(motor, expire_on_commit=False)
