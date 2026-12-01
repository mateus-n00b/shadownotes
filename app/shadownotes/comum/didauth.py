"""DID-auth: verificação de JWS EdDSA assinados por chaves did:key.

As carteiras assinam com ``POST /wallet/jwt/sign`` do ACA-Py (JWS compacto,
cabeçalho ``{"alg": "EdDSA", "kid": "did:key:z6Mk...#z6Mk..."}``). O servidor
do evento confere a assinatura localmente, sem consultar o ledger.
"""
from __future__ import annotations

import base64
import json

import base58
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ED25519_MULTICODEC = b"\xed\x01"


class ErroDidAuth(ValueError):
    pass


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def chave_de_did_key(did: str) -> Ed25519PublicKey:
    if not did.startswith("did:key:z"):
        raise ErroDidAuth("só did:key (Ed25519) é aceito no piloto")
    bruto = base58.b58decode(did[len("did:key:z"):])
    if not bruto.startswith(ED25519_MULTICODEC) or len(bruto) != 34:
        raise ErroDidAuth("did:key não é Ed25519")
    return Ed25519PublicKey.from_public_bytes(bruto[2:])


def did_key_de_chave(pub: bytes) -> str:
    return "did:key:z" + base58.b58encode(ED25519_MULTICODEC + pub).decode()


def verificar_jws(jws: str, did_esperado: str | None = None) -> tuple[dict, str]:
    """Devolve (payload, did). Lança ErroDidAuth se algo não confere."""
    try:
        cab_b64, corpo_b64, sig_b64 = jws.split(".")
        cab = json.loads(_b64d(cab_b64))
        corpo = json.loads(_b64d(corpo_b64))
        sig = _b64d(sig_b64)
    except Exception as e:
        raise ErroDidAuth(f"JWS malformado: {e}")
    if cab.get("alg") != "EdDSA":
        raise ErroDidAuth("algoritmo do JWS deve ser EdDSA")
    did = str(cab.get("kid", "")).split("#")[0]
    if did_esperado and did != did_esperado:
        raise ErroDidAuth("JWS assinado por outro DID")
    try:
        chave_de_did_key(did).verify(sig, f"{cab_b64}.{corpo_b64}".encode())
    except InvalidSignature:
        raise ErroDidAuth("assinatura do JWS inválida")
    return corpo, did


def assinar_jws_local(chave: Ed25519PrivateKey, payload: dict) -> tuple[str, str]:
    """Para testes: assina como o ACA-Py assinaria. Devolve (jws, did)."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pub = chave.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    did = did_key_de_chave(pub)
    cab = {"alg": "EdDSA", "typ": "JWT", "kid": f"{did}#{did[len('did:key:'):]}"}
    a = _b64e(json.dumps(cab).encode())
    b = _b64e(json.dumps(payload).encode())
    return f"{a}.{b}.{_b64e(chave.sign(f'{a}.{b}'.encode()))}", did
