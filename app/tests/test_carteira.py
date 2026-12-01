"""Cifra da carteira (cofre custodial, senha, pacote de exportação) e DID-auth."""
import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shadownotes.carteira.modelo import Cofre, abrir_pacote, conferir_senha, hash_senha, pacote_cifrado
from shadownotes.carteira.servico import ErroCarteira, convite_de_url
from shadownotes.comum.didauth import ErroDidAuth, assinar_jws_local, verificar_jws


def test_cofre_e_senha():
    c = Cofre("segredo")
    assert c.abrir(c.fechar({"sid": "123"})) == {"sid": "123"}
    h = hash_senha("senha-forte")
    assert conferir_senha("senha-forte", h) and not conferir_senha("outra", h)


def test_pacote_exportado():
    p = pacote_cifrado("minha-senha", {"sid": "9", "eventos": []})
    assert abrir_pacote("minha-senha", p)["sid"] == "9"
    with pytest.raises(Exception):
        abrir_pacote("errada", p)


def test_jws_did_key():
    k = Ed25519PrivateKey.generate()
    jws, did = assinar_jws_local(k, {"desafio": "x"})
    assert verificar_jws(jws, did)[0] == {"desafio": "x"}
    outro = assinar_jws_local(Ed25519PrivateKey.generate(), {})[1]
    with pytest.raises(ErroDidAuth):
        verificar_jws(jws, outro)          # assinado por outro DID
    cab, corpo, sig = jws.split(".")
    adulterado = base64.urlsafe_b64encode(json.dumps({"desafio": "y"}).encode()).decode().rstrip("=")
    with pytest.raises(ErroDidAuth):
        verificar_jws(f"{cab}.{adulterado}.{sig}")


def test_convite_de_url():
    oob = base64.urlsafe_b64encode(json.dumps({"@id": "1"}).encode()).decode().rstrip("=")
    assert convite_de_url(f"http://x/?oob={oob}") == {"@id": "1"}
    with pytest.raises(ErroCarteira):
        convite_de_url("http://x/")
