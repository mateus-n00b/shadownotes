"""Credenciais AnonCreds emuladas: emissão, apresentação seletiva e predicados.

Na solução real: ACA-Py com assinaturas CL; schema e credential definition
publicados no ledger (von-network no piloto). Aqui a assinatura do emissor é um HMAC, e a apresentação
só é emitida se a credencial estiver íntegra e os predicados forem
verdadeiros. A apresentação carrega apenas os atributos revelados e os
enunciados dos predicados, como no AnonCreds.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from .cripto import Violacao

OPERADORES = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b,
              ">": lambda a, b: a > b, "<": lambda a, b: a < b}


@dataclass(frozen=True)
class Credencial:
    schema: str
    emissor: str               # DID do emissor
    atributos: tuple           # pares (nome, valor) ordenados
    assinatura: bytes = field(repr=False)

    def attr(self, nome):
        return dict(self.atributos)[nome]


@dataclass(frozen=True)
class Apresentacao:
    schema: str
    emissor: str
    revelados: tuple
    predicados: tuple
    nonce: int
    selo: bytes = field(repr=False)

    def revelado(self, nome):
        return dict(self.revelados)[nome]


class AnonCredsEmulado:
    def __init__(self):
        self._chaves: dict[str, bytes] = {}
        self._oraculo = secrets.token_bytes(32)
        self.apresentacoes = 0

    def gerar_chave_emissor(self, did: str):
        self._chaves[did] = secrets.token_bytes(32)

    def _mac(self, chave, *partes) -> bytes:
        return hmac.new(chave, repr(partes).encode(), hashlib.sha256).digest()

    def emitir(self, did: str, schema: str, atributos: dict) -> Credencial:
        attrs = tuple(sorted(atributos.items()))
        return Credencial(schema, did, attrs, self._mac(self._chaves[did], schema, attrs))

    def apresentar(self, cred: Credencial, revelar: list, predicados: list, nonce: int) -> Apresentacao:
        """Lado do titular: prova de conhecimento da assinatura + predicados."""
        chave = self._chaves.get(cred.emissor)
        if chave is None or not hmac.compare_digest(
                cred.assinatura, self._mac(chave, cred.schema, cred.atributos)):
            raise Violacao("[AnonCreds] assinatura do emissor não confere (credencial adulterada)")
        for nome, op, valor in predicados:
            if not OPERADORES[op](cred.attr(nome), valor):
                raise Violacao(f"[AnonCreds] predicado falso: {nome} {op} {valor}")
        rev = tuple((n, cred.attr(n)) for n in revelar)
        pred = tuple(predicados)
        self.apresentacoes += 1
        return Apresentacao(cred.schema, cred.emissor, rev, pred, nonce,
                            self._mac(self._oraculo, cred.schema, cred.emissor, rev, pred, nonce))

    def verificar(self, ap: Apresentacao) -> bool:
        return hmac.compare_digest(
            ap.selo, self._mac(self._oraculo, ap.schema, ap.emissor, ap.revelados,
                               ap.predicados, ap.nonce))
