"""Primitivas emuladas: corpo finito, hash, árvore de Merkle, SNARK e FHE.

Nada aqui é criptografia de produção. O objetivo é validar a lógica do
protocolo num teste de mesa:

* ``H`` substitui o Poseidon (SHA-256 reduzido ao corpo do BN254).
* ``SnarkEmulado`` substitui o Groth16: a prova só é emitida se todas as
  restrições do circuito forem satisfeitas pela testemunha. O verificador
  confere um selo (HMAC) que só o "provador honesto" sabe gerar. Não há
  conhecimento zero real, mas a prova carrega apenas as entradas públicas,
  exatamente como no Groth16.
* ``fhe_eval_add`` substitui o ``EvalAdd`` do OpenFHE na variante B1.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import Counter
from dataclasses import dataclass, field

# Ordem do subgrupo do BN254 (corpo dos circuitos Circom/Groth16).
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def f(x: int) -> int:
    """Reduz um inteiro (possivelmente negativo) ao corpo."""
    return x % P


def _para_int(x) -> int:
    if isinstance(x, str):
        return int.from_bytes(hashlib.sha256(x.encode()).digest(), "big")
    if isinstance(x, bytes):
        return int.from_bytes(hashlib.sha256(x).digest(), "big")
    return int(x)


def H(*xs) -> int:
    """Hash para o corpo; faz o papel do Poseidon."""
    h = hashlib.sha256(b"shadownotes/H/" + bytes([len(xs)]))
    for x in xs:
        h.update(f(_para_int(x)).to_bytes(32, "big"))
    return int.from_bytes(h.digest(), "big") % P


def aleatorio() -> int:
    return secrets.randbelow(P)


def curto(x: int) -> str:
    """Representação curta de um elemento do corpo para o trace."""
    return f"{f(x):064x}"[:10] + "…"


# ---------------------------------------------------------------- Merkle

class Merkle:
    """Árvore de Merkle de profundidade fixa, completada com zeros."""

    def __init__(self, profundidade: int = 10):
        self.prof = profundidade
        self.folhas: list[int] = []
        self._zeros = [0]
        for _ in range(profundidade):
            self._zeros.append(H(self._zeros[-1], self._zeros[-1]))

    def inserir(self, folha: int) -> int:
        if len(self.folhas) >= 2 ** self.prof:
            raise ValueError("árvore cheia")
        self.folhas.append(folha)
        return len(self.folhas) - 1

    def _niveis(self):
        niveis = [list(self.folhas)]
        for k in range(self.prof):
            cur = niveis[-1]
            if len(cur) % 2:
                cur = cur + [self._zeros[k]]
            niveis.append([H(cur[i], cur[i + 1]) for i in range(0, len(cur), 2)])
        return niveis

    def raiz(self) -> int:
        topo = self._niveis()[-1]
        return topo[0] if topo else self._zeros[self.prof]

    def caminho(self, indice: int):
        niveis = self._niveis()
        irmaos, bits = [], []
        for k in range(self.prof):
            cur, j = niveis[k], indice ^ 1
            irmaos.append(cur[j] if j < len(cur) else self._zeros[k])
            bits.append(indice & 1)
            indice >>= 1
        return irmaos, bits

    def indice(self, folha: int) -> int:
        return self.folhas.index(folha)


# ---------------------------------------------------------------- SNARK emulado

class Violacao(Exception):
    """Uma restrição do circuito não foi satisfeita: não existe prova."""


@dataclass(frozen=True)
class Prova:
    circuito: str
    publicos: tuple  # pares (nome, valor) ordenados
    selo: bytes = field(repr=False)

    def pub(self, nome):
        return dict(self.publicos)[nome]


class SnarkEmulado:
    """Emula setup, prova e verificação. Conta as provas por circuito."""

    def __init__(self):
        self._chave = secrets.token_bytes(32)
        self.provas = Counter()
        self.restricoes = Counter()

    def _selo(self, nome: str, publicos: tuple) -> bytes:
        msg = (nome + repr(publicos)).encode()
        return hmac.new(self._chave, msg, hashlib.sha256).digest()

    def provar(self, circuito, publicos: dict, privados: dict) -> Prova:
        n = circuito.restricoes(publicos, privados)  # levanta Violacao
        pub = tuple(sorted((k, f(v) if isinstance(v, int) else v) for k, v in publicos.items()))
        self.provas[circuito.nome] += 1
        self.restricoes[circuito.nome] = max(self.restricoes[circuito.nome], n)
        return Prova(circuito.nome, pub, self._selo(circuito.nome, pub))

    def verificar(self, prova: Prova, nome: str) -> bool:
        return prova.circuito == nome and hmac.compare_digest(
            prova.selo, self._selo(prova.circuito, prova.publicos))


# ---------------------------------------------------------------- FHE emulado

TAMANHO_CT = 385 * 1024  # bytes de um texto cifrado BFV no bbyor


def fhe_cifrar(x: int) -> bytes:
    """Representa ct = Enc(x). Só o nó da sessão conhece x."""
    return hashlib.sha256(b"ct/" + f(x).to_bytes(32, "big") + secrets.token_bytes(16)).digest()


def fhe_eval_add(ct: bytes, b: int) -> int:
    """r = H(EvalAdd(ct, b)), como em ``FheScheme.respond`` do bbyor."""
    return H("evaladd", ct, b)
