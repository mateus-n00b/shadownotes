"""FHE da federação de eventos, emulada.

Na solução real: BFV (OpenFHE) com chave pública conjunta da federação e
decifração em limiar t-de-n. Aqui:

* o texto cifrado é ``valor + Σ coef·PRF(K, nonce)`` no corpo; sem K o valor
  fica mascarado;
* somas e multiplicações por constante funcionam como no BFV (homomorfismo
  aditivo);
* K é dividido entre os membros por Shamir; decifrar exige t partes.

A cifração usa K internamente porque o objeto ``Federacao`` faz o papel da
chave pública: na solução real, cifrar não exige nenhum segredo.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .cripto import H, P, Violacao, aleatorio

TAMANHO_CT = 32 * 1024  # BFV com N = 2048 e um único módulo (somas e constantes)


@dataclass(frozen=True)
class TextoCifrado:
    termos: tuple      # pares (nonce, coeficiente)
    valor: int         # valor mascarado

    def serializar(self) -> bytes:
        return repr((self.termos, self.valor)).encode()

    def hash(self) -> str:
        return hashlib.sha256(self.serializar()).hexdigest()

    def __add__(self, outro: "TextoCifrado") -> "TextoCifrado":   # EvalAdd
        return TextoCifrado(self.termos + outro.termos, (self.valor + outro.valor) % P)

    def vezes(self, k: int) -> "TextoCifrado":                     # EvalMult por constante
        return TextoCifrado(tuple((n, c * k % P) for n, c in self.termos), self.valor * k % P)


def _lagrange_em_zero(pontos):
    total = 0
    for i, (xi, yi) in enumerate(pontos):
        num, den = 1, 1
        for j, (xj, _) in enumerate(pontos):
            if i != j:
                num = num * (-xj) % P
                den = den * (xi - xj) % P
        total = (total + yi * num * pow(den, P - 2, P)) % P
    return total


class Federacao:
    def __init__(self, nome: str, membros: list[str], t: int):
        self.nome, self.membros, self.t = nome, list(membros), t
        K = aleatorio()
        coefs = [K] + [aleatorio() for _ in range(t - 1)]
        self._partes = {}
        for i, m in enumerate(membros, start=1):
            y = sum(c * pow(i, k, P) for k, c in enumerate(coefs)) % P
            self._partes[m] = (i, y)
        self._K = K
        self._K_hash = H("K", K)
        self.pk = H("pk-federacao", nome, K)
        self.decifracoes = 0

    def parte(self, membro: str):
        return self._partes[membro]

    def cifrar(self, m: int) -> TextoCifrado:
        nonce = aleatorio()
        return TextoCifrado(((nonce, 1),), (m + H("prf", self._K, nonce)) % P)

    def zero(self) -> TextoCifrado:
        return TextoCifrado((), 0)

    def decifrar(self, ct: TextoCifrado, partes: list) -> int:
        """Decifração em limiar: precisa de t partes distintas."""
        distintas = {x: y for x, y in partes}
        if len(distintas) < self.t:
            raise Violacao(f"[Federação] decifração exige {self.t} partes; recebeu {len(distintas)}")
        K = _lagrange_em_zero(list(distintas.items())[: self.t])
        if H("K", K) != self._K_hash:
            raise Violacao("[Federação] partes inválidas")
        self.decifracoes += 1
        m = (ct.valor - sum(c * H("prf", K, n) for n, c in ct.termos)) % P
        return m if m < P // 2 else m - P
