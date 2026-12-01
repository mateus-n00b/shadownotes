"""Contrato global de reputação (emulado).

No piloto roda numa rede EVM local (Hardhat, Anvil ou Besu de desenvolvimento);
no SBRC, se houver permissão, na RBB.

Guarda apenas dados públicos: DIDs de emissores autorizados, credential
definitions, raízes de Merkle por evento e o verificador Groth16 do
predicado. Nenhum dado pessoal vai para a rede.
"""

from __future__ import annotations

from dataclasses import dataclass

from .cripto import Prova, SnarkEmulado, curto


class Revertido(Exception):
    """Transação revertida pelo contrato."""


@dataclass(frozen=True)
class RaizEvento:
    evento: str
    emissor: str
    raiz: int
    regra: int
    folhas: int


class ContratoReputacao:
    def __init__(self, snark: SnarkEmulado, governanca: str, trace):
        self.snark, self.governanca, self.trace = snark, governanca, trace
        self.emissores: set[str] = set()
        self.creddefs: dict[tuple, str] = {}
        self.raizes: dict[str, RaizEvento] = {}
        self.transacoes = 0
        self.verificacoes = 0

    def registrar_emissor(self, remetente: str, did: str):
        if remetente != self.governanca:
            raise Revertido("só a governança da rede registra emissores")
        self.emissores.add(did)
        self.transacoes += 1
        self.trace("Contrato", f"emissor {did} registrado pela governança")

    def registrar_creddef(self, did: str, schema: str):
        if did not in self.emissores:
            raise Revertido("emissor não autorizado")
        self.creddefs[(did, schema)] = f"{did}:3:CL:{schema}"
        self.transacoes += 1
        self.trace("Ledger Indy", f"credential definition publicada: {self.creddefs[(did, schema)]}")

    def publicar_raiz(self, did: str, evento: str, raiz: int, regra: int, folhas: int):
        if did not in self.emissores:
            raise Revertido("emissor não autorizado a publicar raízes")
        if evento in self.raizes:
            raise Revertido("raiz do evento já publicada (imutável)")
        self.raizes[evento] = RaizEvento(evento, did, raiz, regra, folhas)
        self.transacoes += 1
        self.trace("Contrato", f"raiz de {evento} publicada: {curto(raiz)} ({folhas} folhas)")

    def creddef_valida(self, did: str, schema: str) -> bool:
        return (did, schema) in self.creddefs

    def verificar_predicado(self, prova: Prova, evento: str, tau: int, desafio: int) -> bool:
        """Chamável por qualquer contrato (por exemplo, o de outro evento)."""
        self.verificacoes += 1
        r = self.raizes.get(evento)
        return (r is not None and self.snark.verificar(prova, "Predicado")
                and prova.pub("raiz") == r.raiz and prova.pub("tau") == tau
                and prova.pub("desafio") == desafio)
