"""Implanta o verificador Groth16 e o ReputacaoGlobal na rede EVM local e
autoriza o servidor do evento como emissor.

    uv run shadownotes-implantar --did did:sov:<DID do evento>

Grava dados/implantacao.json (endereço, ABI, bloco), lido pelo servidor do evento.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from web3 import Web3

from .comum.zkcli import RAIZ_APP

# contas padrão do Anvil: #0 governança, #1 emissor do evento
GOVERNANCA = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
EMISSOR = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"


def _artefato(nome: str) -> dict:
    a = json.loads((RAIZ_APP / "contracts" / "out" / f"{nome}.sol" / f"{nome}.json").read_text())
    return {"abi": a["abi"], "bytecode": a["bytecode"]["object"]}


def _enviar(w3, conta, chamada) -> dict:
    """``chamada``: construtor ou função de contrato; a estimativa de gas já usa o remetente."""
    tx = chamada.build_transaction({"from": conta.address, "nonce": w3.eth.get_transaction_count(conta.address),
                                    "chainId": w3.eth.chain_id})
    tx["gas"] = int(tx["gas"] * 1.2)
    h = w3.eth.send_raw_transaction(conta.sign_transaction(tx).raw_transaction)
    rec = w3.eth.wait_for_transaction_receipt(h)
    if rec.status != 1:
        raise SystemExit(f"transação revertida: {h.hex()}")
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="http://localhost:8545")
    ap.add_argument("--did", default="did:sov:shadownotes-evento")
    ap.add_argument("--saida", default=str(RAIZ_APP / "dados" / "implantacao.json"))
    ap.add_argument("--governanca", default=GOVERNANCA)
    ap.add_argument("--emissor", default=EMISSOR)
    a = ap.parse_args()

    subprocess.run(["forge", "build", "--root", str(RAIZ_APP / "contracts")], check=True)
    w3 = Web3(Web3.HTTPProvider(a.rpc))
    gov = w3.eth.account.from_key(a.governanca)
    emissor = w3.eth.account.from_key(a.emissor)

    v = _artefato("Groth16Verifier")
    rec = _enviar(w3, gov, w3.eth.contract(abi=v["abi"], bytecode=v["bytecode"]).constructor())
    verificador = rec.contractAddress
    r = _artefato("ReputacaoGlobal")
    rec = _enviar(w3, gov, w3.eth.contract(abi=r["abi"], bytecode=r["bytecode"]).constructor(verificador))
    contrato = w3.eth.contract(address=rec.contractAddress, abi=r["abi"])
    _enviar(w3, gov, contrato.functions.registrarEmissor(emissor.address, a.did))

    saida = Path(a.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(json.dumps({"endereco": rec.contractAddress, "verificador": verificador, "abi": r["abi"],
                                 "bloco": rec.blockNumber, "rpc": a.rpc, "governanca": gov.address,
                                 "emissor": emissor.address, "did_emissor": a.did}, indent=1))
    print(f"ReputacaoGlobal em {rec.contractAddress} (verificador {verificador}); emissor {emissor.address}")
    print(f"implantação gravada em {saida}")


if __name__ == "__main__":
    main()
