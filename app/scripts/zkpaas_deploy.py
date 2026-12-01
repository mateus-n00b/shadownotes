"""Compila e publica o circuito de predicado no zkPaaS (AnonimizAE) e baixa os
artefatos para gerar provas no cliente (as entradas privadas não saem da carteira).

    uv run python scripts/zkpaas_deploy.py --url http://localhost:3100 --usuario sn-piloto

Cria a conta se não existir (apelido + senha; o zkPaaS não pede e-mail), faz o
deploy (setup Groth16 com entropia nova), baixa wasm, zkey e chave de
verificação para circuits/build/ e exporta o verificador Solidity com o snarkjs.
A chave de API do circuito é exibida pelo zkPaaS uma única vez e fica em
circuits/build/zkpaas.json (não versionar).
"""
from __future__ import annotations

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path

import httpx

RAIZ = Path(__file__).resolve().parents[1]
BUILD = RAIZ / "circuits" / "build"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:3100")
    ap.add_argument("--usuario", default="sn-piloto")
    ap.add_argument("--senha", help="senha da conta no zkPaaS (pedida se omitida)")
    ap.add_argument("--saida", default=str(BUILD), help="pasta dos artefatos (padrão: circuits/build)")
    ap.add_argument("--verificador", default=str(RAIZ / "contracts" / "src" / "Groth16Verifier.sol"))
    a = ap.parse_args()
    build = Path(a.saida)
    senha = a.senha or getpass.getpass("senha do zkPaaS: ")

    fonte = (RAIZ / "circuits" / "predicado.circom").read_text()
    # entrada de exemplo válida: árvore com uma única folha (raiz calculada pelo helper ZK)
    exemplo = json.loads(subprocess.run(
        ["node", "-e", f"""
const zk = require({json.dumps(str(RAIZ / 'zk' / 'zk.js'))});
(async () => {{
  const cid = await zk.H(["7"]); const folha = await zk.H(["400", "5", cid]);
  const {{ raiz, caminhos }} = await zk.merkle({{ folhas: [folha], profundidade: 10 }});
  console.log(JSON.stringify({{ raiz, tau: "300", desafio: "1", g: "400", s: "5", sid: "7",
    irmaos: caminhos[0].irmaos, bits: caminhos[0].bits }}));
  process.exit(0);
}})();"""], capture_output=True, text=True, check=True).stdout)

    with httpx.Client(base_url=a.url, timeout=300) as c:
        r = c.post("/api/auth/login", json={"username": a.usuario, "password": senha})
        if r.status_code >= 400:
            r = c.post("/api/auth/register", json={"username": a.usuario, "password": senha})
            r.raise_for_status()
        # o cookie de sessão sai com Secure em produção; reenviado explicitamente vale também em http local
        c.headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in r.cookies.items())
        print(f"sessão no zkPaaS como {a.usuario}")
        r = c.post("/api/circuits", json={"name": "shadownotes-predicado", "source": fonte, "input": exemplo,
                                          "description": "Γ ≥ τ e folha Poseidon(Γ, s, Poseidon(sid)) na raiz"})
        if r.status_code >= 400:
            sys.exit(f"deploy falhou: {r.status_code} {r.text[:300]}")
        d = r.json()
        cid, chave = d["circuit_id"], d["api_key"]
        st = d["circuit"].get("stats", {})
        print(f"circuito {cid}: {st.get('constraints')} restrições; validação {d['validation']['verified']}; "
              f"tempos {d['validation']['timings']}")
        cab = {"Authorization": f"Bearer {chave}"}
        build.mkdir(parents=True, exist_ok=True)
        (build / "predicado_js").mkdir(exist_ok=True)
        (build / "predicado_js" / "predicado.wasm").write_bytes(
            c.get(f"/api/v1/circuits/{cid}/artifacts/wasm", headers=cab).raise_for_status().content)
        (build / "predicado.zkey").write_bytes(
            c.get(f"/api/v1/circuits/{cid}/artifacts/zkey", headers=cab).raise_for_status().content)
        vk = c.get(f"/api/v1/circuits/{cid}/verification_key", headers=cab).raise_for_status().json()
        (build / "predicado_vkey.json").write_text(json.dumps(vk.get("verification_key", vk)))
        (build / "zkpaas.json").write_text(json.dumps({"url": a.url, "circuit_id": cid, "api_key": chave}))

    snarkjs = RAIZ / "zk" / "node_modules" / ".bin" / "snarkjs"
    subprocess.run([str(snarkjs), "zkey", "export", "solidityverifier", str(build / "predicado.zkey"),
                    a.verificador], check=True, capture_output=True)
    print(f"artefatos em {build} e verificador em {a.verificador} (reimplante o contrato: make implantar)")


if __name__ == "__main__":
    main()
