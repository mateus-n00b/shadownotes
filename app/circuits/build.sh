#!/usr/bin/env bash
# Build local do circuito de predicado: circom + setup Groth16 (fase 2 só de
# desenvolvimento sobre o Perpetual Powers of Tau da PSE) + verificador Solidity.
# Alternativa: scripts/zkpaas_deploy.py compila no zkPaaS e baixa os mesmos artefatos.
set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$RAIZ/circuits/build"
SNARKJS="$RAIZ/zk/node_modules/.bin/snarkjs"
PTAU="${PTAU:-$OUT/ppot_0080_13.ptau}"
PTAU_URL="https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_13.ptau"
VERIFICADOR="$RAIZ/contracts/src/Groth16Verifier.sol"

mkdir -p "$OUT"
[ -x "$SNARKJS" ] || (cd "$RAIZ/zk" && npm install --no-audit --no-fund)
if [ ! -f "$PTAU" ]; then
    echo "Baixando $PTAU_URL"
    curl -fsSL -o "$PTAU" "$PTAU_URL"
fi

circom "$RAIZ/circuits/predicado.circom" --r1cs --wasm --sym -l "$RAIZ/zk/node_modules" -o "$OUT"
"$SNARKJS" r1cs info "$OUT/predicado.r1cs" | grep -E "Constraints|Private|Public"

"$SNARKJS" groth16 setup "$OUT/predicado.r1cs" "$PTAU" "$OUT/predicado_0000.zkey" > /dev/null
"$SNARKJS" zkey contribute "$OUT/predicado_0000.zkey" "$OUT/predicado.zkey" \
    --name="shadownotes dev" -e="$(head -c 32 /dev/urandom | xxd -p -c 64)" > /dev/null
rm "$OUT/predicado_0000.zkey"

"$SNARKJS" zkey export verificationkey "$OUT/predicado.zkey" "$OUT/predicado_vkey.json"
"$SNARKJS" zkey export solidityverifier "$OUT/predicado.zkey" "$VERIFICADOR"
echo "Artefatos em $OUT; verificador em $VERIFICADOR"
