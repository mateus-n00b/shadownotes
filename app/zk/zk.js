// Poseidon, árvore de Merkle e provas Groth16 do circuito de predicado.
//
// Uso pelo Python (evento e carteira): `node zk.js serve` lê pedidos JSON, um por
// linha, em stdin e responde na mesma ordem em stdout:
//   {"id": 1, "op": "poseidon", "args": {"entradas": ["1", "2"]}}
//   -> {"id": 1, "ok": true, "valor": "..."}
// Operações: poseidon, merkle, provar, verificar.
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const snarkjs = require("snarkjs");
const { buildPoseidon } = require("circomlibjs");

const BUILD = process.env.ZK_BUILD_DIR || path.join(__dirname, "..", "circuits", "build");

let poseidon;
async function H(entradas) {
  poseidon ??= await buildPoseidon();
  return poseidon.F.toObject(poseidon(entradas.map((x) => BigInt(x)))).toString();
}

// Árvore binária completa de profundidade fixa; folhas vazias valem 0.
// bits[i] = 1 quando o nó corrente é o filho direito no nível i (igual ao circuito).
async function merkle({ folhas, profundidade }) {
  const n = 1 << profundidade;
  if (folhas.length > n) throw new Error(`mais de ${n} folhas`);
  let nivel = folhas.map(String).concat(Array(n - folhas.length).fill("0"));
  const niveis = [nivel];
  for (let d = 0; d < profundidade; d++) {
    const prox = [];
    for (let i = 0; i < nivel.length; i += 2) prox.push(await H([nivel[i], nivel[i + 1]]));
    niveis.push(prox);
    nivel = prox;
  }
  const caminhos = folhas.map((_, idx) => {
    const irmaos = [];
    const bits = [];
    let i = idx;
    for (let d = 0; d < profundidade; d++) {
      irmaos.push(niveis[d][i ^ 1]);
      bits.push(String(i & 1));
      i >>= 1;
    }
    return { irmaos, bits };
  });
  return { raiz: nivel[0], caminhos };
}

function artefatos(circuito) {
  return {
    wasm: path.join(BUILD, `${circuito}_js`, `${circuito}.wasm`),
    zkey: path.join(BUILD, `${circuito}.zkey`),
    vkey: path.join(BUILD, `${circuito}_vkey.json`),
  };
}

// Devolve a prova já no formato de Groth16Verifier.verifyProof (G2 com coordenadas trocadas)
async function provar({ circuito = "predicado", entrada }) {
  const a = artefatos(circuito);
  const t0 = Date.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(entrada, a.wasm, a.zkey);
  return {
    a: [proof.pi_a[0], proof.pi_a[1]],
    b: [
      [proof.pi_b[0][1], proof.pi_b[0][0]],
      [proof.pi_b[1][1], proof.pi_b[1][0]],
    ],
    c: [proof.pi_c[0], proof.pi_c[1]],
    sinais_publicos: publicSignals,
    bruta: proof,
    ms: Date.now() - t0,
  };
}

async function verificar({ circuito = "predicado", bruta, sinais_publicos }) {
  const vkey = JSON.parse(fs.readFileSync(artefatos(circuito).vkey, "utf8"));
  return snarkjs.groth16.verify(vkey, sinais_publicos, bruta);
}

const OPS = {
  poseidon: (a) => H(a.entradas),
  merkle,
  provar,
  verificar,
};

async function serve() {
  const rl = readline.createInterface({ input: process.stdin });
  for await (const linha of rl) {
    if (!linha.trim()) continue;
    let id = null;
    try {
      const req = JSON.parse(linha);
      id = req.id;
      const op = OPS[req.op];
      if (!op) throw new Error(`operação desconhecida: ${req.op}`);
      const valor = await op(req.args || {});
      process.stdout.write(JSON.stringify({ id, ok: true, valor }) + "\n");
    } catch (err) {
      process.stdout.write(JSON.stringify({ id, ok: false, erro: String(err.message || err) }) + "\n");
    }
  }
  process.exit(0);
}

module.exports = { H, merkle, provar, verificar };

if (require.main === module && process.argv[2] === "serve") serve();
