pragma circom 2.1.6;

// Circuito de predicado do ShadowNotes.
//
// Prova, sem revelar Γ, s nem sid, que:
//   1. a folha Poseidon(Γ, s, Poseidon(sid)) pertence à árvore cuja raiz o evento
//      publicou no contrato global de reputação;
//   2. Γ >= τ;
//   3. a prova foi feita para o desafio do verificador (evita reaproveitamento).
//
// Públicos: raiz, tau, desafio. Privados: g (Γ), s, sid, irmaos[D], bits[D].
// Mesmos includes no build local (circom -l zk/node_modules) e no zkPaaS.

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template Predicado(D) {
    signal input raiz;
    signal input tau;
    signal input desafio;

    signal input g;
    signal input s;
    signal input sid;
    signal input irmaos[D];
    signal input bits[D];

    // Γ e τ cabem em 10 bits (escala 0..1000); sem isso o comparador pode ser enganado
    component ng = Num2Bits(10);
    ng.in <== g;
    component nt = Num2Bits(10);
    nt.in <== tau;
    component ge = GreaterEqThan(10);
    ge.in[0] <== g;
    ge.in[1] <== tau;
    ge.out === 1;

    // C_id = Poseidon(sid): compromisso de conta entregue no credenciamento
    component cid = Poseidon(1);
    cid.inputs[0] <== sid;

    component folha = Poseidon(3);
    folha.inputs[0] <== g;
    folha.inputs[1] <== s;
    folha.inputs[2] <== cid.out;

    signal cur[D + 1];
    signal esq[D];
    signal dir[D];
    component h[D];
    cur[0] <== folha.out;
    for (var i = 0; i < D; i++) {
        bits[i] * (bits[i] - 1) === 0;
        // bits[i] = 1: o nó corrente é o filho direito
        esq[i] <== cur[i] + bits[i] * (irmaos[i] - cur[i]);
        dir[i] <== irmaos[i] + bits[i] * (cur[i] - irmaos[i]);
        h[i] = Poseidon(2);
        h[i].inputs[0] <== esq[i];
        h[i].inputs[1] <== dir[i];
        cur[i + 1] <== h[i].out;
    }
    cur[D] === raiz;

    // Mantém o desafio no sistema de restrições (amarração da prova ao verificador)
    signal desafio2;
    desafio2 <== desafio * desafio;
}

component main {public [raiz, tau, desafio]} = Predicado(10);
