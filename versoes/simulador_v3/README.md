# Simulador ShadowNotes (teste de mesa)

Emula a jornada criptográfica da proposta v3 do ShadowNotes, do credenciamento ao rótulo de reputação, para validar a ordem dos passos, as mensagens trocadas e as restrições dos circuitos antes da implementação real.

Usa Python 3 puro, sem dependências.

## Como rodar

```bash
python3 -m shadownotes_sim               # os três cenários
python3 -m shadownotes_sim exemplo       # reproduz a tabela da proposta (Ana e Carlos)
python3 -m shadownotes_sim ataques       # 18 ataques e casos-limite
python3 -m shadownotes_sim aleatorio --participantes 60 --dias 3 --sessoes 3 --trabalhos 4
python3 -m unittest discover -s tests -v
```

Opções: `--variante B0|B1` (presença sem ou com PoE-FHE) e `--nivel 0|1|3` (detalhe do trace; 3 mostra também os figurantes).

## O que é emulado

| Componente real | No simulador |
|---|---|
| Poseidon | `H`: SHA-256 reduzido ao corpo do BN254 |
| Groth16 (snarkjs) | `SnarkEmulado`: só emite a prova se a testemunha satisfaz todas as restrições; a prova carrega só as entradas públicas, e o verificador confere um selo HMAC. **Não há conhecimento zero real.** |
| `Num2Bits` | `faixa(x, n)`: o elemento do corpo precisa caber em n bits. É o que barra valores negativos |
| OpenFHE `EvalAdd` (B1) | `fhe_eval_add`: hash de (ct, b); o tráfego conta 385 KiB por ct |
| Serviço confiável, nó da sessão, agente, PWA | classes em `atores.py`, cada uma recebendo só o que receberia na solução real |

Os circuitos (`circuitos.py`) são escritos como restrições sobre o corpo, no mesmo formato em que serão escritos em Circom: Inicio, Presenca, Autoria, Voto, Credito, Transicao e Rotulo.

## Estrutura

- `shadownotes_sim/cripto.py`: corpo, hash, Merkle, SNARK e FHE emulados.
- `shadownotes_sim/regra.py`: parâmetros, registro por apresentação e regra de referência.
- `shadownotes_sim/circuitos.py`: os sete circuitos e as testemunhas honestas.
- `shadownotes_sim/atores.py`: balcão, nó da sessão, agente, serviço, PWA e verificador.
- `shadownotes_sim/cenarios.py`: os três cenários.
- `tests/`: testes, incluindo 500 registros aleatórios em que o circuito de transição precisa concordar com a regra de referência.
