# Simulador ShadowNotes v4 (teste de mesa)

Emula a jornada da proposta v4: reputação calculada em texto plano pelo servidor confiável do evento, raiz de Merkle dos commitments num contrato global, credenciais AnonCreds no encerramento, reputação cifrada opcional sob a chave de uma federação de eventos e três usos posteriores (predicado e prova de intervalo AnonCreds, prova Groth16 verificada por contrato e importação cifrada com votos ponderados), além da exportação da carteira para um aparelho novo.

Usa Python 3 puro, sem dependências. O simulador da v3 está em `../versoes/simulador_v3/`.

## Como rodar

```bash
python3 -m shadownotes_sim               # os três cenários
python3 -m shadownotes_sim exemplo       # jornada de Ana e Carlos, do credenciamento ao uso em outros eventos
python3 -m shadownotes_sim ataques       # 30 ataques e casos-limite
python3 -m shadownotes_sim aleatorio --participantes 60 --dias 3 --sessoes 3 --trabalhos 4
python3 -m unittest discover -s tests -v
```

`--nivel 0|1|3` controla o detalhe do trace. `trace_exemplo.txt` e `trace_ataques.txt` guardam uma execução de cada cenário.

## O que é emulado

| Componente real (piloto) | No simulador |
|---|---|
| JWT de inscrição atrelado ao agente ACA-Py (`cnf`) | JWT HS256 de verdade; posse da chave do DID emulada por HMAC |
| von-network (DIDs, schemas, credential definitions) e ACA-Py (AnonCreds/CL) | `anoncreds.py`: assinatura HMAC do emissor; apresentação só sai com credencial íntegra e predicados verdadeiros |
| Contrato de reputação numa rede EVM local (Hardhat, Anvil ou Besu dev) | `contrato.py`: emissores autorizados, raízes imutáveis por evento, verificador do predicado |
| Circuito Circom/Groth16 (zkPaaS) | `circuitos.py`: restrições sobre o corpo; `SnarkEmulado` só emite a prova se forem satisfeitas. **Sem conhecimento zero real** |
| Poseidon | SHA-256 reduzido ao corpo do BN254 |
| OpenFHE BFV com chave conjunta e decifração em limiar | `fhe.py`: máscara aditiva por PRF, com soma e multiplicação por constante; chave dividida por Shamir t-de-n |

## Estrutura

- `shadownotes_sim/regra.py`: parâmetros e regra de reputação (decaimento proporcional).
- `shadownotes_sim/atores.py`: inscrição (JWT), agente, servidor do evento, carteira e verificadores.
- `shadownotes_sim/contrato.py`: contrato global de reputação.
- `shadownotes_sim/anoncreds.py`, `fhe.py`, `circuitos.py`, `cripto.py`: primitivas emuladas.
- `shadownotes_sim/cenarios.py`: os três cenários.
