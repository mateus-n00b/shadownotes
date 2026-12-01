# ShadowNotes · aplicação (piloto PGCOMP)

Implementação da versão piloto descrita em `../proposta_v4.tex` e `../roadmap.md`: portal web do evento, carteira em nuvem sobre ACA-Py multi-tenant, von-network própria, contrato global de reputação no Anvil, circuito de predicado Groth16 e serviço FHE da federação com OpenFHE.

O projeto completo (arquitetura, decisões, modelo de dados, fluxos e **todos os endpoints**) está em [docs/SDD.md](docs/SDD.md).

## Componentes

| Serviço | Porta | Onde |
|---|---|---|
| Servidor do evento (portal, API, controlador do ACA-Py, consumidores) | 8100 | `shadownotes/evento/` |
| Carteira em nuvem | 8200 | `shadownotes/carteira/` |
| ACA-Py do evento / das carteiras (`askar-anoncreds`) | 8130–8131 / 8230–8231 | `docker-compose.yml` |
| von-network própria (navegador do ledger) | 9010 | `docker-compose.yml` |
| Anvil + `ReputacaoGlobal` | 8545 | `contracts/` |
| Serviço FHE (OpenFHE BFV, 3 membros) | 8300 | `fhe/` |

## Como rodar

```bash
make deps && make circuito && make contratos && make fhe-imagem
make infra          # ledger, DID do evento, agentes, FHE
make implantar      # Anvil + contrato
SN_JANELA_S=12 SN_ROT_MIN_S=4 SN_ROT_MAX_S=6 SN_DESLOC_MIN_S=5 make evento   # terminal 1 (tempos curtos de demonstração)
make carteira                                                                 # terminal 2
make demo           # jornada completa: 5 carteiras, sessão, encerramento e os três usos
```

Páginas:
- `http://localhost:8100/organizador` (chave padrão `dev-organizador`);
- `/inscricao`, `/` (participante), `/coordenador/{sessão}?token=…`, `/projetor/{sessão}?token=…`, `/verificador`;
- carteira em `http://localhost:8200`.

## Testes

```bash
make test             # regra, jornada com adaptadores falsos (ZK real), ataques, cifra da carteira
make contratos        # 10 testes Foundry
make test-integracao  # jornada contra a infraestrutura real (evento recém-criado)
```

`make limpar` apaga volumes, bancos e implantação, para recomeçar do zero.
