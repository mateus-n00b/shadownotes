# ShadowNotes · Software Design Document (piloto PGCOMP)

| | |
|---|---|
| Versão | 0.1 (piloto local) |
| Base | `propostas/shadownotes/proposta_v4.tex` e `roadmap.md` |
| Código | `propostas/shadownotes/app/` |
| Estado | implementado e testado ponta a ponta com von-network, ACA-Py 1.2.7, Anvil e OpenFHE 1.2.4 |

## Sumário

1. [Escopo](#1-escopo)
2. [Arquitetura](#2-arquitetura)
3. [Decisões de projeto](#3-decisões-de-projeto)
4. [Modelo de dados](#4-modelo-de-dados)
5. [Fluxos](#5-fluxos)
6. [Regras de negócio](#6-regras-de-negócio)
7. [API do servidor do evento](#7-api-do-servidor-do-evento)
8. [API da carteira em nuvem](#8-api-da-carteira-em-nuvem)
9. [API do serviço FHE](#9-api-do-serviço-fhe)
10. [Contrato ReputacaoGlobal](#10-contrato-reputacaoglobal)
11. [Circuito de predicado](#11-circuito-de-predicado)
12. [Helper ZK](#12-helper-zk)
13. [Integração com o ACA-Py](#13-integração-com-o-aca-py)
14. [Segurança e privacidade](#14-segurança-e-privacidade)
15. [Configuração](#15-configuração)
16. [Implantação e operação](#16-implantação-e-operação)
17. [Testes e medições](#17-testes-e-medições)
18. [Limitações e próximos passos](#18-limitações-e-próximos-passos)

---

## 1. Escopo

O ShadowNotes é a rede social de um evento científico: anotações, perguntas anônimas com Top N, votos e presença por QR rotativo. A reputação é calculada em texto plano por um servidor confiável durante o evento (premissa P1). No encerramento:

- a raiz de Merkle dos compromissos `Poseidon(Γ, s, C_id)` é publicada num contrato global (premissa P2);
- cada participante recebe uma credencial AnonCreds `ReputacaoEvento`, que aceita provas de intervalo sem revelar Γ;
- quem optar recebe textos cifrados de Γ sob a chave de uma federação (premissa P3), cada um amarrado a uma credencial `ReputacaoCifrada(hash_ct)`.

Este documento descreve a **versão piloto** combinada no roadmap: tudo local, portal web + carteira em nuvem, sem Bifold e sem RBB.

Fora do escopo: carteira móvel (Bifold/Credo), reemissão de credenciais, RBB, prova de proximidade física e cálculo cifrado durante o evento.

## 2. Arquitetura

### 2.1 Componentes e portas

```
 Navegador do participante                         Infraestrutura local
┌──────────────────────────┐  HTTPS*   ┌──────────────────────────────────────────┐
│ Portal (8100)            │◄─────────►│ Servidor do evento (FastAPI, 8100)        │
│ feed, perguntas, votos,  │           │  regra, presença, sessões, encerramento,  │
│ leitura do QR (/l/nonce) │           │  papéis consumidores, controlador ACA-Py  │
└──────────────────────────┘           │  SQLite · helper ZK (Node)                │
┌──────────────────────────┐  HTTP     └──┬───────────┬──────────────┬────────────┘
│ Carteira (8200)          │◄────────────►│ webhooks  │ web3         │ HTTP
│ FastAPI + página         │              ▼           ▼              ▼
└──────────┬───────────────┘   ┌─────────────────┐ ┌──────────┐ ┌─────────────┐
           │ admin API         │ ACA-Py evento   │ │ Anvil    │ │ FHE (8300)  │
           ▼                   │ 8130 / 8131     │ │ 8545     │ │ OpenFHE BFV │
┌──────────────────────────┐   └───────┬─────────┘ │ Reputacao│ │ 3 membros   │
│ ACA-Py carteiras         │  DIDComm  │           │ Global   │ └─────────────┘
│ multi-tenant 8230 / 8231 │◄──────────┘           └──────────┘
└──────────┬───────────────┘
           └──────────────┬──────────────┐
                          ▼              ▼
              von-network própria (4 nós Indy em 172.30.77.10, navegador em 9010)
```
\* HTTP no piloto local; HTTPS é obrigatório fora da máquina de desenvolvimento (cookies `Secure` e câmera do celular).

| Componente | Tecnologia | Porta | Código |
|---|---|---|---|
| Servidor do evento | Python 3.12, FastAPI, SQLAlchemy 2, SQLite | 8100 | `shadownotes/evento/` |
| Carteira em nuvem | Python 3.12, FastAPI, SQLite | 8200 | `shadownotes/carteira/` |
| ACA-Py do evento (emissor e verificador) | `acapy-agent:py3.12-1.2-lts` (1.2.7), `askar-anoncreds` | 8130 (DIDComm), 8131 (admin) | `docker-compose.yml` |
| ACA-Py das carteiras (multi-tenant) | idem | 8230, 8231 | `docker-compose.yml` |
| Ledger | von-network própria (imagem `von-network-base`) | 9010 (navegador) | `docker-compose.yml` |
| Rede EVM | Anvil (Foundry) | 8545 | `Makefile` |
| Contrato | Solidity 0.8.24 | — | `contracts/src/ReputacaoGlobal.sol` |
| Circuito | Circom 2.1.6 + snarkjs 0.7.5 (Groth16, BN254) | — | `circuits/predicado.circom` |
| Helper ZK | Node 20, circomlibjs, snarkjs | stdin/stdout | `zk/zk.js` |
| Serviço FHE | OpenFHE 1.2.4 (openfhe-python 0.8.10), FastAPI | 8300 | `fhe/servico.py` |

### 2.2 Relação com a arquitetura de seis camadas

| Camada | No piloto |
|---|---|
| 1 Ancoragem de confiança | `ReputacaoGlobal` no Anvil: emissores autorizados, raiz por evento (imutável), cred defs registradas, verificador Groth16 |
| 2 Identidade e atestação | von-network; DID público `did:sov` do evento; `did:key` Ed25519 por titular; JWT de inscrição com `cnf.kid`; AnonCreds |
| 3 Computação confidencial | durante o evento: servidor confiável em texto plano (P1); no encerramento: BFV multiparty sob a chave da federação |
| 4 Governança | `regra.py`: presença, curadoria, ⌊δα/β⌋, Top N, sinalização por 2/3, decaimento λ; hash da regra publicado com a raiz |
| 5 Divulgação verificável | predicados AnonCreds (≥, ≤); Groth16 `Γ ≥ τ` contra a raiz, amarrado ao desafio |
| 6 Consumo e aplicação | portal, coordenador, projetor; consumidores: verificador AnonCreds, contrato de outro evento, evento federado |

### 2.3 Organização do código

```
app/
  shadownotes/
    comum/        acapy.py (cliente admin), didauth.py (JWS did:key), zkcli.py (helper ZK)
    evento/       app.py, config.py, db.py, estado.py, regra.py, servico.py,
                  encerramento.py, integracoes.py, auth.py, rotas/*.py, static/
    carteira/     app.py, modelo.py, servico.py, static/carteira.html
    implantar.py  implantação do contrato
  circuits/       predicado.circom, build.sh
  contracts/      src/ReputacaoGlobal.sol, src/Groth16Verifier.sol (gerado), test/
  zk/             zk.js
  fhe/            servico.py, Dockerfile
  scripts/        demo.py, registrar_did.sh, zkpaas_deploy.py
  tests/          test_evento.py, test_carteira.py, test_integracao.py, falsos.py
```

O servidor do evento separa as **regras** (`servico.py`, funções síncronas sobre uma sessão do banco e um instante `t`) das **rotas** (validação, autenticação, transações) e dos **adaptadores** (`integracoes.py`). Os testes trocam os adaptadores por versões falsas com a mesma interface (`tests/falsos.py`) e usam um relógio controlável.

## 3. Decisões de projeto

**D1. Portal web + carteira em nuvem (roadmap, "a opção mais simples").** As subcarteiras ficam no ACA-Py multi-tenant e são operadas pelo serviço da carteira. Isso é custodial: o serviço guarda o token de cada subcarteira e o `sid` cifrados com uma chave mestra. É aceitável num piloto local; a carteira móvel é passo futuro.

**D2. von-network própria com IP fixo.** A von-network que existia na máquina foi gerada com o IP do host (192.168.0.30). Quando o IP mudou para .21, os nós perderam o consenso e o ledger parou de aceitar escritas. A rede do ShadowNotes roda os 4 nós num container com IP fixo (172.30.77.10) numa rede docker dedicada, alcançável do host sem publicar as portas 9701–9708. O navegador do ledger fica em 9010, e a âncora de confiança usa a semente padrão `000000000000000000000000Trustee1`, para que `/register` funcione.

**D3. Carteiras `askar-anoncreds` e formato `anoncreds`.** Os dois agentes usam `--wallet-type askar-anoncreds`. Schemas e cred defs são criados pelos endpoints `/anoncreds/*`, e emissão e verificação usam o formato `anoncreds` do issue-credential 2.0 e do present-proof 2.0. Um schema já publicado pelo mesmo DID é reaproveitado, porque o Indy recusa reescrevê-lo. Já uma cred def no ledger cuja chave privada se perdeu exige outra tag (`SN_CREDDEF_TAG`) ou um ledger novo.

**D4. Login no portal por DID-auth, iniciado pela carteira.** O roadmap previa um pedido de prova DIDComm, mas antes do encerramento não existe credencial para provar. Por isso, a carteira assina com o `did:key` um desafio de uso único, e o portal devolve um link de entrada de uso único, válido por 120 s. A conexão DIDComm aberta no credenciamento é usada na emissão.

**D5. Pedido de prova em dois passos.** O verificador cria um convite OOB simples e espera a conexão ficar ativa; só então envia o pedido por ela. Anexar o pedido ao convite (`attachments`) falha no ACA-Py 1.2 multi-tenant: a carteira cria a conexão, mas não processa o anexo (`StorageNotFoundError` na conexão recém-criada).

**D6. Faixa mín ≤ Γ ≤ máx em dois pedidos.** O AnonCreds suporta dois predicados no mesmo atributo, mas o ACA-Py 1.2 rejeita a apresentação: `_check_proof_vs_proposal` compara cada referente com a primeira `ge_proof` do atributo ("Presentation predicate on reputacao mismatches proposal request"). A faixa vira dois pedidos na mesma conexão (Γ ≥ mín com a validade; depois Γ ≤ máx). O resultado só é `verificado` se os dois forem.

**D7. FHE n-de-n e N = 4096.** O binding Python do OpenFHE 1.2.4 expõe só o multiparty aditivo (`MultipartyKeyGen`, `MultipartyDecryptLead/Main/Fusion`), não o `ShareKeys` do limiar t-de-n. O piloto usa 3 membros com limiar 3. Com segurança de 128 bits o OpenFHE recusa N = 2048 para BFV multiparty, o que leva a N = 4096 e a ~65 KB por texto cifrado (a proposta estimava N = 2048 e 32 KiB).

**D8. Provas Groth16 por um helper Node.** snarkjs e circomlibjs rodam num processo Node persistente (JSON por linha). O servidor do evento o usa para Poseidon e Merkle, e a carteira para gerar a prova. As entradas privadas não saem do serviço da carteira.

**D9. Circuito compilável localmente ou no zkPaaS.** `circuits/build.sh` faz o setup local (ptau PSE 2^13). `scripts/zkpaas_deploy.py` compila e publica no zkPaaS e baixa wasm, zkey e chave de verificação para gerar provas no cliente. Os dois caminhos produzem o mesmo circuito (6.258 restrições).

**D10. Papéis consumidores no mesmo processo.** O verificador AnonCreds, o verificador Groth16 e o evento federado ficam em `/api/verificador/*` e `/api/federado/*` e reutilizam o ACA-Py do evento. Isso demonstra os protocolos, mas não traz ganho de privacidade frente ao próprio evento. Num cenário real, cada papel é outra organização com o próprio agente.

**D12. Decaimento por trabalho.** A programação real do SBRC 2026 tem 10, 15, 10 e 5 trabalhos assistíveis por dia. Com o decaimento diário calibrado por um P_dia fixo, quem assiste a tudo perde escore nos dias curtos. O decaimento passou a ser por unidade de programação (bloco, ordem), com λ = (π + c)/Γ̄0, o que independe do tamanho do dia. O modo diário continua disponível para comparação.

**D11. Presença com relógio do servidor.** Janelas, rotação de nonce, tolerância e deslocamento mínimo usam o relógio injetado em `Estado` (o mesmo usado para validar `iat`/`exp` do JWT). Os tempos são configuráveis, para a demonstração não precisar de 2 minutos por janela.

## 4. Modelo de dados

### 4.1 Servidor do evento (`shadownotes/evento/db.py`)

| Tabela | Chave | Campos principais | Uso |
|---|---|---|---|
| `config` | `chave` | `valor` (JSON) | `fase`, `dia`, `aries` (DID, schemas, cred defs, `onchain`), `raiz`, `encerramento` (progresso), `unidades_decaidas` |
| `convite` | `codigo_hash` | `criado_em`, `usado_em` | códigos de inscrição; só o SHA-256 é guardado |
| `jti_usado` | `jti` | `em` | JWT de inscrição de uso único |
| `desafio` | `valor` | `finalidade`, `expira_em`, `usado_em`, `dados` | desafios de credenciamento, login, abertura e link de entrada |
| `conta` | `cid` | `did` (único), `c_id`, `conn_id`, `grupo`, `g0`, `g`, `sessao_corrente`, `estadia`, `ultima_sessao`, `ultima_t`, `mudancas`, `cifrar` | conta pseudônima |
| `historico` | `id` | `cid`, `ref`, `g_antes`, `g_depois`, `detalhes` | cada aplicação da regra |
| `sessao` | `id` | `nome`, `sala`, `dia`, `bloco`, `token_coord_hash`, `token_proj_hash` | sessões e tokens (hash); `bloco` agrupa as sessões paralelas |
| `apresentacao` | `id` | `sessao_id`, `ordem`, `titulo`, `estado`, `aberta_em`, `perguntas_em`, `encerrada_em`, `resumo` | trabalhos; estados `criada → aberta → perguntas → encerrada` (ou `cancelada`) |
| `janela` | `id` | `sessao_id`, `inicio`, `fim`, `rotacoes` (`[[ini, fim, nonce, codigo]]`), `tipo`, `processada` | janelas de verificação |
| `janela_alvo` | (`janela_id`, `apresentacao_id`) | `papel` (`abertura`, `encerramento`, `surpresa`) | para quais trabalhos a janela conta |
| `leitura` | `id`; único (`cid`, `nonce`) | `janela_id`, `sessao_id`, `estadia`, `em`, `via` | leituras aceitas |
| `recusa` | `id` | `cid`, `acao`, `motivo`, `detalhes` | leituras recusadas (gravadas mesmo com rollback) |
| `mudanca` | `id` | `cid`, `de`, `para`, `em` | mudanças de sala confirmadas |
| `item` | `id` | `apresentacao_id`, `autor`, `pseudonimo`, `tipo`, `texto`, `top` | notas e perguntas |
| `avaliacao` | (`item_id`, `cid`) | `sinal` (`voto`, `sinalizar`) | uma avaliação por conta e item |
| `abertura` | `cid` | `g`, `s`, `indice`, `irmaos`, `bits`, `entregue_em` | abertura do compromisso |
| `texto_cifrado` | `hash_ct` | `cid`, `ct` (base64), `cred_ex_id` | textos cifrados emitidos |
| `emissao` | `id` | `cid`, `tipo`, `cred_ex_id`, `estado`, `hash_ct` | emissões (estado atualizado por webhook) |
| `pedido_verificacao` | `pedido_id` | `pres_ex_id`, `tipo`, `parametros`, `estado`, `verificado`, `revelado` | consumidor AnonCreds e federado |
| `desafio_groth16` | `desafio` | `tau`, `evento_id`, `resultado` | desafios do verificador Groth16 (uso único) |
| `voto_federado` | `hash_ct` | `pseudonimo` (único), `ct`, `pedido_id` | reputações importadas pelo evento federado |

### 4.2 Carteira (`shadownotes/carteira/modelo.py`)

| Tabela | Chave | Campos |
|---|---|---|
| `titular` | `apelido` | `senha_hash` (scrypt), `wallet_id`, `segredos` (cofre: chave e token da subcarteira, `sid`), `did`, `c_id` |
| `vinculo` | (`apelido`, `evento_id`) | `portal_url`, `cid`, `conn_id`, `material` (cofre: abertura e textos cifrados) |
| `uso_cifrado` | `hash_ct` | `apelido`, `destino` (textos cifrados são de uso único) |
| `registro` | `id` | diário de ações exibido na carteira |

## 5. Fluxos

### 5.1 Inscrição e credenciamento

```
Carteira                     Portal (evento)                  ACA-Py evento     ACA-Py carteiras
  │ cria subcarteira + did:key + sid; C_id = Poseidon(sid)
  │──POST /api/inscricao {codigo, did}──►│ JWT{iss,aud,jti,iat,exp,cnf.kid=did}
  │◄───────────── jwt ───────────────────│
  │──POST /api/didauth/desafio {credenciamento}►│──create-invitation──►│
  │◄──── {desafio, aud, convite} ────────│                          │
  │──receive-invitation(convite)───────────────────────────────────────────────►│
  │                                      │        DID exchange (DIDComm)        │
  │ JWS_did{desafio, aud, invi_msg_id, c_id}  (POST /wallet/jwt/sign)
  │──POST /api/credenciamento {jwt, jws, c_id}►│ confere JWT, JWS (did = cnf.kid), desafio,
  │                                      │ convite, jti; espera conexão ativa
  │◄────────── {cid, grupo, conexao} ────│ cria a conta (Γ0 sorteado; grupos alternados)
```

### 5.2 Login no portal

A carteira pede um desafio (`login`), assina e envia `POST /api/sessao/carteira`. Recebe `url = /entrar?c=<código>` (uso único, 120 s) e a abre no navegador. O portal grava o cookie `sn_sessao` (HMAC, `HttpOnly`, `SameSite=Lax`, 12 h).

### 5.3 Presença

1. O coordenador abre a janela da troca (`POST /api/coord/{sid}/troca`): encerramento do trabalho p e abertura de p+1. A janela tem nonces em intervalos aleatórios de [30, 60] s, cada um com um código curto de 6 caracteres.
2. O projetor (`GET /api/projetor/{sid}`, com token) mostra o QR (SVG gerado no servidor) com a URL `/l/<nonce>`, o código curto e a contagem regressiva.
3. A câmera do celular abre `/l/<nonce>`, e a página envia `POST /api/leituras` com o cookie. Também é possível digitar o código curto no portal.
4. No fim da janela + tolerância, o laço `tick` encerra os trabalhos com papel `encerramento` naquela janela e aplica a regra.

### 5.4 Ciclo de uma apresentação

`criada` → (janela de abertura) `aberta`: publicar e votar → (coordenador: perguntas) `perguntas`: Top N projetado, só votos → (janela de encerramento termina) `encerrada`: regra aplicada, `resumo` gravado.

### 5.5 Encerramento do evento

`POST /api/org/encerrar-evento` roda em segundo plano (`encerramento.py`):
1. fase `encerrando`; fecha os trabalhos em andamento (aplica a regra) e cancela os não iniciados;
2. para cada conta (em ordem de criação), sorteia `s` no campo e calcula `folha = Poseidon(Γ, s, C_id)`;
3. calcula a árvore de Merkle de profundidade 10 e chama `publicarRaiz(keccak(evento_id), raiz, n, sha256(regra))`;
4. grava as aberturas e passa à fase `encerrado`;
5. emite `ReputacaoEvento{reputacao, evento, valida_ate, regra, raiz_ref}` para cada conexão. Para quem optou, cifra Γ `n_cifradas` vezes e emite `ReputacaoCifrada{hash_ct, evento, valida_ate, federacao}` para cada texto cifrado.

A emissão é idempotente (`POST /api/org/reemitir`). A carteira busca a abertura e os textos cifrados com DID-auth (`POST /api/carteira/abertura`).

### 5.6 Usos posteriores

- **Predicado AnonCreds.** O verificador cria o pedido e devolve o convite. A carteira recebe o convite, o pedido chega pela nova conexão e o titular aprova. O ACA-Py monta a apresentação com predicados e o verificador recebe `verificado` mais os atributos revelados (só `evento`).
- **Groth16 no contrato.** O verificador gera um desafio no campo. A carteira monta a entrada (raiz, τ, desafio; Γ, s, sid, caminho) e prova. O verificador chama `consumirPredicado`, que confere a prova contra a raiz publicada e consome o desafio.
- **Evento federado.** O evento federado pede `ReputacaoCifrada` (revela `hash_ct`, `evento`, `federacao`). A carteira aprova usando um texto cifrado ainda não usado e entrega o `ct`. O evento confere `sha256(ct) = hash_ct`, a federação e a unicidade. O placar soma os textos cifrados dos votantes e só decifra o agregado com pelo menos `min_votantes`.

## 6. Regras de negócio

### 6.1 Reputação (`regra.py`)

```
Γa = ⌊Γ·(1000 − λ·d)/1000⌋                                  d = 1 por unidade de decaimento
Γb = Γa + π·pres + c·voto + Σ_{itens não sinalizados} (⌊δ·α/β⌋ + b_top·top)   até M itens
Γ' = min(1000, ⌊Γb/2⌋ se algum item foi sinalizado, senão Γb)
```

Parâmetros: τ = 300, Γ0 ∈ [300, 450], π = c = 3, δ = 50, b_top = 30, M = 4, top_n = 3, quorum_min = 3.

**Decaimento (`SN_DECAIMENTO`).**
- **`trabalho` (padrão):** uma unidade por (bloco, ordem do trabalho). O `bloco` é o horário da programação; sessões paralelas compartilham o bloco, e o k-ésimo trabalho delas conta uma única vez, quando o primeiro termina. Nesse momento, todas as contas decaem, e só então a regra do trabalho é aplicada. λ = (π + c)/Γ̄0 = 16‰. Quem assiste e vota em tudo, com Γ = Γ̄0, mantém o escore em qualquer dia, tenha ele 5 ou 15 trabalhos. No SBRC 2026 são 41 unidades (soma, por bloco, do maior número de trabalhos entre as sessões paralelas).
- **`dia` (proposta v4):** uma unidade na virada do dia, com λ = G/(Γ̄0 + G) e G = (π + c)·P_dia: 60‰ com P_dia = 4, 161‰ com P_dia = 12 e 138‰ com P_dia = 10. Só é justo quando todos os dias têm P_dia trabalhos. No SBRC 2026 os dias têm 10, 15, 10 e 5, e na quinta quem assiste a tudo perde escore. Os experimentos do modo rápido comparam os dois modos (`experimentos/`).

- α = votos válidos (só de presentes); β = número de presentes (mínimo 1).
- Um item é sinalizado quando há pelo menos `quorum_min` avaliações válidas e pelo menos 2/3 delas são `sinalizar`.
- `pres = 1` se a conta esteve presente; `voto = 1` se esteve presente e avaliou algum item.
- Participantes da sessão sem presença recebem o registro com `pres = 0` (Γ inalterado).
- O hash `sha256` dos parâmetros da regra é publicado com a raiz e entra na credencial (`regra`, 16 hex).

### 6.2 Presença

- **Presente em p:** leituras de pelo menos duas janelas distintas de p na mesma estadia. Duas leituras na mesma janela não contam.
- **Sessão corrente única:** ler o QR de outra sala enquanto a sessão atual tem trabalhos não encerrados exige confirmação (`409 sem_confirmacao`). A mudança confirmada encerra a estadia anterior (`estadia += 1`). Depois dela, publicar ou votar na sala anterior é recusado (`mudou_de_sala`).
- **Deslocamento mínimo:** uma mudança de sala menos de `desloc_min` segundos depois da última leitura é recusada (`deslocamento`).
- **Nonce:** vale de `inicio` a `fim + tolerancia_qr` da sua rotação. Reler o mesmo nonce é idempotente (`repetida: true`).
- **Só contam avaliações de presentes**; as demais aparecem em `resumo.avaliacoes_descartadas`.
- **Publicar** exige trabalho `aberta`, leitura de alguma janela do trabalho, estar na sessão e menos de M itens. **Avaliar** exige trabalho `aberta` ou `perguntas`, leitura, estar na sessão, não ser o próprio item e não ter avaliado antes.
- A virada de dia zera a sessão corrente de todas as contas (e só aplica decaimento no modo `dia`).

### 6.3 Grupos

As contas alternam entre `informado` e `cego`, o que mantém 50%/50%. `GET /api/eu` devolve `reputacao: null` ao grupo cego até o encerramento; os dois grupos veem o rótulo `boa`/`ruim`.

### 6.4 Códigos de erro

Todas as recusas do servidor do evento têm o corpo `{"erro": <código>, "mensagem": <texto>, ...}`.

| Código | HTTP | Quando |
|---|---|---|
| `fase` | 409 | ação indisponível na fase atual |
| `convite` | 403 | código de convite inválido ou usado |
| `did` | 400 | DID não é `did:key` Ed25519 |
| `jwt` | 401 | JWT inválido, de outro emissor ou evento, expirado |
| `posse_did` | 401 | JWS não assinado pelo DID do `cnf.kid` |
| `jws` | 401 | JWS de outro evento ou de outro `c_id` |
| `c_id` | 400 | C_id fora do campo |
| `desafio` | 401 | desafio desconhecido, usado ou expirado |
| `conexao` | 401/409 | JWS de outro convite / a carteira não abriu a conexão |
| `jti` | 409 | JWT de inscrição reutilizado |
| `did_repetido` | 409 | agente já credenciado |
| `did_auth` | 401 | JWS de login ou abertura inválido |
| `conta` | 404 | DID não credenciado |
| `sessao` | 401/404 | sem cookie / sessão inexistente |
| `token` | 403 | token de coordenador ou projetor inválido |
| `organizador` | 403 | chave do organizador inválida |
| `nonce` | 400 | QR ou código desconhecido |
| `vencido` | 400 | nonce fora da janela de exibição |
| `sem_confirmacao` | 409 | leitura em outra sala; traz `de` e `para` |
| `deslocamento` | 409 | mudança de sala rápida demais |
| `janela_ativa` | 409 | já há janela aberta na sessão |
| `troca`, `surpresa` | 400 | trabalho em estado incompatível |
| `estado` | 409 | publicar ou votar fora do estado permitido |
| `sem_leitura` | 403 | sem leitura do QR do trabalho |
| `mudou_de_sala` | 403 | a conta mudou de sala |
| `proprio_item` | 403 | avaliar o próprio item |
| `voto_duplo` | 409 | item já avaliado |
| `limite` | 429 | mais de M itens no trabalho |
| `texto`, `tipo`, `sinal` | 400 | validação |
| `aries`, `cadeia`, `fhe` | 503 | componente não configurado |
| `pedido` | 404 | pedido de verificação inexistente |
| `apresentacao` | 404/409 | apresentação inexistente / não verificada |
| `federacao` | 403 | texto cifrado de outra federação |
| `hash` | 403 | `sha256(ct) ≠ hash_ct` revelado |
| `repetido` | 409 | texto cifrado ou apresentação já importados |
| `minimo` | 409 | placar com menos votantes que o mínimo |
| `em_andamento` | 409 | encerramento já em execução |

## 7. API do servidor do evento

Base: `http://localhost:8100`. Corpo e respostas em JSON. A documentação interativa gerada pelo FastAPI fica em `/docs` e o esquema em `/openapi.json`.

**Autenticação:**
- *cookie*: `sn_sessao`, obtido pelo login da carteira;
- *org*: cabeçalho `X-Chave-Organizador`;
- *token*: cabeçalho `X-Token` ou `?token=`, do coordenador ou do projetor da sessão (o do coordenador também abre o projetor);
- *DID-auth*: JWS EdDSA de `did:key` sobre `{desafio, aud, finalidade}`;
- *segredo*: segmento secreto na URL do webhook.

### 7.1 Inscrição (sistema de inscrição)

#### `POST /api/inscricao`
Troca um código de convite por um JWT de inscrição atrelado ao DID do agente.
- Auth: nenhuma (o código é o segredo).
- Corpo: `{"codigo": "QWSGJQ7K", "did": "did:key:z6Mk..."}`
- 200: `{"jwt": "<HS256>", "expira_em": 1801234567}`. As claims do JWT são `iss`, `aud` = `evento_id`, `jti`, `iat`, `exp` e `cnf.kid` = DID. Nome e e-mail não entram.
- Erros: `did` 400, `convite` 403.

### 7.2 Credenciamento e sessão

#### `POST /api/didauth/desafio`
Gera um desafio de uso único (300 s).
- Corpo: `{"finalidade": "credenciamento" | "login" | "abertura"}`
- 200: `{"desafio": "...", "aud": "<evento_id>", "expira_em": ...}`. Com `credenciamento`, inclui também `"convite": {"invi_msg_id", "invitation_url", "invitation"}`, um convite OOB do ACA-Py do evento.
- Erros: `fase` 409 (credenciamento fora de `inscricao`/`andamento`).

#### `POST /api/credenciamento`
Cria a conta.
- Corpo: `{"jwt": "...", "jws": "...", "c_id": "<decimal>"}`. O JWS é assinado pelo DID sobre `{desafio, aud, invi_msg_id, c_id}`.
- Checagens:
  - assinatura, `iss` e `aud` do JWT; `iat` e `exp` pelo relógio do servidor;
  - JWS assinado pelo `cnf.kid`; `aud` e `c_id` do JWS;
  - desafio válido e do mesmo convite;
  - conexão DIDComm ativa (até 15 s);
  - `jti` ainda não usado; DID ainda não credenciado.
- 200: `{"cid": "c5a9ae329d3", "grupo": "informado", "conexao": "<connection_id>"}`
- Erros: `jwt`, `posse_did`, `jws`, `c_id`, `desafio`, `conexao`, `jti`, `did_repetido`, `fase`.

#### `POST /api/sessao/carteira`
Login iniciado pela carteira.
- Corpo: `{"jws": "<JWS sobre {desafio, aud, finalidade: login}>"}`
- 200: `{"codigo": "...", "url": "http://localhost:8100/entrar?c=..."}` (uso único, 120 s).
- Erros: `did_auth` 401, `desafio` 401, `conta` 404.

#### `GET /entrar?c=<código>`
Consome o link, grava o cookie `sn_sessao` e responde `303 → /`. Erro: `desafio` 401.

#### `POST /api/sessao/sair`
Apaga o cookie e responde `303 → /`.

### 7.3 Participante

#### `GET /api/eu` (cookie)
A tela da conta.
- 200: `{"cid", "grupo", "rotulo": "boa"|"ruim", "fase", "dia", "sessao_corrente", "cifrar", "reputacao": int|null, "historico"?: [{"ref", "antes", "depois", "detalhes"}]}`
- `reputacao` e `historico` só vão para o grupo informado ou depois do encerramento.

#### `POST /api/eu/cifrar` (cookie)
Opção pelos textos cifrados.
- Corpo: `{"cifrar": true}` → `{"cifrar": true}`.
- Erros: `fase` 409 (depois do início do encerramento).

#### `GET /api/programacao`
- 200: `{"fase", "dia", "agora", "sessoes": [{"id", "nome", "sala", "dia", "janela_aberta", "janela_fim", "apresentacoes": [{"id", "ordem", "titulo", "estado"}]}]}`. O nonce nunca aparece aqui.

#### `GET /api/apresentacoes/{pid}` (cookie opcional)
- 200: `{"id", "titulo", "sessao", "estado", "resumo", "itens": [{"id", "tipo", "texto", "pseudonimo", "votos", "top", "meu", "avaliei", "criado_em"}]}`. Com cookie, acrescenta `leu`, `janelas_lidas` (estadia atual) e `na_sessao`.
- Ordenação: Top N primeiro, depois votos.
- Os pseudônimos (`Anônimo-XXXX`) são HMAC(segredo, cid|pid): estáveis dentro do trabalho e não ligáveis entre trabalhos.
- Erros: `apresentacao` 404.

#### `POST /api/leituras` (cookie)
Registra a leitura do QR.
- Corpo: `{"nonce": "..."}` ou `{"codigo": "QYJJ3H"}`, mais `"confirmar_mudanca": false`.
- 200: `{"sessao", "janela", "repetida": bool, "alvos": [{"apresentacao", "papel", "janelas_lidas"}]}`
- Erros:
  - `fase` 409; `nonce` 400; `vencido` 400;
  - `sem_confirmacao` 409, com `{"de", "para"}`: repetir com `confirmar_mudanca: true`;
  - `deslocamento` 409.
- Toda recusa fica gravada em `recusa`.

#### `POST /api/apresentacoes/{pid}/itens` (cookie)
- Corpo: `{"tipo": "nota"|"pergunta", "texto": "1..500"}` → `{"id", "pseudonimo"}`
- Erros: `estado`, `sem_leitura`, `mudou_de_sala`, `limite`, `texto`, `fase`.

#### `POST /api/itens/{item_id}/avaliacoes` (cookie)
- Corpo: `{"sinal": "voto"|"sinalizar"}` → `{"ok": true}`
- Erros: `item` 404, `estado`, `sem_leitura`, `mudou_de_sala`, `proprio_item`, `voto_duplo`.

### 7.4 Coordenador e projetor

#### `GET /api/coord/{sid}` (token)
- 200: `{"sessao", "fase", "agora", "janela": {"id", "tipo", "fim", "leitores"}|null, "apresentacoes": [{"id", "ordem", "titulo", "estado", "itens", "presentes_ate_agora", "resumo"}]}`

#### `POST /api/coord/{sid}/troca` (token)
Abre a janela da troca.
- Corpo: `{"fecha": "S1T1"|null, "abre": "S1T2"|null}`. Pelo menos um dos dois; `abre` sozinho no primeiro trabalho, `fecha` sozinho no último.
- 200: `{"janela", "inicio", "fim", "nonces"}`. O trabalho `abre` passa a `aberta`. O `fecha` é encerrado pelo `tick` quando a janela termina.
- Erros: `janela_ativa`, `troca`, `fase`.

#### `POST /api/coord/{sid}/surpresa` (token)
Verificação surpresa (janela curta, papel `surpresa`) durante um trabalho `aberta`.
- Corpo: `{"apresentacao": "S1T1"}` → `{"janela", "fim"}`

#### `POST /api/coord/{sid}/perguntas` (token)
Passa o trabalho a `perguntas` e marca o Top N (votos ao vivo).
- Corpo: `{"apresentacao": "S1T1"}` → `{"top": [item...]}`
- Erros: `estado` 409.

#### `GET /api/projetor/{sid}` (token)
- 200: `{"sessao", "nome", "sala", "agora", "qr": {"janela", "nonce", "codigo", "troca_em", "fim", "alvos", "url", "svg"}|null, "apresentacao", "top"}`
- Sem token válido, 403. Isso impede obter o nonce remotamente pela API.

### 7.5 Organizador (org)

| Endpoint | Corpo | Resposta | Observações |
|---|---|---|---|
| `POST /api/org/convites` | `{"quantidade": 1..1000}` | `{"codigos": [...]}` | códigos de 8 caracteres, exibidos uma vez |
| `POST /api/org/sessoes` | `{"id", "nome", "sala", "dia", "bloco"?, "apresentacoes": [títulos]}` | `{"sessao", "token_coordenador", "token_projetor", "link_coordenador", "link_projetor"}` | trabalhos `"{id}T{n}"`; tokens só como hash no banco |
| `POST /api/org/fase` | `{"fase": "andamento"}` | `{"fase"}` | só a partir de `inscricao` |
| `POST /api/org/virar-dia` | — | `{"dia", "contas"}` | decaimento em todas as contas |
| `POST /api/org/encerrar-evento` | — | 202 `{"iniciado": true}` | segundo plano; ver §5.5 |
| `GET /api/org/encerramento` | — | `{"fase", "etapa", "total", "raiz", "emitidas_reputacao", "emitidas_cifradas", "sem_conexao", "erros", "falha"?}` | progresso |
| `POST /api/org/reemitir` | — | `{"emitidas_reputacao", "emitidas_cifradas", "sem_conexao", "erros"}` | idempotente; fase `encerrado` |
| `GET /api/org/painel` | — | contas, grupos, conexões, convites, leituras (por código), recusas por motivo, mudanças, itens, avaliações, apresentações, média de Γ, emissões | indicadores |
| `GET /api/org/metricas` | — | `{"parametros", "contas", "historico", "leituras", "recusas", "apresentacoes"}` | exportação pseudonimizada para o experimento |

### 7.6 Carteira → evento

#### `POST /api/carteira/abertura` (DID-auth, finalidade `abertura`)
Entrega a abertura do compromisso.
- Corpo: `{"jws": "..."}`
- 200: `{"evento_id", "g", "s", "indice", "irmaos": [10], "bits": [10], "raiz", "publicacao": {"tx", "bloco", "gas"}, "contrato": {"rpc", "contrato", "emissor"}, "textos_cifrados": [{"hash_ct", "ct"}], "federacao"}`
- Erros: `fase` 409 (antes do encerramento), `did_auth`, `desafio`, `conta`, `abertura` 404.

### 7.7 Público

- `GET /api/evento` → `{"evento_id", "nome", "fase", "dia", "aries": {"did", "schema_rep", "schema_ct", "creddef_rep", "creddef_ct", "onchain"}, "raiz": {"raiz", "folhas", "regra", "publicacao"}|null, "contrato", "federacao", "parametros", "regra_hash"}`
- `GET /saude` → `{"ok": true}`

### 7.8 Papéis consumidores

#### `POST /api/verificador/anoncreds`
Pedido de prova de reputação.
- Corpo: `{"minimo": 0..1000, "maximo": 0..1000|null}`
- 200: `{"pedido_id", "convite_url", "etapas": 1|2, "pedidos": [...]}`
- Etapa 1: revela `evento`; predicados `reputacao ≥ minimo` e `valida_ate ≥ hoje`.
- Etapa 2 (se `maximo`): `reputacao ≤ maximo` (ver D6).
- Todas as restrições usam `cred_def_id` = `ReputacaoEvento`.

#### `GET /api/verificador/anoncreds/{pedido_id}`
- 200: `{"pedido_id", "tipo", "parametros", "estado": "aguardando-conexao"|"etapa k/n: ..."|"done"|"abandoned", "verificado": bool|null, "revelado": {...}}`

#### `POST /api/verificador/groth16/desafio`
- Corpo: `{"tau": 0..1000|null}` (padrão τ da regra).
- 200: `{"desafio": "<campo BN254>", "tau", "evento_id", "rpc", "contrato", "emissor"}`

#### `POST /api/verificador/groth16`
- Corpo: `{"desafio", "prova": {"a": [2], "b": [[2],[2]], "c": [2]}}`
- 200: `{"tau", "aceito": true, "tx", "bloco", "gas"}` ou `{"aceito": false, "motivo"}`
- Erros: `desafio` 401 (desconhecido ou já usado).

#### `POST /api/federado/pedido`
Pede `ReputacaoCifrada`: revela o grupo `hash_ct`, `evento`, `federacao`, com predicado `valida_ate ≥ hoje`.
- 200: `{"pedido_id", "convite_url"}`

#### `POST /api/federado/importar`
- Corpo: `{"pedido_id", "ct": "<base64>", "pseudonimo"?: "..."}`
- Checagens: apresentação `done` e verificada; `federacao` igual à configurada; `sha256(ct) = hash_ct`; `hash_ct` e `pedido_id` não usados; pseudônimo livre.
- 200: `{"pseudonimo", "hash_ct", "evento_origem"}`
- Erros: `apresentacao` 409, `federacao` 403, `ct` 400, `hash` 403, `repetido` 409, `pseudonimo` 409.

#### `GET /api/federado`
- 200: `{"participantes": [{"pseudonimo", "hash_ct": "<16 hex>"}], "min_votantes"}`

#### `POST /api/federado/placar`
- Corpo: `{"pseudonimos": [...]}`
- 200: `{"votantes", "soma_ponderada", "hash_agregado"}`. A soma é homomórfica (`/somar`) e a decifração usa todos os membros.
- Erros: `minimo` 409, `pseudonimo` 404.

### 7.9 Webhooks

#### `POST /webhooks/{segredo}/topic/{topico}/`
Configurado em `--webhook-url http://localhost:8100/webhooks/<SN_SEGREDO_WEBHOOK>`.
- `issue_credential_v2_0`: atualiza `emissao.estado`.
- `present_proof_v2_0`: atualiza `pedido_verificacao` (estado, verificado, revelados).
- `connections`: só registra no log.
- Segredo errado: 403.

### 7.10 Páginas

| Rota | Página |
|---|---|
| `/` | portal do participante (reputação, leitura por código, programação, feed, publicar, votar) |
| `/l/{nonce}` | aberta pela câmera ao ler o QR; registra a leitura e pede confirmação de mudança de sala |
| `/inscricao` | código de convite + DID → JWT |
| `/projetor/{sid}?token=` | QR em tela cheia com borda animada, código curto, contagem; Top N fora das janelas |
| `/coordenador/{sid}?token=` | abrir, projetar perguntas, troca, surpresa, encerrar; leitores da janela |
| `/organizador` | chave, convites, sessões, fases, encerramento, painel, métricas |
| `/verificador` | consumidores: pedido AnonCreds, dados do contrato, evento federado e placar |

## 8. API da carteira em nuvem

Base: `http://localhost:8200`. A autenticação é o cookie `sn_carteira` (HMAC, 12 h). Os erros têm o formato `{"erro": "<mensagem>"}`, e falhas do ACA-Py viram 502.

| Endpoint | Auth | Corpo | Resposta | Descrição |
|---|---|---|---|---|
| `POST /api/titulares` | — | `{"apelido": "[a-z0-9._-]{3,32}", "senha": "8+"}` | `{"apelido", "did"}` + cookie | cria subcarteira (`askar-anoncreds`), `did:key` Ed25519 e `sid`; C_id = Poseidon(sid) |
| `POST /api/sessao` | — | idem | `{"apelido"}` + cookie | entra (scrypt) |
| `POST /api/sessao/sair` | cookie | — | `{"ok": true}` | sai |
| `GET /api/eu` | cookie | — | `{"apelido", "did", "c_id", "eventos", "credenciais", "pendencias", "diario"}` | resumo; credenciais lidas do agente (`usada` marca textos cifrados apresentados) |
| `POST /api/eventos/credenciar` | cookie | `{"portal_url", "jwt"}` | `{"evento_id", "cid", "grupo", "conexao"}` | fluxo §5.1 |
| `POST /api/eventos/{evento_id}/portal` | cookie | — | `{"url"}` | link de login de uso único (§5.2) |
| `POST /api/eventos/{evento_id}/abertura` | cookie | — | `{"evento_id", "raiz", "textos_cifrados", "contrato"}` | busca e guarda (cifrada) a abertura |
| `POST /api/convites` | cookie | `{"url": "...?oob=..."}` | `{"conexao", "pendencias"}` | recebe convite OOB (verificador ou evento federado) |
| `GET /api/pendencias` | cookie | — | `[{"pres_ex_id", "nome", "revela", "predicados", "conexao"}]` | pedidos em `request-received` |
| `POST /api/pendencias/{pres_ex_id}/aceitar` | cookie | — | `{"enviada", "credencial", "hash_ct"}` | escolhe uma credencial que cubra todos os referentes (sem textos cifrados já usados) e envia a apresentação `anoncreds`; 409 se o predicado for falso |
| `POST /api/pendencias/{pres_ex_id}/recusar` | cookie | — | `{"recusado": true}` | envia problem-report |
| `POST /api/provas/groth16` | cookie | `{"evento_id", "verificador_url", "tau"}` | `{"prova_ms", "aceito", "tx", "gas"}` | §5.6; 409 se Γ < τ (o circuito não admite a prova) |
| `POST /api/federado/importar` | cookie | `{"evento_id", "federado_url"}` | `{"pseudonimo", "hash_ct", "evento_origem"}` | pedido → convite → aprovação → entrega do `ct` correspondente |
| `POST /api/exportar` | cookie | `{"senha"}` | `{"pacote"}` | scrypt(senha) + AES-GCM sobre `{did, sid, c_id, eventos: [{evento_id, portal_url, cid, material}]}` |
| `POST /api/pacote/conferir` | — | `{"pacote", "senha"}` | `{"did", "c_id", "eventos"}` | abre um pacote |
| `GET /saude` | — | — | `{"ok": true}` | |
| `GET /` | — | — | página | carteira |

O pacote não contém as credenciais AnonCreds assinadas nem o link secret, que ficam no agente e não saem pela API administrativa. A portabilidade das credenciais é por reemissão (passo futuro, ver roadmap).

## 9. API do serviço FHE

Base: `http://localhost:8300`. Os textos cifrados trafegam em base64, e `hash_ct = sha256(bytes serializados)`.

| Endpoint | Corpo | Resposta |
|---|---|---|
| `GET /saude` | — | `{"ok", "backend": "openfhe"|"emulado"}` |
| `GET /federacao` | — | `{"federacao", "membros", "limiar", "backend", "esquema", "N", "t", "seguranca", "chave_publica_sha256"}` |
| `POST /cifrar` | `{"valor": 0..65536}` | `{"ct", "hash_ct", "bytes", "ms"}` |
| `POST /somar` | `{"cts": [...]}` | `{"ct", "hash_ct", "parcelas", "ms"}` |
| `POST /decifrar` | `{"ct", "membros": [0, 1, 2]}` | `{"valor", "ms"}`; 403 se faltar algum membro (n-de-n) |

Parâmetros: BFV-RNS, t = 65537, profundidade 0, `HEStd_128_classic`, N = 4096 (escolhido pelo OpenFHE). A geração da chave é encadeada (`KeyGen` → `MultipartyKeyGen` ×2). A decifração usa `MultipartyDecryptLead` (membro 0) e `MultipartyDecryptMain` (demais), seguidos de `MultipartyDecryptFusion`. As chaves ficam no volume `/dados`.

As rotas são `async` e o container usa `OMP_NUM_THREADS=1`, porque o OpenFHE chamado de threads do pool do FastAPI trava (deadlock do OpenMP).

O backend `emulado` (máscara PRF aditiva mod t) existe só para os testes sem Docker e **não é criptografia homomórfica**.

## 10. Contrato ReputacaoGlobal

`contracts/src/ReputacaoGlobal.sol` (Solidity 0.8.24, otimizador 200, EVM cancun). O construtor recebe o verificador Groth16 gerado (`Groth16Verifier.sol`), e a governança é quem implanta.

| Função | Quem | Efeito |
|---|---|---|
| `registrarEmissor(address, string did)` | governança | autoriza emissor (`EmissorRegistrado`) |
| `revogarEmissor(address)` | governança | desativa emissor; predicados e cred defs dele deixam de valer |
| `transferirGovernanca(address)` | governança | |
| `registrarCredDef(bytes32 evento, bytes32 tipo, string credDefId)` | emissor ativo | o primeiro emissor a tocar o evento vira seu dono (`CredDefRegistrada`) |
| `publicarRaiz(bytes32 evento, uint256 raiz, uint32 folhas, bytes32 regra)` | emissor dono | uma única vez por evento; `0 < raiz < r` (`RaizPublicada`) |
| `credDef(evento, tipo) view` | qualquer | id da cred def |
| `credDefValida(evento, tipo, credDefId) view` | qualquer | id confere e dono ativo |
| `verificarPredicado(evento, tau, desafio, a, b, c) view` | qualquer | `verifyProof(a, b, c, [raiz, tau, desafio])` com a raiz publicada |
| `consumirPredicado(...)` | qualquer verificador | igual, e marca `keccak(msg.sender, evento, desafio)` como usado (`PredicadoAceito`) |

- Erros: `SomenteGovernanca`, `EmissorNaoAutorizado`, `EventoDeOutroEmissor`, `RaizJaPublicada`, `RaizInvalida`, `EventoSemRaiz`, `DesafioJaUsado`, `ProvaInvalida`.
- `evento = keccak256(evento_id)`, `tipo = bytes32("ReputacaoEvento" | "ReputacaoCifrada")` e `regra = sha256` dos parâmetros.

Implantação: `shadownotes-implantar` usa a conta Anvil #0 como governança e autoriza a #1 como emissor. A #2 é a do verificador de outro evento.

## 11. Circuito de predicado

`circuits/predicado.circom`, `Predicado(10)`:
- públicos: `raiz`, `tau`, `desafio`;
- privados: `g`, `s`, `sid`, `irmaos[10]`, `bits[10]`.

Restrições impostas pelo circuito:
1. `Num2Bits(10)` em `g` e `tau`, mais `GreaterEqThan(10)`: Γ ≥ τ, com 0 ≤ Γ, τ < 1024;
2. `C_id = Poseidon(sid)` e `folha = Poseidon(g, s, C_id)`;
3. caminho de Merkle com `Poseidon(2)` por nível; `bits[i]` booleano (1 = nó corrente à direita); a raiz calculada é igual à `raiz` pública;
4. `desafio²` mantém o desafio no sistema (amarração ao verificador).

Tamanho: 2.972 restrições não lineares e 3.286 lineares (6.258 no total). Isso cabe no ptau 2^13 local e nos 2^14 do zkPaaS.

Build:
- local: `make circuito` (circom + setup de desenvolvimento + `Groth16Verifier.sol`);
- zkPaaS: `scripts/zkpaas_deploy.py --url <instância>` (cria a conta só com apelido e senha, publica, baixa wasm/zkey/vkey e exporta o verificador; depois `make implantar`).

## 12. Helper ZK

`node zk/zk.js serve` recebe um pedido JSON por linha em stdin e responde na mesma ordem em stdout. A variável `ZK_BUILD_DIR` aponta para os artefatos.

| Operação | Argumentos | Valor |
|---|---|---|
| `poseidon` | `{"entradas": ["1", "2"]}` | decimal |
| `merkle` | `{"folhas": [...], "profundidade": 10}` | `{"raiz", "caminhos": [{"irmaos", "bits"}]}` (folhas vazias = 0) |
| `provar` | `{"circuito": "predicado", "entrada": {...}}` | `{"a", "b" (G2 com coordenadas trocadas para o EVM), "c", "sinais_publicos", "bruta", "ms"}` |
| `verificar` | `{"bruta", "sinais_publicos"}` | bool |

O cliente Python (`comum/zkcli.py`) mantém um processo por serviço e serializa as chamadas com um lock.

## 13. Integração com o ACA-Py

### 13.1 Agentes

**Evento:**
- carteira `askar-anoncreds`, `--seed` (DID público registrado por `scripts/registrar_did.sh`);
- flags `--auto-accept-invites --auto-accept-requests --auto-respond-credential-request --auto-verify-presentation --auto-ping-connection --preserve-exchange-records`;
- webhook para o servidor do evento.

**Carteiras:**
- `--multitenant --multitenant-admin --jwt-secret`, carteira base e subcarteiras `askar-anoncreds`;
- flags `--auto-accept-invites --auto-accept-requests --auto-respond-credential-offer --auto-store-credential`;
- os pedidos de prova **não** são respondidos automaticamente: exigem a aprovação do titular.

Os dois agentes usam a rede do host (endpoints `http://localhost:8130` e `:8230`) e o genesis `http://localhost:9010/genesis`.

### 13.2 Endpoints administrativos usados

| Uso | Endpoint |
|---|---|
| prontidão, DID público | `GET /status/ready`, `GET /wallet/did/public` |
| schemas e cred defs | `GET/POST /anoncreds/schemas`, `/anoncreds/schema`, `GET /anoncreds/schema/{id}`, `GET /anoncreds/credential-definitions`, `POST /anoncreds/credential-definition` |
| convites e conexões | `POST /out-of-band/create-invitation`, `POST /out-of-band/receive-invitation`, `GET /connections?invitation_msg_id=` |
| emissão | `POST /issue-credential-2.0/send` (filtro `anoncreds`) |
| verificação | `POST /present-proof-2.0/send-request` (formato `anoncreds`), `GET /present-proof-2.0/records[/{id}]` |
| titular | `GET /credentials`, `GET /present-proof-2.0/records/{id}/credentials`, `POST .../send-presentation`, `POST .../problem-report` |
| DID-auth | `POST /wallet/did/create` (`did:key` Ed25519), `POST /wallet/jwt/sign` |
| multi-tenant | `POST /multitenancy/wallet`, `POST /multitenancy/wallet/{id}/token` |

### 13.3 Schemas

| Schema | Atributos | Cred def |
|---|---|---|
| `ReputacaoEvento` 1.0 | `reputacao`, `evento`, `valida_ate` (AAAAMMDD), `regra`, `raiz_ref` | tag `evento_id`, sem revogação |
| `ReputacaoCifrada` 1.0 | `hash_ct`, `evento`, `valida_ate`, `federacao` | idem |

## 14. Segurança e privacidade

### 14.1 Quem vê o quê

| Dado | Servidor do evento | Carteira (serviço) | Verificador AnonCreds | Contrato / outro evento | Evento federado |
|---|---|---|---|---|---|
| Identidade civil | não (só o DID) | não (apelido) | não | não | não |
| Γ durante o evento | sim (P1) | não | — | — | — |
| Γ final | sim | sim (abertura) | não (só o predicado) | não (só Γ ≥ τ) | não (só o agregado decifrado) |
| `sid` | não (só C_id) | sim (custodial) | não | não | não |
| Ligação entre usos | — | — | `evento` revelado | desafio por verificador | `hash_ct` de uso único |

### 14.2 Ameaças tratadas no código

- **JWT de inscrição:** roubado ou reaproveitado → `cnf.kid` + JWS do DID + `jti` de uso único.
- **Sybil:** um convite por pessoa e um DID por conta.
- **QR:**
  - QR de foto antiga → nonce com janela e tolerância de 5 s;
  - QR repassado → presença exige duas janelas na mesma estadia, mais confirmação de mudança e deslocamento mínimo;
  - nonce obtido pela API → o projetor exige token.
- **Votos:** voto de quem saiu no meio é descartado; voto duplo, voto no próprio item e voto depois de mudar de sala são recusados.
- **Sinalizações:** só valem com quórum de presentes e 2/3.
- **Prova Groth16:** reaproveitada → amarrada ao desafio, que o contrato consome por verificador. Γ < τ → o circuito não admite a prova.
- **Raiz:** imutável por evento e só do emissor dono; um emissor revogado invalida os predicados.
- **Textos cifrados:** hash conferido contra a credencial, uso único no evento federado e decifração só do agregado com mínimo de votantes.
- **Webhook:** segmento secreto na URL.

### 14.3 Limitações conhecidas

- **Carteira custodial:** o serviço da carteira pode agir pelo titular.
- **Consumidores no mesmo agente** que o evento (D10).
- **HTTP sem TLS no piloto local:** em rede, usar HTTPS, `Secure` nos cookies e trocar todos os segredos de desenvolvimento.
- **Nonce em tempo real:** quem não está em nenhuma sala e recebe o nonce em tempo real ainda ganha presença em **uma** sala. Eliminar isso exigiria prova de proximidade física.
- **FHE n-de-n:** um membro indisponível impede a decifração.

## 15. Configuração

Servidor do evento (prefixo `SN_`, também lido de `.env`):

| Variável | Padrão | Descrição |
|---|---|---|
| `SN_EVENTO_ID`, `SN_EVENTO_NOME` | `pgcomp-2026-piloto` | identificação |
| `SN_PORTAL_URL` | `http://localhost:8100` | base dos links (QR, entrar, coordenador) e porta |
| `SN_BANCO` | `sqlite:///dados/evento.db` | banco |
| `SN_SEGREDO_SESSAO`, `SN_SEGREDO_INSCRICAO`, `SN_CHAVE_ORGANIZADOR`, `SN_SEGREDO_WEBHOOK` | valores `dev-*` | **trocar fora do desenvolvimento** |
| `SN_INSCRICAO_ISS`, `SN_INSCRICAO_VALIDADE_S` | `inscricao.pgcomp`, 7 dias | JWT |
| `SN_ACAPY_ADMIN`, `SN_ACAPY_API_KEY` | `:8131`, `dev-acapy-evento` | agente do evento |
| `SN_RPC_URL`, `SN_IMPLANTACAO`, `SN_CHAVE_EMISSOR`, `SN_CHAVE_VERIFICADOR` | Anvil, `dados/implantacao.json`, contas #1/#2 | contrato (desligado se não houver implantação) |
| `SN_FHE_URL`, `SN_FEDERACAO`, `SN_N_CIFRADAS`, `SN_MIN_VOTANTES_FEDERADO` | `:8300`, `federacao-sbrc`, 2, 3 | FHE (`""` desliga) |
| `SN_DECAIMENTO` | `trabalho` | `trabalho` (λ = (π+c)/Γ̄0) ou `dia` (λ por `SN_P_DIA`) |
| `SN_P_DIA`, `SN_TAU` | 4, 300 | calibração de λ no modo `dia` e limiar |
| `SN_JANELA_S`, `SN_JANELA_SURPRESA_S`, `SN_ROT_MIN_S`, `SN_ROT_MAX_S`, `SN_DESLOC_MIN_S` | 120, 60, 30, 60, 90 | presença |
| `SN_TICK_S` | 2 | período do laço que fecha trabalhos |
| `SN_CREDDEF_TAG` | `evento_id` | tag das cred defs |
| `SN_VALIDA_ATE` | 20271231 | validade das credenciais |

Carteira (prefixo `SN_CARTEIRA_`): `URL` (porta), `BANCO`, `ACAPY_ADMIN` (`:8231`), `ACAPY_API_KEY`, `SEGREDO_MESTRE`.

FHE (container): `FHE_MEMBROS` (3), `FHE_FEDERACAO`, `FHE_BACKEND` (`openfhe`|`emulado`|`auto`), `FHE_DIR`.

## 16. Implantação e operação

Pré-requisitos: Docker com docker-compose 1.29+, Node 20, uv, Foundry, circom 2.1.6 e a imagem `bbyor-node:dev` (base do serviço FHE).

```bash
cd propostas/shadownotes/app
make deps            # uv sync + npm install (zk)
make circuito        # ou scripts/zkpaas_deploy.py
make contratos       # forge build + forge test
make fhe-imagem
make infra           # von-network própria, DID do evento, ACA-Py ×2, FHE
make implantar       # Anvil + contrato + emissor autorizado
make evento          # terminal 1 (para demonstração: SN_JANELA_S=12 SN_ROT_MIN_S=4 SN_ROT_MAX_S=6 SN_DESLOC_MIN_S=5)
make carteira        # terminal 2
make demo            # jornada completa (evento recém-criado)
```

- **Reiniciar o evento:** como a raiz é imutável por evento no contrato, um evento novo exige `make implantar` (contrato novo) ou outro `SN_EVENTO_ID`, além de apagar `dados/evento.db`.
- **Recomeçar do zero:** `make limpar` (remove volumes dos agentes, ledger, FHE, bancos e implantação).
- **docker-compose 1.29 com Docker Engine recente:** recriar um container falha com `KeyError: 'ContainerConfig'`. O contorno é remover o container (`docker rm -f sn-...`) e subir de novo.

## 17. Testes e medições

| Suíte | Comando | Conteúdo |
|---|---|---|
| Unitários e jornada sem infraestrutura | `make test` (6 testes) | regra e calibração; jornada completa com ACA-Py e contrato falsos, helper ZK real (prova Groth16 de verdade) e FHE emulado; 20+ ataques (convite reutilizado, JWT roubado/reaproveitado, QR vencido, QR de outra sala, deslocamento, voto sem leitura, voto duplo, próprio item, mudou de sala, saída no meio, duas leituras na mesma janela, prova com outro desafio, Γ < τ, texto cifrado repetido ou trocado, placar abaixo do mínimo); cifra da carteira e DID-auth |
| Contratos | `make contratos` (10 testes Foundry) | governança, imutabilidade da raiz, dono do evento, cred defs, revogação, consumo do desafio, prova inválida |
| Integração | `make test-integracao` | `scripts/demo.py` contra a infraestrutura real |

Medições do piloto local (5 participantes; 13th Gen Intel(R) Core(TM) i7-1355U):

| Medida | Valor |
|---|---|
| Credenciamento + login (subcarteira, DIDComm, JWS, JWT) | 1,4 s por pessoa |
| Encerramento (5 folhas, raiz on-chain, 11 emissões) | 2,1 s |
| `publicarRaiz` | 119.161 gas |
| Prova Groth16 (Node, servidor) | 0,58–0,75 s |
| `consumirPredicado` | ~264.000 gas |
| Circuito | 2.972 não lineares / 6.258 totais |
| zkPaaS (compilação / setup / prova) | 1,6 s / 4,1 s / 0,35 s |
| FHE: tamanho do ct / cifrar / somar 2 / decifrar (3 membros) | 66.245 bytes / 2,3 ms / 3,1 ms / 10 ms |
| Pacote exportado (2 textos cifrados) | ~238 KB |

## 18. Limitações e próximos passos

1. Medir a prova Groth16 no celular (snarkjs no navegador com os artefatos do zkPaaS), que é o caminho para tirar o `sid` do serviço da carteira.
2. Carteira móvel (Bifold) e reemissão em vez de migração (roadmap).
3. Limiar t-de-n real: OpenFHE `ShareKeys`/`RecoverSharedKey` em C++ ou binding próprio.
4. Consumidores em agentes separados, para medir a privacidade frente ao evento.
5. Faixa num único pedido quando o ACA-Py corrigir `_check_proof_vs_proposal` (D6).
6. TLS, segredos fora do repositório e Postgres para o SBRC; RBB quando houver permissão.
7. Submissão ao CEP antes do piloto com pessoas.
