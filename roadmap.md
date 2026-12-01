# Roadmap do ShadowNotes

## Infraestrutura por etapa

| Componente | Piloto (prova de conceito local) | SBRC (se a RBB liberar) |
|---|---|---|
| DIDs, schemas e credential definitions | von-network (Hyperledger Indy local) | RBB, com método AnonCreds sobre Besu, ou mantido em Indy |
| Contrato global de reputação (raízes de Merkle, emissores autorizados, verificador Groth16) | Rede EVM local: Hardhat, Anvil ou uma emulação de rede Besu | RBB (Besu permissionada) |
| Agentes | ACA-Py do evento (emissor e verificador); participantes com carteiras em nuvem no ACA-Py multi-tenant | Idem, com Bifold como passo futuro |
| Circuito de predicado | zkPaaS local, depois o de produção (`anonimizae-zkp.vercel.app`) | zkPaaS de produção |
| FHE da federação | OpenFHE com chave conjunta emulada por poucos nós locais | Membros reais da federação |

No piloto tudo é local e simples, só para testar o conceito. Subir contratos na RBB exige permissão, que ainda precisa ser solicitada. A RBB só entra no cenário do SBRC se essa permissão for concedida.

## Arquitetura da aplicação (piloto: a opção mais simples)

O piloto é um **portal web do evento** com uma **carteira que se conecta a ele**. Não haverá Bifold personalizado.

```
 Participante                                Infraestrutura do evento
┌────────────────────────┐   HTTPS   ┌──────────────────────────────────────┐
│ Portal web (PWA)       │◄─────────►│ Backend do evento (regra, Γ, sessões) │
│ feed, perguntas, votos,│           │  ├─ controlador do ACA-Py (webhooks)  │
│ leitura do QR          │           │  └─ banco (Postgres/SQLite)           │
└────────────────────────┘           └───────────┬──────────────────────────┘
┌────────────────────────┐  DIDComm  ┌───────────▼───────────┐  ┌──────────────┐
│ Carteira em nuvem      │◄─────────►│ ACA-Py do evento      │──│ von-network  │
│ (ACA-Py multi-tenant)  │           │ (emissor/verificador) │  │ + tails srv  │
└────────────────────────┘           └───────────────────────┘  └──────────────┘
                                     Telas web: projetor (QR rotativo) e painel
                                     do coordenador. Contrato de reputação
                                     (Hardhat/Anvil), zkPaaS (circuito de
                                     predicado), serviço OpenFHE.
```

### Componentes
1. **Portal web** (por exemplo Next.js): tela do participante, painel do coordenador e tela do projetor com o QR rotativo.
2. **Backend do evento** (por exemplo FastAPI): regra de reputação em texto plano, sessões e controlador do ACA-Py. A regra e os cenários do simulador viram testes do backend.
3. **ACA-Py do evento**, von-network e servidor de tails, partindo da configuração do bbyor.
4. **Carteiras dos participantes:** subcarteiras no ACA-Py multi-tenant, gerenciadas pelo backend. São custodiais, mas rodam todas no ambiente local.
5. **Contrato de reputação** no Hardhat ou Anvil, reaproveitando o verificador Groth16 do bbyor, e **circuito de predicado** no zkPaaS.
6. **Serviço OpenFHE** para os textos cifrados opcionais, com o `FheScheme` do bbyor e parâmetros menores.

### Onde a carteira entra
A carteira só é usada em três momentos. No resto do evento, a sessão web basta.
1. **Credenciamento:** a carteira abre uma conexão DIDComm com o ACA-Py do evento a partir do convite. O backend associa o JWT de inscrição a essa conexão.
2. **Login no portal:** o portal dispara um pedido de prova para a carteira. Quando a prova é aceita, o ACA-Py avisa o backend por webhook, e o backend autentica a sessão web.
3. **Encerramento:** o ACA-Py emite a credencial `ReputacaoEvento` para a conexão.

A prova Groth16 e os textos cifrados ficam no portal durante o piloto, como no simulador.

## Presença (regra do piloto)

### Janelas de verificação
- Cada trabalho tem **no mínimo duas janelas de verificação próprias**:
  - **abertura**, na troca de apresentador antes do trabalho;
  - **encerramento**, quando o coordenador fecha as perguntas.

  Uma verificação surpresa no meio da palestra, em telas laterais, é opcional.
- **Uma leitura por troca.** O encerramento de *p* e a abertura de *p + 1* acontecem na mesma troca. A tela mostra um único QR, e uma leitura conta para os dois trabalhos. Assim, cada trabalho tem as suas duas leituras, e o participante lê o QR uma vez por troca.
- **Tempo de vida do QR.** Dentro de cada janela (por exemplo, de 2 minutos), o nonce do QR muda em intervalos aleatórios de 30 a 60 s. Uma leitura só vale com o nonce vigente, com tolerância de poucos segundos.

### Quando a pessoa conta como presente no trabalho *p*
São necessárias três condições:
- pelo menos **duas leituras válidas**, de nonces distintos e de **janelas distintas** de *p*. Duas leituras na mesma janela não contam;
- nenhuma mudança de sala entre essas leituras;
- uma leitura aceita torna a pessoa apta a votar em *p*, mas **só contam as avaliações de quem ficou presente**. O voto de quem leu a abertura e saiu no meio é descartado no encerramento, e β_p é o número de presentes.

### Sessão corrente única
- Cada conta está em **no máximo uma sessão por vez**.
- Enquanto a sessão atual tem trabalho em andamento, a primeira leitura válida do QR de outra sala é tratada como mudança de sala, com confirmação no portal. Ela encerra a presença na sala anterior. Depois que a sessão termina, entrar na seguinte não exige confirmação.
- Depois da mudança, leituras, anotações, perguntas e votos da sala anterior são recusados. Para voltar, é preciso entrar de novo, o que encerra a sala atual.
- **Deslocamento mínimo:** uma leitura numa sala menos de Δ_mín (de 1 a 2 minutos, conforme a planta) depois da última leitura em outra sala é recusada.
- Com as leituras de abertura e de encerramento, um QR repassado por um amigo não dá presença em duas salas. Quem alterna entre salas perde a leitura de encerramento de uma delas.
- Mudanças de sala e tentativas recusadas ficam registradas para auditoria e para o experimento.

### Leitura sem fila
- O QR aparece em **tela cheia no projetor durante as trocas**, sem atrapalhar as palestras, e é duplicado em TVs laterais nas salas grandes.
- O QR tem conteúdo mínimo (nonce e identificador curto da sala), o que permite ler da cadeira.
- Um **código curto digitável** fica embaixo do QR.
- Quando uma janela abre, o painel do coordenador avisa o portal, que vibra e mostra o botão "Ler QR agora". O telão exibe borda animada e contagem regressiva.
- O portal guarda o nonce lido e o envia depois se a rede falhar, com tolerância de alguns minutos.
- **A combinar com a organização:**
  - posição das telas e tamanho do QR;
  - teste de leitura a partir da última fila;
  - coordenadores orientados a abrir a verificação;
  - alternativa para quem não tem smartphone.

### Limitação
Quem não está em nenhuma sala e recebe o nonce em tempo real ainda consegue presença em **uma** sala. A janela curta e a verificação surpresa reduzem esse risco. Eliminá-lo exigiria prova de proximidade física (BLE, UWB, NFC), que o navegador não oferece de forma confiável.

## Credenciamento

- O sistema de inscrição emite um **JWT de uso único atrelado ao agente ACA-Py** do participante.
- Claims previstas:
  - `iss`: o sistema de inscrição;
  - `aud`: o evento;
  - `jti`: identificador de uso único;
  - `iat` e `exp`: emissão e validade;
  - `cnf.kid`: o DID do agente.

  O JWT não carrega nome nem e-mail.
- No cadastro, o agente apresenta o JWT e assina um desafio do servidor com a chave do seu DID, provando que o token é dele.
- O servidor confere:
  - a assinatura do JWT;
  - a validade e o evento;
  - que `cnf.kid` coincide com o DID do agente;
  - a assinatura do desafio;
  - que o `jti` ainda não foi usado.

  Um token reaproveitado ou roubado é recusado.

## Credencial final

- **Formato:** AnonCreds, que oferece provas de intervalo nativas. Os predicados ≥, ≤, > e < valem sobre inteiros, e dois predicados no mesmo atributo dão um intervalo fechado. SD-JWT, mdoc e BBS (`bbs-2023`) só fazem divulgação seletiva.
- **Exportação:** um pacote cifrado com a senha do titular, contendo:
  - o link secret e o `sid`;
  - as credenciais;
  - a abertura (Γ, s, caminho de Merkle);
  - os textos cifrados de uso único.

  Para carteiras de terceiros, avaliar a representação AnonCreds no modelo W3C VC (versões recentes do `anoncreds-rs` e do ACA-Py; confirmar as versões).

## Estado da implementação (piloto)

Implementado em `app/` e documentado em `app/docs/SDD.md`. Desvios em relação a este roadmap, justificados no SDD (seção 3):
- login no portal por DID-auth iniciado pela carteira, e não por pedido de prova (antes do encerramento não há credencial);
- von-network própria com IP fixo (a existente perdeu o consenso quando o IP do host mudou);
- carteiras `askar-anoncreds`; faixa mín ≤ Γ ≤ máx em dois pedidos (limitação do ACA-Py 1.2);
- FHE n-de-n com 3 membros e N = 4096 (~65 KB por texto cifrado), pois o binding Python do OpenFHE não expõe o limiar t-de-n;
- sem servidor de tails (credenciais sem revogação no piloto).

Os passos 2 a 7 abaixo estão feitos no ambiente local; seguem pendentes o CEP, o piloto com pessoas e a RBB.

## Próximos passos

1. Submeter o projeto ao CEP (tramitação longa, em paralelo com o resto).
2. Levantar o zkPaaS localmente e verificar o acesso aos endpoints (JWT no `.env` do projeto), identificando as mudanças necessárias, como artefatos públicos por circuito.
3. Escrever o circuito de predicado em Circom, compilar no zkPaaS e medir restrições e tempo de prova no celular.
4. Escrever o contrato de reputação em Solidity e testá-lo na rede EVM local.
5. Subir a von-network, o ACA-Py do emissor e os agentes dos participantes; publicar schemas e credential definitions; emitir e verificar credenciais.
6. Implementar o servidor do evento e o PWA: inscrição com JWT, QR rotativo, anotações, perguntas, votos, regra de reputação e painel do coordenador.
7. Implementar a cifração opcional no encerramento e a importação por um evento federado, com OpenFHE.
8. Conduzir o piloto no PGCOMP: custos, calibração dos parâmetros, usabilidade e dados descritivos.
9. Pedir acesso à RBB e preparar a versão do SBRC.

## Passos futuros (fora do piloto)

- **Carteira no celular.** Trocar a carteira em nuvem pelo Bifold oficial. O portal não muda, porque continua falando com o ACA-Py do evento. Será preciso:
  - um build do Bifold com a genesis da von-network;
  - acesso de rede do celular ao ledger e ao ACA-Py (rede local ou túnel).
- **Trocar de carteira por reemissão, não por migração.** Não há caminho suportado para importar uma carteira do ACA-Py no Bifold ou no Credo, e o link secret é o ponto frágil. A carteira nova apresenta a credencial antiga; o emissor reemite e revoga a anterior, o que exige um registro de revogação.
- **Credencial autossuficiente:**
  - atributos ocultos `sal` e `indice_folha` na credencial;
  - lista de folhas do evento publicada, com o hash ancorado pela raiz;
  - textos cifrados publicados por hash.

  Assim o titular só precisa guardar a credencial.
- **App próprio sobre Credo** (por exemplo, um fork do Bifold com módulo de snarkjs), se for preciso gerar a prova Groth16 no próprio celular.
