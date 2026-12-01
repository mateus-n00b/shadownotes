# Experimentos com personas (modo rápido)

Simulação baseada em agentes do ShadowNotes no **SBRC 2026**, com a programação oficial da trilha principal e **200 participantes**. As personas são estratégias com parâmetros aleatórios, sem LLM. A simulação roda sobre o **código real do servidor do evento**.

```bash
uv run python -m experimentos.programa                          # resumo da programação
uv run python -m experimentos.rodar --cenarios trabalho,dia12,dia10 --sementes 30 --procs 6
uv run python -m experimentos.rodar --cenarios trabalho --sementes 30 --set conluio=10 --rotulo conluio10
```

Os resultados ficam em `resultados/<rótulo>/`: `por_semente.csv` (todas as métricas por repetição), `resumo.json` e `resumo.md` (média ± IC95).

## Protocolo (ODD resumido)

### Propósito

Avaliar propriedades **do mecanismo** (regra de reputação, presença por janelas, sinalização) sob comportamentos assumidos. Os resultados **não** descrevem como pessoas reais se comportam; isso é papel do piloto PGCOMP, cujos dados devem recalibrar as personas.

### Entidades e escalas

- **Programação:** `dados/sbrc2026_trilha_principal.txt`, cópia de `referencias/st1.txt`. São 8 blocos, 22 sessões (até 3 em paralelo), 110 trabalhos e 41 unidades de decaimento. Os horários são os oficiais (25 a 28/05), e cada trabalho dura (duração do bloco)/(trabalhos da sessão).
- **Janelas:** n + 1 por sessão (uma por troca), com 120 s de duração e nonces de 30–60 s. As perguntas são projetadas 60 s antes de cada troca.
- **Agentes:** 200 participantes mais 2 sentinelas de referência, fora das métricas de população.

### Personas e parâmetros

Os valores estão em `personas.py`. Cada indivíduo sorteia os seus de uma Beta com média igual à da persona (κ = 20). As proporções são sorteadas por multinomial a cada repetição; o conluio é um número fixo de agentes, porque é um fator controlado.

| Persona | Prop. | Fora do bloco | Sai no meio | Lê o QR | Nota / pergunta por trabalho | Avalia item | Qualidade (Beta) |
|---|---|---|---|---|---|---|---|
| assíduo | 25% | 0,15 | 0,05 | 0,95 | 0,15 / 0,12 | 0,50 | (6, 2) |
| passivo | 30% | 0,30 | 0,15 | 0,85 | 0,02 / 0,02 | 0,10 | (4, 3) |
| curador | 15% | 0,25 | 0,08 | 0,92 | 0 / 0 | 0,80 | — |
| rotativo | 10% | 0,20 | 0,10 (+0,60 troca de sala) | 0,90 | 0,08 / 0,10 | 0,40 | (5, 3) |
| sai no meio | 10% | 0,30 | 0,60 | 0,85 | 0,05 / 0,05 | 0,30 | (4, 3) |
| troll | 5% | 0,30 | 0,20 | 0,80 | 0,35 / 0,25 | sinaliza bons (0,3), vota ao acaso (0,2) | (1, 6) |
| conluio | 6 agentes | segue o alvo | 0,05 | 0,95 | 0,20 / 0,15 | vota no grupo, sinaliza o alvo | (3, 3) |
| caçador | 2% | sempre fora | — | 0,95 (nonce repassado) | — | — | — |
| sentinela | 2 (ref.) | nunca | nunca | 1 | — | 1 item por trabalho | — |

### Processos (por bloco)

1. **Escolha de sala:** softmax da afinidade pelo tema da sessão, com afinidade ~ Dirichlet(0,5) sobre os 16 temas, ou "fora" com a probabilidade da persona. Na plenária (Best Papers), essa probabilidade é multiplicada por 0,6. O conluio segue a sala do alvo, um assíduo sorteado.
2. **Itinerário:**
   - lê cada janela com probabilidade `ler`, num instante uniforme dentro dela;
   - quem sai no meio lê até a abertura do trabalho j e vai embora durante ele;
   - o rotativo lê o encerramento de j no começo da janela e a janela da outra sala no fim dela, confirmando a mudança. Pode ser recusado pelo deslocamento mínimo.
3. **Participação em cada trabalho assistido:** notas e perguntas nos primeiros 60% do trabalho; avaliações nos 40% finais, sobre os itens já visíveis. Um honesto avalia com probabilidade `aval`: vota com probabilidade igual à qualidade, ou sinaliza se a qualidade for menor que 0,3 (com probabilidade `sinal`).
4. **Caçador:** fora das salas, recebe o nonce de uma sala em tempo real e tenta, sem e com confirmação, também a de outra sala.
5. **Servidor (código real):** `abrir_troca`, `registrar_leitura`, `publicar`, `avaliar`, `projetar_perguntas`, `tick` → `encerrar_apresentacao`, e `virar_dia` às 07:00.

### Aleatoriedade e reprodutibilidade

Uma semente por repetição sorteia a população, as afinidades, os parâmetros individuais e todos os instantes. A aleatoriedade interna do servidor (nonces, ids) não altera os resultados, porque os agentes leem o nonce vigente no instante da leitura. `tests/test_experimentos.py` confere que a mesma semente reproduz os mesmos números.

### Métricas

- Γ final e fração com rótulo "boa" por persona; Γ ao fim de cada dia.
- AUC de Γ final (honestos acima de trolls; honestos acima de trolls + conluio).
- Trolls abaixo de τ e dia médio da queda; honestos abaixo de τ.
- Efeito do conluio: Γ do alvo e itens sinalizados.
- Presenças obtidas pelo caçador (a limitação conhecida, agora quantificada).
- Avaliações descartadas, itens, lotação e recusas por motivo.

### Fatores disponíveis (`--set campo=valor`)

`n`, `conluio`, `decaimento`, `p_dia`, `tau`, `quorum_min`, `delta`, `b_top`, `efeito_informado` (fator hipotético para o grupo informado), `beta_escolha`, `fator_fora_plenaria`.

### Ameaças à validade

- **Parâmetros:** são suposições declaradas, sem calibração com dados reais. A ordem de grandeza segue a desigualdade de participação típica de comunidades online (muitos passivos, poucos produtores).
- **Qualidade:** é latente e independente do tema; a votação não modela efeitos de manada nem de ordem de exibição.
- **Comportamento estático:** os agentes não reagem à própria reputação, então grupo informado e grupo cego se comportam igual, salvo pelo fator hipotético.
- **Escopo:** só a trilha principal. Workshops concorrentes entram apenas como a opção "fora".
