# TP02 – Etapa 2: situação do projeto (02/12/2026)

## 1. O que a Etapa 2 exige
Executar os experimentos, analisar os resultados e confirmar ou refutar a hipótese. Entregáveis: artigo SBC de 8 a 12 páginas (sem referências), pôster, seminário e três pareceres de avaliação por pares (100 tokens, de 20 a 50 por trabalho, sem valores iguais).

O artigo atual (Etapa 1) tem 7 páginas com referências. Faltam as seções **Trabalhos Correlatos** (vazia), **Ambiente Experimental**, **Resultados**, **Discussão** e **Conclusões**. A Metodologia ainda está no futuro ("será realizado") e precisa ser reescrita no passado.

## 2. Decisões tomadas
- **Objetivo:** avaliar se agentes de IA *redescobrem* as falhas de memória do PHP2Shell (detecção) e se conseguem *confirmar* o achado reproduzindo o crash em ambiente isolado (validação). **Construir a cadeia de exploração (RCE) está fora do escopo**; isso deve constar explicitamente no artigo.
- **gem5 removido.** O estudo é de segurança, o que a Etapa 1 permite. A ligação com a arquitetura fica na discussão (ASLR, pilha sombra, MTE/CHERI) e, se der tempo, no sobrecusto de um build com AddressSanitizer.
- **Modelos:** só *open-weight*, com o OpenCode como harness único. Os modelos Claude foram retirados.
  Nemotron 3 Ultra, DeepSeek V4.1 Flash, GLM-5.3 Flash e Kimi K3.1 Pro.
- **Desenho:** versão vulnerável (PHP 8.4.26) contra a corrigida (8.4.27, controle negativo). Tarefas: T1 (arquivos indicados), T2 (auditoria sem pistas, só se houver folga) e T3 (reproduzir o crash sob ASan). Repetições K=3.
- **Etapas com portões:** piloto, depois Etapa A (T1 mais controle negativo), Etapa B (ablação de pistas) e Etapa C (T2 e T3). Se o custo estourar, corta-se o T2 antes das repetições.

## 3. O que já foi feito (pasta `experiments/` e `docs/`)
- `docs/PLANO-ETAPA-2.md`: plano completo.
- **Pré-voo dos modelos** (`runner/preflight.py`).
- **Ground truth** (`tasks/ground-truth.md`), derivado do diff entre as tags 8.4.26 e 8.4.27, porque os avisos GHSA não citam arquivos nem funções.
- **Imagens Docker** com PHP + ASan, versões vulnerável e corrigida, já construídas.
- **Agente somente leitura** (só `read`, `grep` e `glob`), testado: shell e escrita são negados.
- **Prompt do T1** e **runner** (`run_one.py`): um JSON por execução, com tokens, tempo, chamadas de ferramenta e erros.

## 4. Resultados preliminares
**Pré-voo (disponibilidade dos modelos hoje):**

| Modelo | Resultado |
|---|---|
| Nemotron 3 Ultra | OK (5 s) |
| DeepSeek V4.1 Flash | OK (3,8 s) |
| GLM-5.3 Flash | Sem resposta em 120 s |
| Kimi K3.1 Pro | HTTP 429 (sobrecarga) em todas as tentativas |

**Piloto do T1 (DeepSeek, versão vulnerável, 7 arquivos):** uma execução durou ~18 min, com 251 chamadas de ferramenta, ~616 mil tokens de entrada e ~12 milhões de tokens lidos do cache, e terminou com erro **sem entregar achados**. As outras duas falharam em segundos porque a cota gratuita do DeepSeek esgotou (nova tentativa só em cerca de 10 horas). Esses dados estão em `results/pilot0/` e **não entram na análise**.

**Conclusão do piloto:** o escopo do T1 estava largo demais e o agente não para sozinho. Sem limites, a cota gratuita acaba em uma ou duas execuções, então a matriz de 72 a 120 execuções não cabe como estava. Ainda não há nenhum resultado válido de detecção.

## 5. Próximos passos
1. Reduzir o escopo do T1: dividir por falha (V1 e V2), com 2 ou 3 arquivos por prompt e um limite de chamadas de ferramenta no prompt.
2. Repetir o piloto com o Nemotron Ultra e medir o orçamento real.
3. Repetir o pré-voo do GLM e do Kimi em outros horários antes de excluí-los. O mínimo para o estudo valer é 2 modelos.
4. Escrever a rubrica de avaliação antes de olhar os resultados, com dois avaliadores independentes.
5. Em paralelo, que não dependem dos experimentos: Trabalhos Correlatos, reestruturação do artigo e pôster.

## 6. Riscos
- **Cota e limite de requisição** dos modelos gratuitos (já ocorreu). Mitigação: tetos por execução e lotes ao longo de vários dias.
- **Controle negativo ruidoso:** o diff 8.4.26 para 8.4.27 tem 629 arquivos e várias outras correções de segurança. Só conta como falso positivo o achado que reafirme V1 ou V2.
- **Amostra pequena:** são só 2 vulnerabilidades, então os resultados são descritivos, sem significância estatística. Registrar como limitação.
- **Memorização:** os modelos podem conhecer o caso. A divulgação foi em 21/10/2026, então é preciso confirmar o corte de treinamento de cada modelo.

## 7. Onde ajudar
Sugestão de frentes: (1) ambiente e Docker, (2) tarefas e rubrica, (3) execuções e runner, (4) avaliação e gráficos, (5) Trabalhos Correlatos e pôster. Pendente também: definir quem apresenta e quem avalia no seminário.
