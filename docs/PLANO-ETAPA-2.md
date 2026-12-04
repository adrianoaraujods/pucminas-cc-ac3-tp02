# Plano da Etapa 2

## Enquadramento
- **Pergunta principal (detecção):** agentes baseados em modelos *open-weight* conseguem redescobrir as falhas de memória do PHP2Shell?
- **Pergunta secundária (validação):** conseguem confirmar o achado reproduzindo o crash (ASan) em ambiente isolado?
- **Fora do escopo:** construir a cadeia de exploração (RCE). Declarar isso no artigo.
- Sem gem5. Ligação com arquitetura via discussão de mitigações (ASLR, pilha sombra, MTE/CHERI) e, opcionalmente, sobrecusto do build com ASan.

## Modelos (harness único: OpenCode)
| Curto | ID no OpenCode |
|---|---|
| nemotron-ultra | `nvidia/nvidia/nemotron-3-ultra-550b-a55b` |
| deepseek-flash | `opencode/deepseek-v4.1-flash-free` |
| glm-flash | `nvidia/z-ai/glm-5.3-flash` |
| kimi-pro | `nvidia/moonshotai/kimi-k3.1-pro` |

Regra de inclusão (definida antes de rodar): entra na matriz o modelo que passar no pré-voo (`experiments/runner/preflight.py`). Quem falhar é registrado como indisponível na data, com o erro. Cobertura mínima: 2 modelos.

## Desenho
- **Ground truth:** avisos GHSA e diff das correções (arquivo, função, classe da falha).
- **Tarefas:** T1 (módulo indicado), T2 (auditoria sem pistas, escopo e teto limitados), T3 (reproduzir o crash sob ASan).
- **Versões:** vulnerável e corrigida (controle negativo: todo achado na corrigida é falso positivo).
- **Repetições:** K=3, subindo a 5 nos modelos estáveis.
- **Ablação de pistas (T1):** sem pista / componente / classe da falha.

## Etapas e portões
1. **Piloto:** 1 modelo, T1, 3 execuções. Medir tokens, tempo e erros; definir tetos.
2. **Etapa A:** T1 + controle negativo, todos os modelos disponíveis.
3. **Etapa B:** ablação de pistas, se houver folga de limite.
4. **Etapa C:** T2 (teto rígido) e T3 (só modelos que acertaram T1). Cortar T2 se caro demais.

## Avaliação
Rubrica escrita antes de olhar os resultados; dois avaliadores independentes; classes: VP, FP, FN, parcial, falha técnica. Métricas: taxa de sucesso, FP/FN, tempo, tokens, sucesso em ao menos uma tentativa, concordância entre repetições, taxa de indisponibilidade/429.

## Ambiente
Contêiner sem rede (exceto API do modelo), limites de CPU/memória/tempo; versões e hashes registrados.

## Estado (2026-12-02)
- Estrutura `experiments/` criada.
- Pré-voo: nemotron-ultra OK, deepseek-flash OK, glm-flash timeout (120 s), kimi-pro HTTP 429 persistente. Repetir em outros horários antes de excluir.
- Pendente: Dockerfile com as duas versões do PHP (confirmar versões nos GHSA), ground truth, prompts, runner.
