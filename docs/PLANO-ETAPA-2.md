# Plano da Etapa 2 — CVE-2011-4885 e disponibilidade multicore

**Atualizado em:** 04/12/2026
**Estado anterior preservado em:** tag `snapshot-pre-cve2011-4885`

## 1. Mudança de objeto

A Etapa 1 propôs avaliar agentes de IA na análise das falhas de memória do
PHP2Shell. A Etapa 2 muda o objeto de estudo para um experimento de
**arquitetura de computadores e disponibilidade de servidores web**:

- o ataque é real e público: **CVE-2011-4885**, colisão de hash em variáveis
  de entrada do PHP;
- o alvo é um servidor PHP 5.3.8 + Apache 2.2 prefork, em contêiner isolado;
- a variável independente principal é o **número e o tipo de núcleos**
  (P-cores, E-cores e SMT);
- a métrica principal é a **disponibilidade legítima** sob carga de ataque.

O PHP2Shell, o OpenCode, os modelos *open-weight*, o gem5 e o ASan saem do
artigo. Eles permanecem apenas como motivação histórica ou trabalho futuro,
se o grupo quiser.

## 2. Tema em uma frase

> **Como o número e o tipo de núcleos (P-cores, E-cores e SMT) afetam a
> disponibilidade de um servidor web PHP sob o ataque de colisão de hash
> CVE-2011-4885, e em que ponto adicionar núcleos deixa de compensar.**

## 3. Pergunta e hipótese

**Pergunta principal:** até que ponto adicionar núcleos sustenta a
disponibilidade de um servidor web sob um ataque de complexidade
algorítmica, e como isso depende do tipo de núcleo?

**Hipóteses:**

1. O custo de uma requisição de ataque cresce aproximadamente de forma
   quadrática com o número de parâmetros colidentes (K), permitindo que uma
   única requisição consuma segundos de CPU.
2. A taxa de ataque tolerada cresce aproximadamente de forma linear com
   P-cores, mas de forma sublinear com E-cores e com SMT.
3. A correção do PHP 5.3.9 (`max_input_vars=1000`) reduz o custo por
   requisição em cerca de duas ordens de grandeza; a mesma versão com o
   limite elevado volta a ser vulnerável.
4. A disponibilidade colapsa de forma abrupta no ponto de saturação
   (efeito de fila), e não de forma gradual.

## 4. Escopo

**Dentro:**

- Ataque de colisão de hash em laboratório local, sem rede externa.
- PHP 5.3.8 (vulnerável) e 5.3.9 (corrigido), Apache 2.2 prefork + mod_php.
- Topologias: 1, 2, 4 e 8 P-cores; 8 P-cores com SMT; 1, 2, 4 e 8 E-cores;
  4P+4E.
- Carga legítima open-loop e carga de ataque em duas formas: N conexões
  concorrentes (closed-loop) e taxa fixa de requisições (open-loop).
- Métricas de disponibilidade, latência, goodput, utilização de CPU e
  limiar de saturação.
- Simulador calibrado com os tempos medidos, para extrapolar 32/64 núcleos
  (bônus, se houver tempo).

**Fora (declarar como limitação):**

- RCE, cadeia de exploração, corrupção de memória.
- PHP atual, ambiente de produção, rede WAN, alvo de terceiros.
- Agentes de IA, OpenCode, PHP2Shell, gem5 e ASan.
- Hardware além da máquina do grupo.

## 5. Desenho experimental

### 5.1 Ambiente

- **Hardware:** Intel Core i7-13700KF, 8 P-cores com SMT (16 threads) +
  8 E-cores (24 threads), 24 CPUs lógicas.
- **Servidor:** Debian 7 (wheezy) em Docker, PHP 5.3.8 ou 5.3.9 compilado
  com `--with-apxs2`, Apache 2.2 prefork.
- **Isolamento:** `docker run --cpuset-cpus=...`; o gerador de carga é
  fixado nas CPUs que não pertencem ao servidor.
- **Configuração:** `KeepAlive Off`, um worker por CPU lógica, `Timeout 30`,
  `post_max_size=16M`, `max_input_time=300`.

### 5.2 Ataque

O gerador `payload/gen_payload.py` produz nomes de parâmetros com o mesmo
hash DJBX33A do PHP 5.3. Com cinco tokens e sete posições, há 78.125 nomes
distintos; qualquer subconjunto de K nomes colide. O corpo é
`nome1=&nome2=&...&nomeK=&`.

O custo de inserção é O(K²). A calibração mede uma requisição isolada para
K de 500 a 32.000, em 1 P-core e 1 E-core.

### 5.3 Carga

- **Legítima:** 20 req/s, open-loop, timeout de 2 s.
- **Ataque closed-loop:** N conexões, cada uma envia a próxima requisição
  assim que a anterior termina.
- **Ataque open-loop:** taxa fixa de λ requisições/s, independente das
  respostas.
- **Aquecimento:** 2 s, descartados.
- **Duração:** 15 s por execução na coleta reportada; 3 repetições
  (30 s e 5 repetições para maior estabilidade, se houver tempo).

### 5.4 Matriz

| Estágio | Versão | Topologias | K | Ataque | Repetições |
|---|---|---|---|---|---|
| Calibração | 5.3.8 | 1p, 1e | 500–32.000 | nenhum | 5 |
| Principal | 5.3.8 | 1p, 2p, 4p, 8p, 8p_ht, 8e, 4p4e | 32.000 | 0, 2, 4, 8, 16, 32 conexões | 3–5 |
| Correção | 5.3.8, 5.3.9 | 4p, 8p | 32.000 | 0, 8, 16, 32 conexões | 3–5 |
| Correção por taxa | 5.3.8, 5.3.9 | 8p | 32.000 | 2, 4, 8, 16 req/s | 3–5 |

### 5.5 Métricas

- **Disponibilidade legítima:** % de requisições legítimas com HTTP 200
  dentro de 2 s.
- **Latência legítima:** p50, p95 e p99.
- **Goodput legítimo:** requisições legítimas atendidas por segundo.
- **Vazão de ataque:** requisições de ataque atendidas por segundo.
- **Utilização de CPU:** tempo de CPU do cgroup / (duração × núcleos).
- **Limiar de saturação λ\*:** maior taxa de ataque com disponibilidade
  ≥ 99%.
- **Amplificação:** segundos de CPU por MB enviado.

## 6. Análise

- Estatística descritiva por cenário: média, desvio, IC bootstrap se houver
  tempo.
- Comparação entre topologias com a mesma carga oferecida.
- Ajuste de `custo(K) ≈ a·K² + b·K` na calibração.
- Verificação da lei de Amdahl/USL: ganho por núcleo adicional e saturação.
- Figuras: custo vs K (log-log), disponibilidade vs ataque por topologia,
  p95, goodput, utilização, 5.3.8 vs 5.3.9 e mapa de calor.

## 7. Cronograma

| Semana | Atividade |
|---|---|
| 1 | Fechar o protocolo, construir as imagens e rodar a calibração |
| 2 | Estágio principal (topologias × conexões), 3 repetições |
| 3 | Estágio de correção e de taxa fixa; análise e figuras |
| 4 | Redigir Resultados e Discussão; revisar o artigo |
| 5 | Pôster, seminário e pareceres |

## 8. Entregáveis

- Artigo SBC de 8 a 12 páginas, sem referências.
- Pôster científico.
- Seminário e três pareceres de avaliação por pares.
- Repositório com Dockerfiles, payload, harness, CSVs e figuras.

## 9. Riscos e limitações

- **Software de 2011:** o resultado é um estudo de caso, não um retrato do
  PHP atual. O mecanismo de complexidade algorítmica continua relevante.
- **Uma máquina:** P-cores/E-cores heterogêneos, turbo e frequência
  variável. Mitigação: `cpuset`, repetições e registro da configuração.
- **Loopback:** sem WAN, sem perda de pacotes real. Declarar.
- **Apache prefork:** o modelo de workers é parte do experimento; PHP-FPM
  fica como extensão.
- **Aval do professor:** a mudança de objeto precisa ser confirmada. Este
  plano é o documento para levar à conversa.
