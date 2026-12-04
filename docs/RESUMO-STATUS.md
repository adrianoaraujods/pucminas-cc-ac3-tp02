# Resumo de status — TP02 (Etapa 2)

**Atualizado em:** 04/12/2026
**Estado anterior:** tag `snapshot-pre-cve2011-4885` no GitHub
**Objeto atual:** CVE-2011-4885 (colisão de hash no PHP) e disponibilidade
multicore.

## 1. O que mudou

O projeto abandonou o estudo de agentes de IA na análise do PHP2Shell. A
Etapa 2 passou a ser um experimento de **arquitetura de computadores e
disponibilidade de servidores web**, com um ataque real, público e
reproduzível:

> Como o número e o tipo de núcleos (P-cores, E-cores e SMT) afetam a
> disponibilidade de um servidor web PHP sob o ataque de colisão de hash
> CVE-2011-4885, e em que ponto adicionar núcleos deixa de compensar.

O PHP2Shell, o OpenCode, o gem5 e o ASan saíram do escopo. O estado antigo
continua acessível na tag e no histórico do repositório.

## 2. O que já está pronto

### 2.1 Ambiente

- Imagem Docker `php538-apache` (PHP 5.3.8 + Apache 2.2 prefork),
  construída e validada.
- Imagem Docker `php539-apache` (PHP 5.3.9, `max_input_vars=1000`),
  construída e validada.
- Configuração comum em `docker/`: `KeepAlive Off`, um worker por CPU,
  `post_max_size=16M`, `max_input_time=300`.

### 2.2 Payload

- `payload/gen_payload.py` gera nomes de parâmetros com o mesmo hash
  DJBX33A do PHP 5.3.
- Cinco tokens (`Ez`, `FY`, `G8`, `H\x17`, `D\x9b`) concatenados em sete
  posições produzem 5⁷ = 78.125 nomes distintos com um único hash.
- Verificação automática (`--check`) confirma que todas as chaves têm o
  mesmo hash. Um corpo com K = 16.000 parâmetros tem 256 KB.

### 2.3 Harness

- `loadgen.py`: carga legítima open-loop a 20 req/s + ataque closed-loop
  (N conexões) ou open-loop (λ req/s).
- `run_scenario.py`: sobe o contêiner com `--cpuset-cpus`, fixa o gerador
  nas CPUs livres, mede CPU do cgroup antes/depois e grava CSV + JSON.
- `run_matrix.py`: estágios `calibration`, `main`, `fix`, `fix_rate`,
  `quick` e `all`.
- `analyze.py`: agrega os dados e gera as figuras do artigo.
- `topologies.py`: 10 topologias de 1 P-core a 8 P+8 E.

### 2.4 Medições preliminares

Custo de uma requisição isolada, PHP 5.3.8:

| K | 1 P-core | 1 E-core |
|---|---|---|
| 1.000 | ~4 ms | — |
| 4.000 | ~47 ms | — |
| 8.000 | ~177 ms | — |
| 16.000 | ~729 ms | ~1.500 ms |
| 32.000 | ~930 ms | — |

PHP 5.3.9 com o padrão `max_input_vars=1000`: K = 16.000 → ~7 ms. Com o
limite elevado para 100.000, volta a ~750 ms — a correção é o limite, não
a versão por si só.

Em 8 P-cores, 32 conexões de ataque com K = 32.000 derrubaram a
disponibilidade legítima para 0% em uma janela de 5 s. A mesma carga em
taxa fixa de 8 req/s não derrubou a disponibilidade, mas consumiu ~38 s de
CPU do servidor em 5 s — o custo aparece na utilização, não
necessariamente na latência legítima.

### 2.5 Documentação

- `docs/PLANO-ETAPA-2.md`: tema, hipóteses, escopo, desenho e cronograma.
- `docs/PROTOCOLO-EXPERIMENTAL.md`: decisões operacionais, matriz e
  ameaças à validade.
- `experiments/cve2011-4885/README.md`: como construir e rodar.

## 3. O que falta

1. **Coleta final:** estágio principal (7 topologias × 6 intensidades ×
   3–5 repetições), correção (5.3.8 vs 5.3.9) e taxa fixa.
2. **Análise:** ajuste `custo(K) ≈ a·K² + b·K`, limiar de saturação λ\*,
   comparação P vs E vs SMT.
3. **Artigo:** reescrita completa de `article/main.tex` e
   `article/sbc-template.bib` (em andamento).
4. **Extras:** pôster, seminário e pareceres.

## 4. Decisões pendentes

- Confirmar com o professor a mudança de objeto da Etapa 1 para a Etapa 2.
- Definir se o simulador calibrado entra como bônus ou fica como trabalho
  futuro.
- Fechar o número de repetições (3 para o prazo, 5 para o artigo).

## 5. Riscos

- **Software de 2011:** resultado é estudo de caso; o mecanismo de
  complexidade algorítmica continua atual.
- **Uma máquina:** turbo, frequência variável e SMT compartilhado.
  Mitigação: `cpuset`, repetições e registro da configuração.
- **Loopback:** sem WAN e sem perda de pacotes real.
- **Aval do professor:** a mudança precisa ser aceita; o plano é o
  documento de negociação.

## 6. Como reproduzir

```bash
cd experiments/cve2011-4885/docker
docker build --build-arg PHP_VERSION=5.3.8 -t php538-apache .
docker build --build-arg PHP_VERSION=5.3.9 -t php539-apache .

cd ../harness
python3 run_matrix.py --stage quick
python3 analyze.py
```

Os resultados ficam em `experiments/cve2011-4885/results/` (ignorado pelo
git; o repositório guarda o código e as figuras finais).
