# Experimento CVE-2011-4885 — colisão de hash e disponibilidade multicore

Este diretório contém o experimento real do TP02: medir como o número e o
**tipo** de núcleos (P-cores, E-cores e SMT) afetam a disponibilidade de um
servidor web PHP sob o ataque de colisão de hash do
[CVE-2011-4885](https://nvd.nist.gov/vuln/detail/CVE-2011-4885).

## Segurança e escopo

- Todo o tráfego é **loopback**, dentro de um contêiner Docker isolado.
- A versão vulnerável (PHP 5.3.8) só existe dentro da imagem; não há
  exposição de rede externa.
- O experimento mede **custo de CPU e disponibilidade**. Não há RCE, cadeia
  de exploração ou alvo de terceiros.
- O objetivo é defensivo: caracterizar o limite de capacidade e mostrar por
  que a correção (`max_input_vars`) não é "adicionar núcleos".

## O que o ataque faz

O PHP anterior a 5.3.9 calcula o hash de variáveis de entrada com DJBX33A
sem randomização. O gerador `payload/gen_payload.py` usa cinco tokens que
têm o mesmo hash e concatena sete deles, produzindo até 78.125 nomes de
parâmetros distintos que caem no mesmo balde da tabela hash. Inserir K
nomes no mesmo balde custa O(K²): uma requisição de 16.000 parâmetros
consome cerca de 0,7 s de um P-core.

O PHP 5.3.9 corrigiu o problema com `max_input_vars=1000`. A mesma versão
com `max_input_vars` elevado volta a ser vulnerável — por isso o
experimento inclui a ablação de configuração.

## Estrutura

```
docker/            imagem PHP 5.3.8/5.3.9 + Apache 2.2 prefork
payload/           gerador de corpos POST colidentes
harness/           gerador de carga, orquestrador e análise
results/           CSVs e figuras (gerados; ignorados pelo git)
```

## Requisitos

- Docker com suporte a `--cpuset-cpus`.
- Python 3.10+.
- Para as figuras: `pip install -r requirements.txt` (matplotlib).

## Construir as imagens

```bash
cd experiments/cve2011-4885/docker
docker build --build-arg PHP_VERSION=5.3.8 -t php538-apache .
docker build --build-arg PHP_VERSION=5.3.9 -t php539-apache .
```

O build usa `debian:wheezy` e os repositórios arquivados; é esperado ver
avisos de chave expirada.

## Rodar

Piloto rápido (poucos minutos):

```bash
cd experiments/cve2011-4885/harness
python run_matrix.py --stage quick
python analyze.py
```

Matriz principal (5.3.8, 7 topologias × 6 intensidades × repetições):

```bash
python run_matrix.py --stage main --reps 3 --duration 15
```

Correção (5.3.8 vs 5.3.9, conexões fixas e taxa fixa) e ablação do
`max_input_vars`:

```bash
python run_matrix.py --stage fix --reps 3 --duration 15
python run_matrix.py --stage fix_rate --reps 3 --duration 15
python run_matrix.py --stage ablation --reps 3 --duration 15
```

Tudo:

```bash
python run_matrix.py --stage all --reps 5 --duration 30
```

Um cenário isolado:

```bash
python run_scenario.py --version 5.3.8 --topology 8p \
    --k 16000 --attackers 32 --legit-rate 20 --duration 20
```

Calibração do custo por requisição:

```bash
python run_scenario.py --version 5.3.8 --topology 1p \
    --calibrate --ks 1000 4000 16000 --reps 10
```

## Topologias

O mapeamento é específico do i7-13700KF (8 P-cores com SMT + 8 E-cores).
Em outra máquina, ajuste `harness/topologies.py`.

| Nome | CPUs | Workers | Descrição |
|---|---|---|---|
| `1p` | 0 | 1 | 1 P-core |
| `2p` | 0,2 | 2 | 2 P-cores |
| `4p` | 0,2,4,6 | 4 | 4 P-cores |
| `8p` | 0,2,...,14 | 8 | 8 P-cores, 1 thread cada |
| `8p_ht` | 0-15 | 16 | 8 P-cores com SMT |
| `1e` | 16 | 1 | 1 E-core |
| `2e` | 16,17 | 2 | 2 E-cores |
| `4e` | 16-19 | 4 | 4 E-cores |
| `8e` | 16-23 | 8 | 8 E-cores |
| `4p4e` | 0,2,4,6,16-19 | 8 | 4 P + 4 E |

## Modelo de carga

- **Legítima:** taxa fixa de 20 req/s, agendada independentemente das
  respostas (open-loop), timeout de 2 s. Uma falha é timeout, erro de
  conexão ou HTTP diferente de 200.
- **Ataque:** N conexões concorrentes, cada uma envia a próxima requisição
  assim que a anterior termina (closed-loop).
- **Aquecimento:** 2 s, descartados.
- **Métricas:** disponibilidade, p50/p95/p99, goodput, vazão de ataque,
  utilização de CPU (cgroup) e limiar de saturação.

## Resultados principais

Medidos nesta máquina (i7-13700KF), 3 repetições de 15 s, K = 32.000:

- Custo isolado: 923 ms em 1 P-core, 1.402 ms em 1 E-core; ajuste
  `a·K² + b·K` com R² de 0,9998 e 0,9976.
- Capacidade de ataque (8 P-cores): 8,4 req/s; colapso da carga legítima
  entre 16 e 32 conexões concorrentes.
- Capacidade por núcleo: 1,05 req/s em P-core, 0,40 em E-core, 0,96 em
  thread SMT (SMT não aumenta vazão).
- 4P+4E: 5,89 req/s, próximo do modelo aditivo (5,8).
- 5.3.9 com `max_input_vars=1000`: 6,7 ms por requisição, 100% de
  disponibilidade com 32 conexões e 1.230 req/s de ataque.
- 5.3.9 com `max_input_vars=100000`: volta a 963 ms e a 0% de
  disponibilidade com 32 conexões.

## Saídas

- `results/raw/<cenário>.csv`: uma linha por requisição.
- `results/raw/<cenário>.json`: metadados e CPU do contêiner.
- `results/calibration.csv`: custo de uma requisição vs K.
- `results/calibration_fit.csv`: ajuste `a·K² + b·K` por topologia.
- `results/capacity.csv`: vazão de ataque de pico e custo implícito.
- `results/summary.csv`: uma linha por execução.
- `results/summary_aggregated.csv`: média e desvio por cenário.
- `results/figures/*.png|pdf`: figuras do artigo.

## Limitações

- PHP/Apache de 2011, isolados; o resultado é um estudo de caso, não um
  retrato de implantações atuais.
- Uma máquina, com P-cores/E-cores heterogêneos, turbo e frequência
  variável; repetições e `cpuset` reduzem o ruído, mas não o eliminam.
- Loopback e Apache prefork; PHP-FPM e rede real ficam como extensão.
- O conjunto de colisões é público e específico do hash do PHP 5.3.
