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
  `ablation`, `quick` e `all`.
- `analyze.py`: agrega os dados e gera as figuras do artigo.
- `topologies.py`: 10 topologias de 1 P-core a 8 P+8 E.

### 2.4 Medições finais

Custo de uma requisição isolada, PHP 5.3.8, 5 repetições:

| K | 1 P-core | 1 E-core | E/P |
|---|---|---|---|
| 1.000 | 1,87 ms | 3,17 ms | 1,69 |
| 4.000 | 21,3 ms | 35,9 ms | 1,68 |
| 8.000 | 79,4 ms | 137,2 ms | 1,73 |
| 16.000 | 272,2 ms | 494,8 ms | 1,82 |
| 32.000 | 923,4 ms | 1.402,1 ms | 1,52 |

Ajuste `C(K) = a·K² + b·K`: P-core a = 7,73×10⁻⁷, b = 4,16×10⁻³,
R² = 0,9998; E-core a = 9,78×10⁻⁷, b = 1,28×10⁻², R² = 0,9976.

Matriz principal (7 topologias × 6 intensidades × 3 repetições × 15 s),
PHP 5.3.8, K = 32.000:

| Topologia | Pico de ataque (req/s) | Custo (s) | Colapso (conexões) |
|---|---|---|---|
| 1p | 1,04 | 0,96 | 4 |
| 2p | 2,13 | 0,94 | 8 |
| 4p | 4,24 | 0,94 | 16 |
| 8p | 8,38 | 0,95 | 32 |
| 8p_ht | 7,71 | 2,08 | 32 |
| 8e | 3,20 | 2,50 | 16 |
| 4p4e | 5,89 | 1,36 | 32 |

Correção: 5.3.9 com `max_input_vars=1000` custa 6,7 ms e mantém 100% de
disponibilidade com 32 conexões; a vazão de ataque chega a 1.230 req/s.
Com `max_input_vars=100000`, volta a 963 ms e a 0% com 32 conexões. Em
taxa fixa, o limiar do 5.3.8 em 8 P-cores é 8 req/s; em 16 req/s a
disponibilidade cai a 2,6%, enquanto o 5.3.9 fica em 100% e 1,4% de CPU.

### 2.5 Documentação

- `docs/PLANO-ETAPA-2.md`: tema, hipóteses, escopo, desenho e cronograma.
- `docs/PROTOCOLO-EXPERIMENTAL.md`: decisões operacionais, matriz e
  ameaças à validade.
- `experiments/cve2011-4885/README.md`: como construir e rodar.

## 3. O que falta

1. **Extras:** pôster, seminário e pareceres.
2. **Opcional:** repetir a matriz com PHP-FPM, rede real ou simulador
   calibrado (trabalho futuro no artigo).

## 4. Decisões pendentes

- Confirmar com o professor a mudança de objeto da Etapa 1 para a Etapa 2.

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
python3 run_matrix.py --stage all --reps 3 --duration 15
python3 analyze.py
```

Os resultados ficam em `experiments/cve2011-4885/results/` (ignorado pelo
git; o repositório guarda o código e as figuras finais).
