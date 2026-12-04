# Protocolo experimental — CVE-2011-4885

Este documento fixa as decisões operacionais do experimento antes da coleta
completa. Qualquer mudança deve ser registrada com data e justificativa.

## 1. Objetivo

Medir como o número e o tipo de núcleos afetam a disponibilidade de um
servidor web PHP sob o ataque de colisão de hash do CVE-2011-4885, e
identificar o ponto em que adicionar núcleos deixa de compensar.

## 2. Segurança

- Todo o tráfego é loopback, dentro de um contêiner Docker.
- A versão vulnerável só existe na imagem; não há porta publicada fora de
  `127.0.0.1` nem alvo externo.
- O experimento mede custo de CPU e disponibilidade; não constrói RCE nem
  cadeia de exploração.
- O payload é público (PoC de Krzysztof Kotowicz) e é usado apenas para
  medir o custo defensivo.

## 3. Hardware e software

| Item | Valor |
|---|---|
| CPU | Intel Core i7-13700KF |
| Núcleos | 8 P-cores com SMT + 8 E-cores = 24 CPUs lógicas |
| Sistema | Linux x86-64 |
| Contêiner | Debian 7 (wheezy), Docker |
| Servidor | Apache 2.2.22 prefork + mod_php |
| PHP vulnerável | 5.3.8 |
| PHP corrigido | 5.3.9 (`max_input_vars=1000`) |

O mapeamento de CPUs está em `experiments/cve2011-4885/harness/topologies.py`.
Em outra máquina, ele deve ser revisto antes de comparar resultados.

## 4. Construção das imagens

```bash
cd experiments/cve2011-4885/docker
docker build --build-arg PHP_VERSION=5.3.8 -t php538-apache .
docker build --build-arg PHP_VERSION=5.3.9 -t php539-apache .
```

Verificação:

```bash
docker run --rm php538-apache /opt/php/bin/php -v
docker run --rm php539-apache /opt/php/bin/php -i | grep max_input_vars
```

## 5. Payload

```bash
cd experiments/cve2011-4885
python3 payload/gen_payload.py --k 32000 --check
python3 payload/gen_payload.py --k 32000 --output /tmp/payload.bin
```

O corpo tem `K` pares `nome=` separados por `&`. Os cinco tokens têm o
mesmo hash DJBX33A; concatenar sete deles gera nomes distintos que caem no
mesmo balde. O custo é quadrático em K.

## 6. Topologias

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

O gerador de carga é fixado nas CPUs livres (`load_cpus` em
`topologies.py`), para não disputar CPU com o servidor medido.

## 7. Carga

### 7.1 Legítima

- Taxa fixa de 20 req/s, open-loop.
- Corpo `a=1`.
- Timeout de 2 s.
- Falha = timeout, erro de conexão ou HTTP diferente de 200.

### 7.2 Ataque

- **Closed-loop:** N conexões concorrentes; cada uma envia a próxima
  requisição assim que a anterior termina. Modela um atacante com N
  conexões.
- **Open-loop:** taxa fixa de λ req/s. Isola o custo por requisição da
  vazão que a versão corrigida consegue atingir.

### 7.3 Aquecimento e duração

- Aquecimento: 2 s, descartados.
- Duração: 15 s na coleta reportada; 30 s para maior estabilidade.
- Repetições: 3 na coleta reportada; 5 para maior estabilidade.

## 8. Procedimento por cenário

1. Subir o contêiner com `--cpuset-cpus` e `WORKERS` da topologia.
2. Esperar `GET /index.php` responder 200.
3. Ler o tempo de CPU do cgroup antes da medição.
4. Executar o gerador de carga.
5. Ler o tempo de CPU ao final da janela, antes de drenar as requisições.
6. Derrubar o contêiner.
7. Gravar CSV bruto e JSON de metadados.

O harness faz isso automaticamente:

```bash
cd experiments/cve2011-4885/harness
python run_scenario.py --version 5.3.8 --topology 8p \
    --k 32000 --attackers 32 --legit-rate 20 --duration 20 --rep 1
```

## 9. Estágios da matriz

### 9.1 Calibração

```bash
python run_scenario.py --version 5.3.8 --topology 1p \
    --calibrate --ks 500 1000 2000 4000 8000 16000 32000 --reps 5
python run_scenario.py --version 5.3.8 --topology 1e \
    --calibrate --ks 500 1000 2000 4000 8000 16000 32000 --reps 5
```

### 9.2 Principal

```bash
python run_matrix.py --stage main --reps 3 --duration 15
```

7 topologias × 6 intensidades × 3 repetições = 126 execuções.

### 9.3 Correção

```bash
python run_matrix.py --stage fix --reps 3 --duration 15
python run_matrix.py --stage fix_rate --reps 3 --duration 15
python run_matrix.py --stage ablation --reps 3 --duration 15
```

O estágio `ablation` roda a versão 5.3.9 com `max_input_vars=100000`
(variável `MAX_INPUT_VARS` lida pelo entrypoint) para mostrar que a
vulnerabilidade volta quando o limite é elevado.

### 9.4 Piloto

```bash
python run_matrix.py --stage quick
```

## 10. Dados

- `results/raw/<cenário>.csv`: uma linha por requisição.
- `results/raw/<cenário>.json`: configuração, CPU e contagens.
- `results/calibration.csv`: custo vs K.
- `results/calibration_summary.csv`: média e desvio por topologia e K.
- `results/calibration_fit.csv`: ajuste `a·K² + b·K`.
- `results/capacity.csv`: vazão de ataque de pico e custo implícito.
- `results/summary.csv`: uma linha por execução.
- `results/summary_aggregated.csv`: média e desvio por cenário.
- `results/figures/*.png|pdf`.

Campos principais do CSV bruto: `kind`, `scheduled_at`, `started_at`,
`finished_at`, `latency_ms`, `status`, `http_code`, `response`.

## 11. Análise

```bash
python analyze.py
```

- Disponibilidade = respostas 200 / requisições legítimas agendadas.
- p50/p95/p99 por interpolação linear.
- Goodput = respostas 200 / duração.
- Utilização = `cpu_usec` / (duração × workers × 10^6).
- Calibração: ajuste `custo(K) ≈ a·K² + b·K` e comparação P vs E.
- Saturação: maior λ com disponibilidade ≥ 99%.

## 12. Ameaças à validade

- **Validade interna:** frequência variável, turbo, SMT compartilhado e
  ruído do host. Mitigação: `cpuset`, repetições e registro da carga.
- **Validade externa:** PHP/Apache de 2011, loopback, uma máquina. O
  resultado não se generaliza automaticamente para PHP atual ou WAN.
- **Construto:** "disponibilidade" depende do timeout de 2 s; declarar.
- **Conclusão:** a carga de ataque closed-loop muda a vazão entre versões;
  por isso o estágio `fix_rate` usa taxa fixa.
- **Ética:** ambiente isolado, sem alvo externo; o artigo deve dizer isso.

## 13. Registro de mudanças

| Data | Mudança | Motivo |
|---|---|---|
| 04/12/2026 | Protocolo inicial | Início da Etapa 2 com CVE-2011-4885 |
