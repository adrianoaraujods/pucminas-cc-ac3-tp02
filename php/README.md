# Simulação multicore/manycore — contexto PHP2Shell

Este projeto compara um servidor abstrato com 1, 2, 4, 8 e 16 núcleos sob
requisições legítimas e cargas anormais sintéticas.

## Segurança e escopo

- Não executa PHP2Shell nem explora CVEs.
- Não envia tráfego pela rede.
- As requisições anormais são eventos sintéticos usados para representar sobrecarga.
- O resultado é uma simulação didática, não um benchmark de processadores reais.
- As threads representam trabalhadores associados aos núcleos simulados. O GIL do
  CPython impede interpretar o tempo de execução do programa como desempenho real
  de CPU multicore; a capacidade de cada arquitetura é representada pelos parâmetros
  explícitos do modelo.

## Requisitos

- Python 3.10 ou superior.
- A biblioteca padrão do Python é suficiente para executar a simulação.
- Matplotlib é opcional e serve apenas para gerar gráficos.

Instalação opcional:

```bash
python -m pip install -r requirements.txt
```

## Executar

Teste rápido:

```bash
python simulacao_multicore_php2shell.py --quick
```

Experimento padrão (5 arquiteturas × 4 cargas × 3 repetições = 60 execuções):

```bash
python simulacao_multicore_php2shell.py
```

Experimento personalizado:

```bash
python simulacao_multicore_php2shell.py --seed 42 --duration 30 --repetitions 5 --attacks 0 100 250 400
```

Sem gráficos:

```bash
python simulacao_multicore_php2shell.py --no-charts
```

## Arquivos gerados

Na pasta `resultados/`:

- `resultados_por_execucao.csv`: uma linha por execução; atualizado imediatamente
  após cada cenário concluído.
- `resultados_agregados.csv`: médias por arquitetura e taxa de carga anormal;
  regravado após cada execução.
- `disponibilidade.png`, `throughput.png`, `tempo_espera.png` e
  `uso_capacidade.png`: gráficos opcionais.

## Métricas

- Throughput: requisições concluídas por segundo lógico.
- Disponibilidade: requisições legítimas concluídas / requisições legítimas geradas × 100.
- Tempo de espera: média do tempo em fila antes do início do processamento.
- Uso de capacidade: trabalho processado / capacidade teórica disponível × 100.

Requisições que ainda estiverem na fila ao final da simulação não são contadas como
atendidas; portanto, afetam a disponibilidade. O CSV também registra requisições
descartadas por limite de fila e requisições pendentes no encerramento.

## Reprodutibilidade

A semente base padrão é 42. A mesma combinação de carga anormal e repetição gera
a mesma sequência de chegadas em todas as arquiteturas, permitindo comparação
sob cargas equivalentes. Use `--seed` para definir outra semente.

## Parâmetros principais no início do código

- `CORE_CAPACITY`: capacidade abstrata por núcleo.
- `SHARED_RESOURCE_CAPACITY`: limite agregado que representa recurso compartilhado.
- `CONTENTION_PER_EXTRA_CORE`: penalidade hipotética de contenção por núcleo adicional.
- `MAX_QUEUE_SIZE`: limite da fila.
- `LEGITIMATE_RATE`: taxa média de requisições legítimas.
- `ATTACK_RATES`: taxas de requisições anormais testadas.

Esses valores são hipóteses de modelagem e devem ser descritos no artigo como
parâmetros experimentais, não como medições reais de hardware.
