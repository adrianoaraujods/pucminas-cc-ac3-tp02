#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
novo-sim.py
Simulador didático de tráfego e disponibilidade de servidores multicore/manycore.

Gera CSVs e, em seguida, os gráficos para o artigo (não gera PCAP e não envia
tráfego pela rede). A simulação é sintética e orientada a eventos; apenas os
gráficos exigem biblioteca externa (pip install matplotlib).

Arquivos gerados:
  resultados/requisicoes.csv
  resultados/resultados_execucoes.csv
  resultados/resultados_agregados.csv
  resultados/graficos/*.png e *.pdf

Exemplo:
  python novo-sim.py
  python novo-sim.py --quick
  python novo-sim.py --seed 123 --repetitions 5
  python novo-sim.py --no-plots
"""

from __future__ import annotations

import argparse
import csv
import heapq
import math
import random
import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence


# ---------------------------------------------------------------------------
# Configuração padrão do experimento
# ---------------------------------------------------------------------------

DEFAULT_SEED = 42
DEFAULT_DURATION = 30.0
DEFAULT_REPETITIONS = 3
DEFAULT_LEGITIMATE_REQUESTS = 500
DEFAULT_ATTACK_REQUESTS = [0, 500, 1000, 1500]
DEFAULT_CORE_COUNTS = [1, 2, 4, 8, 16]

# Parâmetros de rede (valores hipotéticos, configuráveis).
DEFAULT_BANDWIDTH_MBPS = 10.0
DEFAULT_BASE_LATENCY_MS = 10.0
DEFAULT_REQUEST_SIZE_BYTES = 1200
DEFAULT_RESPONSE_SIZE_BYTES = 4000

# Parâmetros do servidor.
DEFAULT_LEGITIMATE_SERVICE_MS = 40.0
DEFAULT_ATTACK_SERVICE_MS = 160.0
DEFAULT_CONTENTION_PER_EXTRA_CORE = 0.01
DEFAULT_MAX_QUEUE_WAIT_SECONDS = 2.0


@dataclass
class Request:
    request_id: int
    kind: str
    arrival_time: float
    request_bytes: int
    response_bytes: int
    network_arrival: float = 0.0
    core_id: Optional[int] = None
    service_start: Optional[float] = None
    service_finish: Optional[float] = None
    completion_time: Optional[float] = None
    queue_wait: float = 0.0
    service_time: float = 0.0
    network_time: float = 0.0
    total_response_time: Optional[float] = None
    status: str = "PENDING"


def generate_requests(
    legitimate_count: int,
    attack_count: int,
    duration: float,
    rng: random.Random,
    first_id: int = 1,
) -> List[Request]:
    """Gera quantidades fixas de requisições com horários de chegada aleatórios."""
    requests: List[Request] = []
    request_id = first_id

    for kind, count in (
        ("LEGITIMATE", legitimate_count),
        ("ANOMALOUS", attack_count),
    ):
        for _ in range(count):
            arrival = rng.uniform(0.0, duration)
            requests.append(
                Request(
                    request_id=request_id,
                    kind=kind,
                    arrival_time=arrival,
                    request_bytes=DEFAULT_REQUEST_SIZE_BYTES,
                    response_bytes=DEFAULT_RESPONSE_SIZE_BYTES,
                )
            )
            request_id += 1

    # A ordenação reproduz a ordem em que os pedidos chegam à interface de rede.
    requests.sort(key=lambda item: (item.arrival_time, item.request_id))
    return requests


def simulate_scenario(
    requests: Sequence[Request],
    core_count: int,
    duration: float,
    bandwidth_mbps: float,
    base_latency_ms: float,
    legitimate_service_ms: float,
    attack_service_ms: float,
    contention_per_extra_core: float,
    max_queue_wait_seconds: float,
) -> tuple[List[Request], Dict[str, float]]:
    """
    Simula uma interface de entrada, um servidor com N núcleos e uma interface
    de saída. Cada núcleo mantém seu próprio instante de disponibilidade.

    Não há sockets nem tráfego real: tempos e pacotes são modelados.
    """
    # Tempo necessário para transmitir um byte pela largura de banda configurada.
    bytes_per_second = bandwidth_mbps * 1_000_000 / 8.0
    ingress_free = 0.0
    egress_free = 0.0

    # Instante em que cada núcleo ficará livre.
    core_free = [0.0 for _ in range(core_count)]
    total_service_time = 0.0

    latency = base_latency_ms / 1000.0
    contention_factor = 1.0 + max(0, core_count - 1) * contention_per_extra_core

    for req in requests:
        # Rede de entrada: fila FIFO de transmissão + latência de propagação.
        ingress_start = max(req.arrival_time, ingress_free)
        ingress_serialization = req.request_bytes / bytes_per_second
        ingress_free = ingress_start + ingress_serialization
        req.network_arrival = ingress_free + latency
        req.network_time = req.network_arrival - req.arrival_time

        # Seleciona o núcleo que ficará livre primeiro.
        core_id = min(range(core_count), key=lambda index: core_free[index])
        service_start = max(req.network_arrival, core_free[core_id])
        queue_wait = service_start - req.network_arrival

        if queue_wait > max_queue_wait_seconds:
            req.status = "DROPPED_QUEUE"
            req.core_id = core_id
            req.queue_wait = queue_wait
            req.total_response_time = None
            continue

        base_service = (
            legitimate_service_ms
            if req.kind == "LEGITIMATE"
            else attack_service_ms
        ) / 1000.0

        service_time = base_service * contention_factor
        service_finish = service_start + service_time

        req.core_id = core_id
        req.service_start = service_start
        req.service_finish = service_finish
        req.queue_wait = queue_wait
        req.service_time = service_time
        core_free[core_id] = service_finish
        total_service_time += service_time

        # Rede de saída: fila de transmissão das respostas.
        egress_start = max(service_finish, egress_free)
        egress_serialization = req.response_bytes / bytes_per_second
        egress_free = egress_start + egress_serialization
        completion = egress_free + latency

        req.completion_time = completion
        req.total_response_time = completion - req.arrival_time
        req.status = "SERVED"

    legitimate = [r for r in requests if r.kind == "LEGITIMATE"]
    anomalous = [r for r in requests if r.kind == "ANOMALOUS"]
    served = [r for r in requests if r.status == "SERVED"]
    served_legitimate = [
        r for r in legitimate if r.status == "SERVED"
    ]
    dropped = [r for r in requests if r.status != "SERVED"]

    response_times = [
        r.total_response_time for r in served
        if r.total_response_time is not None
    ]
    legitimate_response_times = [
        r.total_response_time for r in served_legitimate
        if r.total_response_time is not None
    ]
    queue_times = [r.queue_wait for r in served]

    # A janela de medição inclui a cauda de processamento após a última chegada.
    last_completion = max(
        (r.completion_time or r.network_arrival for r in requests),
        default=duration,
    )
    measurement_window = max(duration, last_completion)

    total_count = len(requests)
    legitimate_count = len(legitimate)
    anomalous_count = len(anomalous)
    served_count = len(served)
    served_legitimate_count = len(served_legitimate)

    metrics = {
        "total_requests": float(total_count),
        "legitimate_requests": float(legitimate_count),
        "anomalous_requests": float(anomalous_count),
        "served_requests": float(served_count),
        "dropped_requests": float(len(dropped)),
        "throughput_req_s": served_count / duration if duration else 0.0,
        "legitimate_availability_pct": (
            100.0 * served_legitimate_count / legitimate_count
            if legitimate_count else 100.0
        ),
        "mean_response_ms": (
            statistics.mean(response_times) * 1000.0
            if response_times else 0.0
        ),
        "mean_legitimate_response_ms": (
            statistics.mean(legitimate_response_times) * 1000.0
            if legitimate_response_times else 0.0
        ),
        "p95_response_ms": (
            percentile(response_times, 95) * 1000.0
            if response_times else 0.0
        ),
        "mean_queue_wait_ms": (
            statistics.mean(queue_times) * 1000.0
            if queue_times else 0.0
        ),
        "packet_loss_or_drop_pct": (
            100.0 * len(dropped) / total_count if total_count else 0.0
        ),
        "server_utilization_pct": (
            100.0 * total_service_time
            / (core_count * measurement_window)
            if measurement_window else 0.0
        ),
        "measurement_window_s": measurement_window,
    }
    return list(requests), metrics


def percentile(values: Sequence[float], percentile_value: float) -> float:
    """Calcula percentil por interpolação linear, sem dependências externas."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile_value / 100.0
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def append_csv(path: Path, fieldnames: Sequence[str], row: Dict) -> None:
    """Acrescenta uma linha ao CSV imediatamente, criando o cabeçalho se preciso."""
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        if needs_header:
            writer.writeheader()
        writer.writerow(row)
        file.flush()


def write_request_rows(
    path: Path,
    requests: Sequence[Request],
    architecture: int,
    attack_count: int,
    repetition: int,
    seed: int,
) -> None:
    fields = [
        "seed", "architecture_cores", "attack_requests", "repetition",
        "request_id", "request_type", "arrival_time_s", "request_bytes",
        "response_bytes", "network_arrival_s", "network_time_ms", "core_id",
        "service_start_s", "service_finish_s", "queue_wait_ms",
        "service_time_ms", "completion_time_s", "response_time_ms", "status",
    ]

    for req in requests:
        row = {
            "seed": seed,
            "architecture_cores": architecture,
            "attack_requests": attack_count,
            "repetition": repetition,
            "request_id": req.request_id,
            "request_type": req.kind,
            "arrival_time_s": round(req.arrival_time, 6),
            "request_bytes": req.request_bytes,
            "response_bytes": req.response_bytes,
            "network_arrival_s": round(req.network_arrival, 6),
            "network_time_ms": round(req.network_time * 1000.0, 6),
            "core_id": req.core_id if req.core_id is not None else "",
            "service_start_s": (
                round(req.service_start, 6)
                if req.service_start is not None else ""
            ),
            "service_finish_s": (
                round(req.service_finish, 6)
                if req.service_finish is not None else ""
            ),
            "queue_wait_ms": round(req.queue_wait * 1000.0, 6),
            "service_time_ms": round(req.service_time * 1000.0, 6),
            "completion_time_s": (
                round(req.completion_time, 6)
                if req.completion_time is not None else ""
            ),
            "response_time_ms": (
                round(req.total_response_time * 1000.0, 6)
                if req.total_response_time is not None else ""
            ),
            "status": req.status,
        }
        append_csv(path, fields, row)


def update_aggregated_csv(executions_path: Path, aggregated_path: Path) -> None:
    """Recalcula as médias a partir das execuções já gravadas."""
    if not executions_path.exists():
        return

    with executions_path.open("r", newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    group_fields = ("architecture_cores", "attack_requests")
    metric_fields = (
        "throughput_req_s",
        "legitimate_availability_pct",
        "mean_response_ms",
        "mean_legitimate_response_ms",
        "p95_response_ms",
        "mean_queue_wait_ms",
        "packet_loss_or_drop_pct",
        "server_utilization_pct",
    )

    groups: Dict[tuple, List[dict]] = {}
    for row in rows:
        key = tuple(row[field] for field in group_fields)
        groups.setdefault(key, []).append(row)

    aggregated_path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "architecture_cores", "attack_requests", "repetitions",
        "total_requests_per_run",
    ] + [f"mean_{field}" for field in metric_fields]

    with aggregated_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        for key in sorted(groups, key=lambda item: (int(item[0]), int(item[1]))):
            group = groups[key]
            out = {
                "architecture_cores": key[0],
                "attack_requests": key[1],
                "repetitions": len(group),
                "total_requests_per_run": group[0]["total_requests"],
            }
            for metric in metric_fields:
                values = [float(row[metric]) for row in group]
                out[f"mean_{metric}"] = round(statistics.mean(values), 6)
            writer.writerow(out)


def generate_plots(executions_path: Path, plots_dir: Path) -> List[Path]:
    """Gera os gráficos (PNG 300 dpi e PDF) a partir do CSV de execuções.

    Cada ponto é a média das repetições; as barras de erro mostram o desvio
    padrão amostral (zero quando há uma única repetição).
    """
    try:
        import matplotlib
        matplotlib.use("Agg")  # salva arquivos sem precisar de janela gráfica
        import matplotlib.pyplot as plt
    except ImportError:
        print("\nGráficos não gerados: instale com 'pip install matplotlib'.")
        return []

    with executions_path.open("r", newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    if not rows:
        return []

    cores = sorted({int(r["architecture_cores"]) for r in rows})
    attacks = sorted({int(r["attack_requests"]) for r in rows})

    def stats(core: int, attack: int, metric: str) -> tuple[float, float]:
        values = [
            float(r[metric]) for r in rows
            if int(r["architecture_cores"]) == core
            and int(r["attack_requests"]) == attack
        ]
        deviation = statistics.stdev(values) if len(values) > 1 else 0.0
        return statistics.mean(values), deviation

    plt.rcParams.update({
        "font.size": 10, "axes.grid": True, "grid.alpha": 0.3,
        "axes.spines.top": False, "axes.spines.right": False,
        "pdf.fonttype": 42,
    })
    # Marcadores e traços distintos mantêm a leitura em impressão P&B.
    markers = ["o", "s", "^", "D", "v", "P", "X", "*"]
    linestyles = ["-", "--", "-.", ":"]

    plots_dir.mkdir(parents=True, exist_ok=True)
    saved: List[Path] = []

    def save(figure, name: str) -> None:
        figure.tight_layout()
        for extension in ("png", "pdf"):
            path = plots_dir / f"{name}.{extension}"
            figure.savefig(path, dpi=300, bbox_inches="tight")
            saved.append(path)
        plt.close(figure)

    # 1) Métricas em função da carga anômala, uma curva por arquitetura.
    line_charts = (
        ("fig1_disponibilidade", "legitimate_availability_pct",
         "Disponibilidade para requisições legítimas (%)"),
        ("fig2_throughput", "throughput_req_s", "Throughput (req/s)"),
        ("fig3_resposta_legitima", "mean_legitimate_response_ms",
         "Tempo médio de resposta legítima (ms)"),
        ("fig4_resposta_p95", "p95_response_ms",
         "Tempo de resposta, percentil 95 (ms)"),
        ("fig5_espera_fila", "mean_queue_wait_ms",
         "Espera média em fila das atendidas (ms)"),
        ("fig6_descartes", "packet_loss_or_drop_pct",
         "Requisições descartadas (%)"),
        ("fig7_utilizacao", "server_utilization_pct",
         "Utilização do servidor (%)"),
    )
    for name, metric, label in line_charts:
        figure, axis = plt.subplots(figsize=(6.0, 3.8))
        for index, core in enumerate(cores):
            points = [stats(core, attack, metric) for attack in attacks]
            axis.errorbar(
                attacks, [p[0] for p in points], yerr=[p[1] for p in points],
                label=f"{core} núcleo{'s' if core > 1 else ''}",
                marker=markers[index % len(markers)],
                linestyle=linestyles[index % len(linestyles)],
                capsize=3,
            )
        axis.set_xlabel("Requisições anômalas por cenário")
        axis.set_ylabel(label)
        axis.set_xticks(attacks)
        if metric.endswith("_pct"):
            axis.set_ylim(-3, 105)
        else:
            axis.set_ylim(bottom=0)
        axis.legend(frameon=False, fontsize=8, loc="center left",
                    bbox_to_anchor=(1.01, 0.5))
        save(figure, name)

    # 2) Mapa de calor: visão conjunta de núcleos x carga.
    matrix = [
        [stats(core, attack, "legitimate_availability_pct")[0]
         for attack in attacks]
        for core in cores
    ]
    figure, axis = plt.subplots(figsize=(6.0, 3.8))
    image = axis.imshow(matrix, cmap="viridis", vmin=0, vmax=100,
                        aspect="auto")
    axis.set_xticks(range(len(attacks)), [str(a) for a in attacks])
    axis.set_yticks(range(len(cores)), [str(c) for c in cores])
    axis.set_xlabel("Requisições anômalas por cenário")
    axis.set_ylabel("Núcleos")
    axis.grid(False)
    for i, line in enumerate(matrix):
        for j, value in enumerate(line):
            axis.text(j, i, f"{value:.1f}", ha="center", va="center",
                      color="white" if value < 60 else "black", fontsize=8)
    figure.colorbar(image, ax=axis, label="Disponibilidade legítima (%)")
    save(figure, "fig8_mapa_disponibilidade")

    return saved


def parse_int_list(value: str) -> List[int]:
    try:
        numbers = [int(part.strip()) for part in value.split(",") if part.strip()]
        if not numbers or any(number < 0 for number in numbers):
            raise ValueError
        return numbers
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Informe números inteiros não negativos separados por vírgula."
        ) from exc


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simula tráfego sintético em servidores multicore/manycore."
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--duration", type=float, default=DEFAULT_DURATION)
    parser.add_argument("--repetitions", type=int, default=None)
    parser.add_argument(
        "--legitimate", type=int, default=DEFAULT_LEGITIMATE_REQUESTS
    )
    parser.add_argument(
        "--attacks", type=parse_int_list,
        default=DEFAULT_ATTACK_REQUESTS,
        help="Quantidades de requisições anormais, separadas por vírgula.",
    )
    parser.add_argument(
        "--cores", type=parse_int_list,
        default=DEFAULT_CORE_COUNTS,
        help="Arquiteturas a comparar, separadas por vírgula.",
    )
    parser.add_argument("--bandwidth", type=float, default=DEFAULT_BANDWIDTH_MBPS)
    parser.add_argument("--latency-ms", type=float, default=DEFAULT_BASE_LATENCY_MS)
    parser.add_argument("--legitimate-service-ms", type=float,
                        default=DEFAULT_LEGITIMATE_SERVICE_MS)
    parser.add_argument("--attack-service-ms", type=float,
                        default=DEFAULT_ATTACK_SERVICE_MS)
    parser.add_argument("--contention", type=float,
                        default=DEFAULT_CONTENTION_PER_EXTRA_CORE)
    parser.add_argument("--max-queue-wait", type=float,
                        default=DEFAULT_MAX_QUEUE_WAIT_SECONDS)
    parser.add_argument("--output", type=Path, default=Path("resultados"))
    parser.add_argument(
        "--no-plots", action="store_true", help="Gera somente os CSVs.",
    )
    parser.add_argument(
        "--append", action="store_true",
        help="Acrescenta aos CSVs existentes (padrão: sobrescrever).",
    )
    parser.add_argument(
        "--quick", action="store_true",
        help="Execução rápida de teste: 5 s e uma repetição.",
    )
    args = parser.parse_args()

    if (args.duration <= 0 or args.legitimate < 0
            or (args.repetitions is not None and args.repetitions <= 0)):
        parser.error("Duração e repetições devem ser positivas; legítimas >= 0.")
    if any(core <= 0 for core in args.cores):
        parser.error("O número de núcleos deve ser positivo.")
    if (args.bandwidth <= 0 or args.attack_service_ms <= 0
            or args.legitimate_service_ms <= 0):
        parser.error("Largura de banda e tempos de serviço devem ser positivos.")

    duration = 5.0 if args.quick else args.duration
    repetitions = (args.repetitions if args.repetitions is not None
                   else (1 if args.quick else DEFAULT_REPETITIONS))

    output_dir = args.output
    output_dir.mkdir(parents=True, exist_ok=True)

    requests_path = output_dir / "requisicoes.csv"
    executions_path = output_dir / "resultados_execucoes.csv"
    aggregated_path = output_dir / "resultados_agregados.csv"

    # Por padrão, cada execução recria os CSVs, para que os gráficos não misturem
    # experimentos com parâmetros diferentes. Use --append para preservar.
    if not args.append:
        for path in (requests_path, executions_path, aggregated_path):
            path.unlink(missing_ok=True)

    execution_fields = [
        "seed", "architecture_cores", "attack_requests", "repetition",
        "total_requests", "legitimate_requests", "anomalous_requests",
        "served_requests", "dropped_requests", "throughput_req_s",
        "legitimate_availability_pct", "mean_response_ms",
        "mean_legitimate_response_ms", "p95_response_ms",
        "mean_queue_wait_ms", "packet_loss_or_drop_pct",
        "server_utilization_pct", "measurement_window_s",
    ]

    scenario_number = 0
    total_scenarios = len(args.cores) * len(args.attacks) * repetitions

    print("Simulação de tráfego multicore/manycore")
    print(f"Requisições legítimas por cenário: {args.legitimate}")
    print(f"Requisições anormais por cenário: {args.attacks}")
    print(f"Arquiteturas: {args.cores} núcleos")
    print(f"Repetições: {repetitions}")
    print(f"Total de cenários: {total_scenarios}")
    print(f"Saída: {output_dir.resolve()}")
    print()

    for core_count in args.cores:
        for attack_count in args.attacks:
            for repetition in range(1, repetitions + 1):
                scenario_number += 1
                # A semente é derivada de forma estável para cada cenário.
                # Mantém exatamente o mesmo padrão de chegadas para todas as
                # arquiteturas dentro do mesmo nível de carga e repetição.
                # Assim, a comparação entre números de núcleos fica mais justa.
                scenario_seed = args.seed + attack_count * 1009 + repetition
                rng = random.Random(scenario_seed)

                requests = generate_requests(
                    args.legitimate,
                    attack_count,
                    duration,
                    rng,
                )

                requests, metrics = simulate_scenario(
                    requests=requests,
                    core_count=core_count,
                    duration=duration,
                    bandwidth_mbps=args.bandwidth,
                    base_latency_ms=args.latency_ms,
                    legitimate_service_ms=args.legitimate_service_ms,
                    attack_service_ms=args.attack_service_ms,
                    contention_per_extra_core=args.contention,
                    max_queue_wait_seconds=args.max_queue_wait,
                )

                # Registra todas as requisições do cenário no CSV detalhado.
                write_request_rows(
                    requests_path, requests, core_count,
                    attack_count, repetition, scenario_seed,
                )

                execution_row = {
                    "seed": scenario_seed,
                    "architecture_cores": core_count,
                    "attack_requests": attack_count,
                    "repetition": repetition,
                    **{
                        key: (
                            int(value) if key in {
                                "total_requests", "legitimate_requests",
                                "anomalous_requests", "served_requests",
                                "dropped_requests",
                            } else round(value, 6)
                        )
                        for key, value in metrics.items()
                    },
                }
                append_csv(executions_path, execution_fields, execution_row)
                update_aggregated_csv(executions_path, aggregated_path)

                print(
                    f"[{scenario_number:02d}/{total_scenarios}] "
                    f"{core_count:2d} núcleos | "
                    f"{attack_count:4d} anormais | "
                    f"rep. {repetition} | "
                    f"disponibilidade legítima: "
                    f"{metrics['legitimate_availability_pct']:.2f}% | "
                    f"throughput: {metrics['throughput_req_s']:.2f} req/s"
                )

    print("\nConcluído. Arquivos gerados:")
    print(f" - {requests_path}")
    print(f" - {executions_path}")
    print(f" - {aggregated_path}")
    if not args.no_plots:
        plots_dir = output_dir / "graficos"
        saved = generate_plots(executions_path, plots_dir)
        if saved:
            print(f" - {plots_dir} ({len(saved)} arquivos PNG/PDF)")

    print("\nObservação: os resultados são de um modelo sintético, não de um")
    print("benchmark físico nem de um ataque real. Ajuste e documente os")
    print("parâmetros antes de interpretar os resultados da pesquisa.")


if __name__ == "__main__":
    main()
