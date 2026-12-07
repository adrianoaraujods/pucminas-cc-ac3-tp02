#!/usr/bin/env python3
"""Agrega os resultados brutos e gera as figuras do artigo.

Uso:
    python analyze.py
    python analyze.py --no-plots

Lê `results/raw/*.csv` e `results/raw/*.json`, escreve
`results/summary.csv`, `results/summary_aggregated.csv` e, se o
matplotlib estiver instalado, `results/figures/*.png|pdf`.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

import config

SUMMARY_FIELDS = [
    "scenario_id", "version", "topology", "cpuset", "workers", "k",
    "attackers", "attack_rate", "legit_rate", "duration_s", "rep",
    "legit_total", "legit_ok", "legit_availability_pct", "legit_p50_ms",
    "legit_p95_ms", "legit_p99_ms", "legit_goodput_rps", "attack_total",
    "attack_ok", "attack_rps", "cpu_util_pct",
]

AGG_FIELDS = [
    "version", "topology", "k", "attackers", "attack_rate", "reps",
    "availability_mean", "availability_std",
    "p95_mean", "p95_std", "goodput_mean", "goodput_std",
    "attack_rps_mean", "cpu_util_mean", "cpu_util_std",
]


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * p / 100.0
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def summarize() -> list[dict]:
    rows: list[dict] = []
    for csv_path in sorted(config.RAW_DIR.glob("*.csv")):
        data = read_csv(csv_path)
        if not data:
            continue
        meta_path = csv_path.with_suffix(".json")
        meta = (
            json.loads(meta_path.read_text(encoding="utf-8"))
            if meta_path.exists() else {}
        )
        first = data[0]
        legit = [row for row in data if row["kind"] == "legit"]
        attack = [row for row in data if row["kind"] == "attack"]
        legit_ok = [row for row in legit if row["status"] == "ok"]
        attack_ok = [row for row in attack if row["status"] == "ok"]
        latencies = [float(row["latency_ms"]) for row in legit_ok]
        duration = float(first["duration_s"])
        workers = int(first["workers"])
        cpu_usec = meta.get("cpu_usec")
        cpu_util = (
            100.0 * cpu_usec / (duration * 1_000_000 * workers)
            if cpu_usec else None
        )
        rows.append(
            {
                "scenario_id": first["scenario_id"],
                "version": first["version"],
                "topology": first["topology"],
                "cpuset": first["cpuset"],
                "workers": workers,
                "k": int(first["k"]),
                "attackers": int(first["attackers"]),
                "attack_rate": (
                    float(first["attack_rate"]) if first.get("attack_rate") else None
                ),
                "legit_rate": float(first["legit_rate"]),
                "duration_s": duration,
                "rep": int(first["rep"]),
                "legit_total": len(legit),
                "legit_ok": len(legit_ok),
                "legit_availability_pct": (
                    100.0 * len(legit_ok) / len(legit) if legit else 0.0
                ),
                "legit_p50_ms": percentile(latencies, 50),
                "legit_p95_ms": percentile(latencies, 95),
                "legit_p99_ms": percentile(latencies, 99),
                "legit_goodput_rps": len(legit_ok) / duration if duration else 0.0,
                "attack_total": len(attack),
                "attack_ok": len(attack_ok),
                "attack_rps": len(attack_ok) / duration if duration else 0.0,
                "cpu_util_pct": cpu_util,
            }
        )
    write_csv(config.SUMMARY_CSV, SUMMARY_FIELDS, rows)
    return rows


def aggregate(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for row in rows:
        groups[
            (row["version"], row["topology"], row["k"], row["attackers"],
             row["attack_rate"])
        ].append(row)

    def mean_std(values: list[float | None]) -> tuple[float, float]:
        clean = [value for value in values if value is not None]
        if not clean:
            return 0.0, 0.0
        if len(clean) == 1:
            return clean[0], 0.0
        return statistics.mean(clean), statistics.stdev(clean)

    out: list[dict] = []
    for (version, topology, k, attackers, attack_rate), group in sorted(
        groups.items(), key=lambda item: [str(part) for part in item[0]]
    ):
        availability = mean_std([r["legit_availability_pct"] for r in group])
        p95 = mean_std([r["legit_p95_ms"] for r in group])
        goodput = mean_std([r["legit_goodput_rps"] for r in group])
        attack_rps = mean_std([r["attack_rps"] for r in group])
        cpu = mean_std([r["cpu_util_pct"] for r in group])
        out.append(
            {
                "version": version,
                "topology": topology,
                "k": k,
                "attackers": attackers,
                "attack_rate": "" if attack_rate is None else attack_rate,
                "reps": len(group),
                "availability_mean": round(availability[0], 3),
                "availability_std": round(availability[1], 3),
                "p95_mean": round(p95[0], 3),
                "p95_std": round(p95[1], 3),
                "goodput_mean": round(goodput[0], 3),
                "goodput_std": round(goodput[1], 3),
                "attack_rps_mean": round(attack_rps[0], 3),
                "cpu_util_mean": round(cpu[0], 3),
                "cpu_util_std": round(cpu[1], 3),
            }
        )
    write_csv(config.SUMMARY_AGG_CSV, AGG_FIELDS, out)
    return out


def _setup_matplotlib():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        return plt
    except ImportError:
        print("matplotlib não instalado: figuras não geradas.")
        return None


def _version_label(version: str) -> str:
    if version.endswith("-100k"):
        return f"PHP {version[:-4]} (limite 100k)"
    return f"PHP {version}"


def plots(aggregated: list[dict]) -> None:
    plt = _setup_matplotlib()
    if plt is None:
        return
    plt.rcParams.update(
        {
            "font.size": 10,
            "axes.grid": True,
            "grid.alpha": 0.3,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "pdf.fonttype": 42,
        }
    )
    config.FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    markers = ["o", "s", "^", "D", "v", "P", "X", "*"]
    linestyles = ["-", "--", "-.", ":"]

    def save(figure, name: str) -> None:
        figure.tight_layout()
        for extension in ("png", "pdf"):
            figure.savefig(
                config.FIGURES_DIR / f"{name}.{extension}",
                dpi=300,
                bbox_inches="tight",
            )
        plt.close(figure)

    # 1) Custo de calibração vs K (log-log).
    if config.CALIBRATION_CSV.exists():
        cal = read_csv(config.CALIBRATION_CSV)
        grouped: dict[tuple[str, int], list[float]] = defaultdict(list)
        for row in cal:
            if row["status"] == "ok" and row["version"] == "5.3.8":
                grouped[(row["topology"], int(row["k"]))].append(
                    float(row["latency_ms"])
                )
        if grouped:
            figure, axis = plt.subplots(figsize=(6.0, 3.8))
            for index, topology in enumerate(sorted({key[0] for key in grouped})):
                points = sorted(
                    (k, statistics.mean(values))
                    for (topo, k), values in grouped.items()
                    if topo == topology
                )
                axis.plot(
                    [p[0] for p in points], [p[1] for p in points],
                    marker=markers[index % len(markers)],
                    linestyle=linestyles[index % len(linestyles)],
                    label=topology,
                )
            axis.set_xscale("log")
            axis.set_yscale("log")
            axis.set_xlabel("Parâmetros colidentes (K)")
            axis.set_ylabel("Tempo de resposta (ms)")
            axis.legend(frameon=False)
            save(figure, "fig1_custo_vs_k")

    # K usado no estágio principal: o maior K observado nos cenários sem taxa.
    closed = [row for row in aggregated if not row["attack_rate"]]
    main_k = max((row["k"] for row in closed), default=0)

    # 2-4) Métricas vs atacantes, uma curva por topologia (5.3.8, K principal).
    main = [
        row for row in closed
        if row["version"] == "5.3.8" and row["k"] == main_k
    ]
    topologies = sorted({row["topology"] for row in main})
    attack_levels = sorted({row["attackers"] for row in main})
    for name, metric, label in (
        ("fig2_disponibilidade", "availability_mean",
         "Disponibilidade legítima (%)"),
        ("fig3_p95", "p95_mean", "Latência legítima p95 (ms)"),
        ("fig4_goodput", "goodput_mean", "Goodput legítimo (req/s)"),
        ("fig5_cpu", "cpu_util_mean", "Utilização de CPU (%)"),
    ):
        if not main:
            break
        figure, axis = plt.subplots(figsize=(6.0, 3.8))
        for index, topology in enumerate(topologies):
            points = sorted(
                (
                    attack_levels.index(row["attackers"]),
                    row[metric],
                    row.get(f"{metric.replace('_mean', '_std')}", 0.0),
                )
                for row in main if row["topology"] == topology
                and (metric != "p95_mean" or row["availability_mean"] > 0)
            )
            axis.errorbar(
                [p[0] for p in points], [p[1] for p in points],
                yerr=[p[2] for p in points],
                marker=markers[index % len(markers)],
                linestyle=linestyles[index % len(linestyles)],
                capsize=2, elinewidth=0.8,
                label=topology,
            )
        axis.set_xticks(
            range(len(attack_levels)), [str(a) for a in attack_levels]
        )
        axis.set_xlabel("Conexões de ataque concorrentes")
        axis.set_ylabel(label)
        if metric == "availability_mean":
            axis.set_ylim(-3, 105)
        elif metric == "p95_mean":
            axis.axhline(2000.0, color="black", linewidth=0.8,
                         linestyle="--")
            axis.text(0.02, 2060.0, "timeout = 2 s", fontsize=8)
            axis.set_ylim(bottom=0, top=2150)
        else:
            axis.set_ylim(bottom=0)
        axis.legend(frameon=False, fontsize=8, loc="center left",
                    bbox_to_anchor=(1.01, 0.5))
        save(figure, name)

    # 5) 5.3.8 vs 5.3.9 em 8p (ataque closed-loop, K principal).
    fix = [
        row for row in closed
        if row["k"] == main_k and row["topology"] == "8p"
    ]
    if fix:
        figure, axis = plt.subplots(figsize=(6.0, 3.8))
        fix_levels = sorted({row["attackers"] for row in fix})
        for index, version in enumerate(sorted({row["version"] for row in fix})):
            points = sorted(
                (fix_levels.index(row["attackers"]), row["availability_mean"])
                for row in fix if row["version"] == version
            )
            axis.plot(
                [p[0] for p in points], [p[1] for p in points],
                marker=markers[index % len(markers)],
                linestyle=linestyles[index % len(linestyles)],
                label=_version_label(version),
            )
        axis.set_xticks(
            range(len(fix_levels)), [str(a) for a in fix_levels]
        )
        axis.set_xlabel("Conexões de ataque concorrentes")
        axis.set_ylabel("Disponibilidade legítima (%)")
        axis.set_ylim(-3, 105)
        axis.legend(frameon=False)
        save(figure, "fig6_correcao")

    # 6) Mapa de calor topologia x atacantes.
    if main:
        attackers = sorted({row["attackers"] for row in main})
        matrix = [
            [
                next(
                    (
                        row["availability_mean"] for row in main
                        if row["topology"] == topology
                        and row["attackers"] == attack
                    ),
                    0.0,
                )
                for attack in attackers
            ]
            for topology in topologies
        ]
        figure, axis = plt.subplots(figsize=(6.0, 3.8))
        image = axis.imshow(matrix, cmap="viridis", vmin=0, vmax=100,
                            aspect="auto")
        axis.set_xticks(range(len(attackers)), [str(a) for a in attackers])
        axis.set_yticks(range(len(topologies)), topologies)
        axis.set_xlabel("Conexões de ataque concorrentes")
        axis.set_ylabel("Topologia")
        axis.grid(False)
        for i, line in enumerate(matrix):
            for j, value in enumerate(line):
                axis.text(j, i, f"{value:.0f}", ha="center", va="center",
                          color="white" if value < 60 else "black", fontsize=7)
        figure.colorbar(image, ax=axis, label="Disponibilidade (%)")
        save(figure, "fig7_mapa_disponibilidade")

    # 8) Colapso normalizado: disponibilidade vs carga oferecida / capacidade.
    if main:
        peak: dict[str, float] = {}
        for topology in topologies:
            candidates = [
                row["attack_rps_mean"] for row in main
                if row["topology"] == topology and row["attackers"] > 0
            ]
            if candidates and max(candidates) > 0:
                peak[topology] = max(candidates)
        if len(peak) >= 2:
            figure, axis = plt.subplots(figsize=(6.0, 3.8))
            timeout_s = 2.0
            for index, topology in enumerate(topologies):
                if topology not in peak:
                    continue
                # Atraso de fila estimado: N conexões em voo, cada uma
                # custando c = workers/peak segundos de CPU, divididas entre
                # os workers. Normalizado pelo timeout legítimo.
                points = sorted(
                    (
                        row["attackers"] / (peak[topology] * timeout_s),
                        row["availability_mean"],
                    )
                    for row in main
                    if row["topology"] == topology and row["attackers"] > 0
                )
                axis.plot(
                    [p[0] for p in points], [p[1] for p in points],
                    marker=markers[index % len(markers)],
                    linestyle=linestyles[index % len(linestyles)],
                    label=topology,
                )
            axis.axvline(1.0, color="black", linewidth=0.8, linestyle="--")
            axis.set_xscale("log")
            axis.set_xlabel("Atraso de fila estimado / timeout")
            axis.set_ylabel("Disponibilidade legítima (%)")
            axis.set_ylim(-3, 105)
            axis.legend(frameon=False, fontsize=8, loc="center left",
                        bbox_to_anchor=(1.01, 0.5))
            save(figure, "fig9_colapso_normalizado")

    # 7) Disponibilidade vs taxa de ataque open-loop (5.3.8 vs 5.3.9, 8p).
    rate_rows = [row for row in aggregated if row["attack_rate"]]
    if rate_rows:
        figure, axis = plt.subplots(figsize=(6.0, 3.8))
        for index, version in enumerate(
            sorted({row["version"] for row in rate_rows})
        ):
            points = sorted(
                (row["attack_rate"], row["availability_mean"])
                for row in rate_rows if row["version"] == version
            )
            axis.plot(
                [p[0] for p in points], [p[1] for p in points],
                marker=markers[index % len(markers)],
                linestyle=linestyles[index % len(linestyles)],
                label=_version_label(version),
            )
        axis.set_xscale("log")
        axis.set_xlabel("Taxa de ataque oferecida (req/s)")
        axis.set_ylabel("Disponibilidade legítima (%)")
        axis.set_ylim(-3, 105)
        axis.legend(frameon=False)
        save(figure, "fig8_taxa")


def calibration_summary() -> list[dict]:
    """Média e desvio do custo de uma requisição por topologia e K."""
    if not config.CALIBRATION_CSV.exists():
        return []
    rows = read_csv(config.CALIBRATION_CSV)
    grouped: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for row in rows:
        if row["status"] == "ok":
            grouped[(row["version"], row["topology"], int(row["k"]))].append(
                float(row["latency_ms"])
            )
    out = []
    for (version, topology, k), values in sorted(grouped.items()):
        out.append(
            {
                "version": version,
                "topology": topology,
                "k": k,
                "n": len(values),
                "mean_ms": statistics.mean(values),
                "sd_ms": statistics.stdev(values) if len(values) > 1 else 0.0,
            }
        )
    write_csv(
        config.RESULTS_DIR / "calibration_summary.csv",
        ["version", "topology", "k", "n", "mean_ms", "sd_ms"],
        [
            {
                "version": row["version"],
                "topology": row["topology"],
                "k": row["k"],
                "n": row["n"],
                "mean_ms": f"{row['mean_ms']:.3f}",
                "sd_ms": f"{row['sd_ms']:.3f}",
            }
            for row in out
        ],
    )
    return out


def calibration_fit() -> list[dict]:
    """Ajusta custo(K) = a*K^2 + b*K por topologia e calcula o fator E/P."""
    if not config.CALIBRATION_CSV.exists():
        return []
    rows = read_csv(config.CALIBRATION_CSV)
    grouped: dict[str, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row["status"] != "ok" or row["version"] != "5.3.8":
            continue
        grouped[row["topology"]][int(row["k"])].append(float(row["latency_ms"]))

    try:
        import numpy as np
    except ImportError:
        print("numpy não instalado: ajuste da calibração não gerado.")
        return []

    out: list[dict] = []
    for topology, points in sorted(grouped.items()):
        if len(points) < 3:
            # O ajuste a*K^2 + b*K precisa de pelo menos tres valores de K.
            continue
        ks = np.array(sorted(points), dtype=float)
        ys = np.array([statistics.mean(points[int(k)]) for k in ks])
        design = np.column_stack([ks**2, ks])
        coefficients, *_ = np.linalg.lstsq(design, ys, rcond=None)
        predicted = design @ coefficients
        residual = float(((ys - predicted) ** 2).sum())
        total = float(((ys - ys.mean()) ** 2).sum())
        r2 = 1.0 - residual / total if total else 1.0
        out.append(
            {
                "topology": topology,
                "a_ms_per_k2": coefficients[0],
                "b_ms_per_k": coefficients[1],
                "r2": r2,
                "points": len(ks),
            }
        )
    write_csv(
        config.RESULTS_DIR / "calibration_fit.csv",
        ["topology", "a_ms_per_k2", "b_ms_per_k", "r2", "points"],
        [
            {
                "topology": row["topology"],
                "a_ms_per_k2": f"{row['a_ms_per_k2']:.6g}",
                "b_ms_per_k": f"{row['b_ms_per_k']:.6g}",
                "r2": f"{row['r2']:.5f}",
                "points": row["points"],
            }
            for row in out
        ],
    )
    return out


def capacity(aggregated: list[dict], rows: list[dict], main_k: int) -> list[dict]:
    """Vazão de ataque saturada por topologia e custo implícito por requisição."""
    out: list[dict] = []
    for topology in sorted({row["topology"] for row in aggregated}):
        candidates = [
            row for row in aggregated
            if row["version"] == "5.3.8"
            and row["topology"] == topology
            and row["k"] == main_k
            and not row["attack_rate"]
            and row["attackers"] > 0
        ]
        if not candidates:
            continue
        # A vazão de ataque cresce até a saturação e depois cai (timeouts);
        # o pico é a melhor estimativa da capacidade de serviço. Preferimos
        # execuções em que o servidor ainda atendia a carga legítima, para
        # não confundir saturação com colapso.
        healthy = [row for row in candidates if row["availability_mean"] > 0]
        pool = healthy or candidates
        saturated = max(pool, key=lambda row: row["attack_rps_mean"])
        attack_rps = saturated["attack_rps_mean"]
        workers = next(
            (
                row["workers"] for row in rows
                if row["topology"] == topology and row["k"] == main_k
            ),
            0,
        )
        cost_s = workers / attack_rps if attack_rps else None
        out.append(
            {
                "topology": topology,
                "workers": workers,
                "attackers": saturated["attackers"],
                "attack_rps": attack_rps,
                "cost_s_per_request": cost_s,
                "availability_pct": saturated["availability_mean"],
            }
        )
    write_csv(
        config.RESULTS_DIR / "capacity.csv",
        ["topology", "workers", "attackers", "attack_rps",
         "cost_s_per_request", "availability_pct"],
        [
            {
                **row,
                "attack_rps": f"{row['attack_rps']:.3f}",
                "cost_s_per_request": (
                    f"{row['cost_s_per_request']:.4f}"
                    if row["cost_s_per_request"] else ""
                ),
                "availability_pct": f"{row['availability_pct']:.1f}",
            }
            for row in out
        ],
    )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()

    rows = summarize()
    aggregated = aggregate(rows)
    closed = [row for row in rows if not row["attack_rate"]]
    main_k = max((row["k"] for row in closed), default=0)
    fits = calibration_fit()
    summary = calibration_summary()
    caps = capacity(aggregated, rows, main_k)
    print(f"{len(rows)} execuções, {len(aggregated)} cenários agregados")
    print(f" - {config.SUMMARY_CSV}")
    print(f" - {config.SUMMARY_AGG_CSV}")
    if fits:
        print(" - " + str(config.RESULTS_DIR / "calibration_fit.csv"))
    if summary:
        print(" - " + str(config.RESULTS_DIR / "calibration_summary.csv"))
    if caps:
        print(" - " + str(config.RESULTS_DIR / "capacity.csv"))
    if not args.no_plots:
        plots(aggregated)
        print(f" - {config.FIGURES_DIR}")


if __name__ == "__main__":
    main()
