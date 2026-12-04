#!/usr/bin/env python3
"""Orquestra a matriz de cenários do experimento CVE-2011-4885.

Estágios:
    calibration  custo de uma requisição vs K, em 1 P-core e 1 E-core
    main         disponibilidade vs núcleos e conexões de ataque (5.3.8)
    fix          5.3.8 vs 5.3.9 com o mesmo número de conexões
    fix_rate     5.3.8 vs 5.3.9 com a mesma taxa de ataque (open-loop)
    ablation     5.3.9 com max_input_vars padrão vs elevado (100000)
    quick        piloto curto para validar o harness

Exemplos:
    python run_matrix.py --stage quick
    python run_matrix.py --stage main --reps 5 --duration 30
    python run_matrix.py --stage all --dry-run
"""
from __future__ import annotations

import argparse

import config
from run_scenario import calibrate, run_scenario

CALIBRATION_KS = [500, 1000, 2000, 4000, 8000, 16000, 32000]
MAIN_TOPOLOGIES = ["1p", "2p", "4p", "8p", "8p_ht", "8e", "4p4e"]
MAIN_ATTACKERS = [0, 2, 4, 8, 16, 32]
MAIN_K = 32000
FIX_TOPOLOGIES = ["4p", "8p"]
FIX_ATTACKERS = [0, 8, 16, 32]
FIX_RATES = [2, 4, 8, 16]
FIX_VERSIONS = ["5.3.8", "5.3.9"]


def build_plan(stage: str, reps: int, duration: float) -> dict:
    plan: dict = {"calibration": [], "scenarios": []}

    if stage in {"calibration", "all", "quick"}:
        if stage == "quick":
            plan["calibration"] = [
                ("5.3.8", "1p", [1000, 4000, 16000], 2),
                ("5.3.8", "1e", [1000, 4000, 16000], 2),
            ]
        else:
            plan["calibration"] = [
                ("5.3.8", "1p", CALIBRATION_KS, 5),
                ("5.3.8", "1e", CALIBRATION_KS, 5),
            ]

    if stage in {"main", "all"}:
        for topology in MAIN_TOPOLOGIES:
            for attackers in MAIN_ATTACKERS:
                plan["scenarios"].append(
                    ("5.3.8", topology, MAIN_K, attackers, None, reps, duration)
                )

    if stage in {"fix", "all"}:
        for version in FIX_VERSIONS:
            for topology in FIX_TOPOLOGIES:
                for attackers in FIX_ATTACKERS:
                    plan["scenarios"].append(
                        (version, topology, MAIN_K, attackers, None, reps, duration)
                    )

    if stage in {"fix_rate", "all"}:
        for version in FIX_VERSIONS:
            for rate in FIX_RATES:
                plan["scenarios"].append(
                    (version, "8p", MAIN_K, 0, rate, reps, duration)
                )

    if stage in {"ablation", "all"}:
        plan["calibration"] += [
            ("5.3.9", "1p", [MAIN_K], 5),
            ("5.3.9-100k", "1p", [MAIN_K], 5),
        ]
        for version in ["5.3.9-100k"]:
            for attackers in [0, 8, 32]:
                plan["scenarios"].append(
                    (version, "8p", MAIN_K, attackers, None, reps, duration)
                )

    if stage == "quick":
        for topology in ["1p", "8p"]:
            for attackers in [0, 8, 32]:
                plan["scenarios"].append(
                    ("5.3.8", topology, 16000, attackers, None, 1, 5)
                )
        for attackers in [0, 32]:
            plan["scenarios"].append(
                ("5.3.9", "8p", 16000, attackers, None, 1, 5)
            )
        for version in FIX_VERSIONS:
            plan["scenarios"].append(
                (version, "8p", 16000, 0, 8.0, 1, 5)
            )

    return plan


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stage",
        choices=["calibration", "main", "fix", "fix_rate", "ablation",
                 "quick", "all"],
        default="quick",
    )
    parser.add_argument("--reps", type=int, default=config.DEFAULT_REPS)
    parser.add_argument("--duration", type=float, default=config.DEFAULT_DURATION)
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    plan = build_plan(args.stage, args.reps, args.duration)
    total = len(plan["scenarios"]) + sum(
        len(ks) * reps for _, _, ks, reps in plan["calibration"]
    )
    print(f"estágio={args.stage} cenários={total}")

    if args.dry_run:
        for version, topology, ks, reps in plan["calibration"]:
            print(f"  calibração {version} {topology} K={ks} reps={reps}")
        for version, topology, k, attackers, rate, reps, duration in plan["scenarios"]:
            mode = f"taxa={rate:g}/s" if rate else f"atacantes={attackers}"
            print(
                f"  cenário {version} {topology} K={k} {mode} "
                f"reps={reps} duração={duration}s"
            )
        return

    done = 0
    for version, topology, ks, reps in plan["calibration"]:
        print(f"\n=== calibração {version} {topology} ===")
        calibrate(version, topology, ks, reps, args.port)
        done += len(ks) * reps
        print(f"progresso: {done}/{total}")

    for version, topology, k, attackers, rate, reps, duration in plan["scenarios"]:
        print(
            f"\n=== {version} {topology} K={k} "
            f"{'taxa=' + str(rate) if rate else 'atacantes=' + str(attackers)} ==="
        )
        for rep in range(1, reps + 1):
            run_scenario(
                version, topology, k, attackers,
                config.DEFAULT_LEGIT_RATE, duration, rep,
                config.DEFAULT_WARMUP, args.port,
                attack_rate=rate,
            )
            done += 1
            print(f"progresso: {done}/{total}")


if __name__ == "__main__":
    main()
