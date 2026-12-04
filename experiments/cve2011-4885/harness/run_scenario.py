#!/usr/bin/env python3
"""Executa um cenário (ou uma calibração) do experimento CVE-2011-4885.

Exemplos:
    python run_scenario.py --version 5.3.8 --topology 8p \
        --k 16000 --attackers 32 --legit-rate 20 --duration 20

    python run_scenario.py --version 5.3.8 --topology 1p \
        --calibrate --k 16000 --reps 10
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "payload"))

import config  # noqa: E402
from gen_payload import build_body  # noqa: E402
from loadgen import LoadGenerator, post  # noqa: E402
from topologies import TOPOLOGIES, parse_cpus, resolve  # noqa: E402

RAW_FIELDS = [
    "scenario_id", "version", "topology", "cpuset", "workers", "k",
    "attackers", "attack_rate", "legit_rate", "duration_s", "rep", "kind",
    "scheduled_at", "started_at", "finished_at", "latency_ms",
    "status", "http_code", "response",
]

CALIBRATION_FIELDS = [
    "version", "topology", "cpuset", "workers", "k", "rep",
    "body_bytes", "latency_ms", "status", "http_code", "response",
]


def _docker(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], check=check, capture_output=True, text=True
    )


def start_container(
    name: str,
    image: str,
    cpuset: str,
    workers: int,
    port: int,
    extra_env: dict[str, str] | None = None,
) -> None:
    _docker(["rm", "-f", name], check=False)
    env_args = ["-e", f"WORKERS={workers}"]
    for key, value in (extra_env or {}).items():
        env_args += ["-e", f"{key}={value}"]
    _docker(
        [
            "run", "-d", "--name", name,
            "--cpuset-cpus", cpuset,
            *env_args,
            "-p", f"{port}:80",
            image,
        ]
    )


def _extra_env(version: str) -> dict[str, str] | None:
    """Ablação da correção: 5.3.9 com max_input_vars elevado."""
    if version.endswith("-100k"):
        return {"MAX_INPUT_VARS": "100000"}
    return None


def stop_container(name: str) -> None:
    _docker(["rm", "-f", name], check=False)


def wait_ready(port: int, timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    last_error = "sem resposta"
    while time.time() < deadline:
        try:
            reply = post("127.0.0.1", port, b"a=1", timeout=2.0, kind="probe")
            if reply.status == "ok":
                return
            last_error = reply.status
        except Exception as exc:  # noqa: BLE001
            last_error = type(exc).__name__
        time.sleep(0.5)
    raise RuntimeError(f"servidor não ficou pronto na porta {port}: {last_error}")


def read_cpu_usec(name: str) -> int | None:
    """Lê o tempo de CPU acumulado do contêiner (cgroup v2 ou v1)."""
    result = _docker(
        [
            "exec", name, "sh", "-c",
            "cat /sys/fs/cgroup/cpu.stat 2>/dev/null || "
            "cat /sys/fs/cgroup/cpuacct/cpuacct.usage 2>/dev/null",
        ],
        check=False,
    )
    text = (result.stdout or "").strip()
    if not text:
        return None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "usage_usec":
            return int(parts[1])
    # cgroup v1: cpuacct.usage em nanossegundos.
    if text.isdigit():
        return int(text) // 1000
    return None


def pin_load_generator(cpus: str) -> None:
    """Evita que o gerador de carga dispute CPU com o servidor medido."""
    try:
        os.sched_setaffinity(0, parse_cpus(cpus))
    except (AttributeError, OSError) as exc:
        print(f"aviso: não foi possível fixar o gerador em {cpus}: {exc}")


def _append_csv(path: Path, fields: list[str], row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        if needs_header:
            writer.writeheader()
        writer.writerow(row)


def run_scenario(
    version: str,
    topology: str,
    k: int,
    attackers: int,
    legit_rate: float,
    duration: float,
    rep: int,
    warmup: float,
    port: int,
    keep: bool = False,
    attack_rate: float | None = None,
) -> dict:
    topo = resolve(topology)
    image = config.IMAGES[version]
    mode = f"rate{attack_rate:g}" if attack_rate else f"a{attackers}"
    scenario_id = f"{version}-{topology}-k{k}-{mode}-r{rep}"
    name = f"cve20114885-{scenario_id}"

    attack_body = build_body(k)
    legit_body = b"a=1"
    started_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    start_container(
        name, image, topo.cpuset, topo.workers, port,
        extra_env=_extra_env(version),
    )
    try:
        wait_ready(port)
        pin_load_generator(topo.load_cpus)
        cpu_holder = {"start": read_cpu_usec(name), "end": None}

        def mark_measure_start() -> None:
            # A CPU do aquecimento não entra na utilização medida.
            cpu_holder["start"] = read_cpu_usec(name)

        def mark_measure_end() -> None:
            # Lê antes de drenar as requisições em voo.
            cpu_holder["end"] = read_cpu_usec(name)

        generator = LoadGenerator(
            "127.0.0.1", port, legit_body, attack_body,
            legit_timeout=2.0, attack_timeout=10.0,
        )
        results = generator.run(
            legit_rate, attackers, duration, warmup,
            on_measure_start=mark_measure_start,
            on_measure_end=mark_measure_end,
            attack_rate=attack_rate,
        )

        cpu_start = cpu_holder["start"]
        cpu_end = cpu_holder["end"]
    finally:
        if not keep:
            stop_container(name)

    raw_path = config.RAW_DIR / f"{scenario_id}.csv"
    config.RAW_DIR.mkdir(parents=True, exist_ok=True)
    with raw_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=RAW_FIELDS)
        writer.writeheader()
        for result in results:
            row = result.as_row()
            writer.writerow(
                {
                    "scenario_id": scenario_id,
                    "version": version,
                    "topology": topology,
                    "cpuset": topo.cpuset,
                    "workers": topo.workers,
                    "k": k,
                    "attackers": attackers,
                    "attack_rate": "" if attack_rate is None else attack_rate,
                    "legit_rate": legit_rate,
                    "duration_s": duration,
                    "rep": rep,
                    **row,
                }
            )

    legit = [r for r in results if r.kind == "legit"]
    legit_ok = [r for r in legit if r.status == "ok"]
    meta = {
        "scenario_id": scenario_id,
        "version": version,
        "topology": topology,
        "cpuset": topo.cpuset,
        "workers": topo.workers,
        "k": k,
        "attackers": attackers,
        "attack_rate": attack_rate,
        "legit_rate": legit_rate,
        "duration_s": duration,
        "rep": rep,
        "warmup_s": warmup,
        "started_iso": started_iso,
        "image": image,
        "cpu_usec_start": cpu_start,
        "cpu_usec_end": cpu_end,
        "cpu_usec": (cpu_end - cpu_start) if (cpu_start and cpu_end) else None,
        "legit_total": len(legit),
        "legit_ok": len(legit_ok),
        "legit_availability_pct": (
            100.0 * len(legit_ok) / len(legit) if legit else 0.0
        ),
    }
    (config.RAW_DIR / f"{scenario_id}.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(
        f"{scenario_id}: legítimas {len(legit_ok)}/{len(legit)} "
        f"({meta['legit_availability_pct']:.1f}%), "
        f"CPU {meta['cpu_usec']} us"
    )
    return meta


def calibrate(
    version: str,
    topology: str,
    ks: list[int],
    reps: int,
    port: int,
    keep: bool = False,
) -> None:
    topo = resolve(topology)
    image = config.IMAGES[version]
    name = f"cve20114885-cal-{version}-{topology}"
    start_container(
        name, image, topo.cpuset, topo.workers, port,
        extra_env=_extra_env(version),
    )
    try:
        wait_ready(port)
        for k in ks:
            body = build_body(k)
            for rep in range(1, reps + 1):
                result = post(
                    "127.0.0.1", port, body, timeout=300.0, kind="calibration"
                )
                _append_csv(
                    config.CALIBRATION_CSV,
                    CALIBRATION_FIELDS,
                    {
                        "version": version,
                        "topology": topology,
                        "cpuset": topo.cpuset,
                        "workers": topo.workers,
                        "k": k,
                        "rep": rep,
                        "body_bytes": len(body),
                        "latency_ms": round(result.latency_ms, 3),
                        "status": result.status,
                        "http_code": result.http_code,
                        "response": result.response,
                    },
                )
                print(
                    f"calibração {version} {topology} K={k} rep={rep}: "
                    f"{result.latency_ms:.1f} ms ({result.status})"
                )
    finally:
        if not keep:
            stop_container(name)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=sorted(config.IMAGES), default="5.3.8")
    parser.add_argument("--topology", choices=sorted(TOPOLOGIES), default="8p")
    parser.add_argument("--k", type=int, default=config.DEFAULT_K)
    parser.add_argument("--attackers", type=int, default=0)
    parser.add_argument(
        "--attack-rate", type=float, default=None,
        help="ataque open-loop em req/s; se omitido, usa --attackers conexões",
    )
    parser.add_argument("--legit-rate", type=float, default=config.DEFAULT_LEGIT_RATE)
    parser.add_argument("--duration", type=float, default=config.DEFAULT_DURATION)
    parser.add_argument("--rep", type=int, default=1)
    parser.add_argument("--warmup", type=float, default=config.DEFAULT_WARMUP)
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    parser.add_argument("--keep", action="store_true", help="não remove o contêiner")
    parser.add_argument("--calibrate", action="store_true")
    parser.add_argument("--reps", type=int, default=10, help="repetições da calibração")
    parser.add_argument(
        "--ks", type=int, nargs="+", default=None,
        help="lista de K para calibração (padrão: só --k)",
    )
    args = parser.parse_args()

    if args.calibrate:
        calibrate(
            args.version,
            args.topology,
            args.ks or [args.k],
            args.reps,
            args.port,
            args.keep,
        )
    else:
        run_scenario(
            args.version,
            args.topology,
            args.k,
            args.attackers,
            args.legit_rate,
            args.duration,
            args.rep,
            args.warmup,
            args.port,
            args.keep,
            attack_rate=args.attack_rate,
        )


if __name__ == "__main__":
    main()
