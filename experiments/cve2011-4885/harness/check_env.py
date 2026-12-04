#!/usr/bin/env python3
"""Verifica se o mapeamento de P-cores/E-cores do host bate com topologies.py.

Duas fontes de classificação, em ordem:
  1. /sys/.../topology/core_type (Linux 5.16+): 1 = P-core, 0 = E-core;
  2. frequência máxima do cpufreq: o cluster de maior frequência é o dos
     P-cores.

Também confere que os cpusets de `topologies.py` selecionam apenas CPUs do
tipo declarado e que `8p` usa um thread por núcleo físico.

Uso:
    python check_env.py
"""
from __future__ import annotations

import sys
from pathlib import Path

from topologies import TOPOLOGIES, parse_cpus

CPU_ROOT = Path("/sys/devices/system/cpu")


def read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def cpu_kind_from_sysfs(cpu: int) -> str | None:
    value = read(CPU_ROOT / f"cpu{cpu}" / "topology" / "core_type")
    if value is None:
        return None
    return {"1": "P", "0": "E"}.get(value)


def cpu_max_freq(cpu: int) -> int | None:
    text = read(CPU_ROOT / f"cpu{cpu}" / "cpufreq" / "cpuinfo_max_freq")
    return int(text) if text and text.isdigit() else None


def siblings(cpu: int) -> set[int]:
    text = read(CPU_ROOT / f"cpu{cpu}" / "topology" / "thread_siblings_list")
    return parse_cpus(text) if text else {cpu}


def classify(cpus: list[int]) -> dict[int, str] | None:
    kinds = {cpu: cpu_kind_from_sysfs(cpu) for cpu in cpus}
    if all(kind is not None for kind in kinds.values()):
        print("classificação por core_type")
        return kinds  # type: ignore[return-value]

    freqs = {cpu: cpu_max_freq(cpu) for cpu in cpus}
    known = {cpu: freq for cpu, freq in freqs.items() if freq is not None}
    if len(known) != len(cpus):
        return None
    values = sorted(set(known.values()))
    if len(values) < 2:
        return None
    threshold = (values[0] + values[-1]) / 2
    print(
        "classificação por cpuinfo_max_freq "
        f"(P >= {threshold/1000:.0f} MHz, E < {threshold/1000:.0f} MHz)"
    )
    return {cpu: ("P" if freq >= threshold else "E") for cpu, freq in known.items()}


def main() -> int:
    cpus = sorted(
        int(path.name[3:])
        for path in CPU_ROOT.glob("cpu[0-9]*")
        if path.name[3:].isdigit()
    )
    if not cpus:
        print("nenhuma CPU encontrada em", CPU_ROOT)
        return 1

    kinds = classify(cpus)
    if kinds is None:
        print(
            "aviso: não foi possível distinguir P-cores de E-cores neste "
            "kernel; verifique topologies.py manualmente."
        )
        return 2

    p_cores = [cpu for cpu, kind in kinds.items() if kind == "P"]
    e_cores = [cpu for cpu, kind in kinds.items() if kind == "E"]
    print(f"CPUs: {len(cpus)}; P-cores (threads): {p_cores}; E-cores: {e_cores}")

    problems = 0
    for name, topology in TOPOLOGIES.items():
        selected = parse_cpus(topology.cpuset)
        selected_kinds = {kinds[cpu] for cpu in selected if cpu in kinds}
        expected = {"P"} if topology.kind == "P" else (
            {"E"} if topology.kind == "E" else {"P", "E"}
        )
        if selected_kinds != expected:
            print(
                f"ERRO {name}: cpuset {topology.cpuset} tem tipos "
                f"{sorted(selected_kinds)}, esperado {sorted(expected)}"
            )
            problems += 1

        if name in {"8p", "8p_ht"}:
            cores = {min(siblings(cpu)) for cpu in selected}
            if len(cores) != 8:
                print(f"ERRO {name}: {len(cores)} núcleos físicos, esperado 8")
                problems += 1

    if problems:
        print(f"{problems} problema(s) de mapeamento.")
        return 1

    print("mapeamento compatível com topologies.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
