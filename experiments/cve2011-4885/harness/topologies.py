"""Topologias de núcleos usadas no experimento.

O mapeamento abaixo é específico do Intel Core i7-13700KF desta máquina:
  - 8 P-cores, cada um com 2 threads (CPUs 0-15);
  - 8 E-cores, sem SMT (CPUs 16-23).

`cpuset` é passado ao `docker run --cpuset-cpus`; `workers` é o número de
processos filhos do Apache prefork, um por CPU lógica disponível.
`load_cpus` fixa o gerador de carga nas CPUs que não pertencem ao servidor.
Em outra máquina, ajuste o dicionário.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Topology:
    cpuset: str
    workers: int
    description: str
    physical_cores: int
    kind: str  # "P", "E" ou "MIX"
    load_cpus: str


TOPOLOGIES: dict[str, Topology] = {
    "1p": Topology("0", 1, "1 P-core", 1, "P", "16-23"),
    "2p": Topology("0,2", 2, "2 P-cores", 2, "P", "16-23"),
    "4p": Topology("0,2,4,6", 4, "4 P-cores", 4, "P", "16-23"),
    "8p": Topology(
        "0,2,4,6,8,10,12,14", 8, "8 P-cores (1 thread cada)", 8, "P", "16-23"
    ),
    "8p_ht": Topology("0-15", 16, "8 P-cores com SMT (16 threads)", 8, "P", "16-23"),
    "1e": Topology("16", 1, "1 E-core", 1, "E", "0,2,4,6"),
    "2e": Topology("16,17", 2, "2 E-cores", 2, "E", "0,2,4,6"),
    "4e": Topology("16-19", 4, "4 E-cores", 4, "E", "0,2,4,6"),
    "8e": Topology("16-23", 8, "8 E-cores", 8, "E", "0,2,4,6"),
    "4p4e": Topology(
        "0,2,4,6,16,17,18,19", 8, "4 P-cores + 4 E-cores", 8, "MIX", "20-23"
    ),
}


def resolve(name: str) -> Topology:
    try:
        return TOPOLOGIES[name]
    except KeyError as exc:
        raise SystemExit(
            f"topologia desconhecida: {name}. Opções: {', '.join(TOPOLOGIES)}"
        ) from exc


def parse_cpus(cpus: str) -> set[int]:
    result: set[int] = set()
    for part in cpus.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            result.update(range(int(start), int(end) + 1))
        else:
            result.add(int(part))
    return result
