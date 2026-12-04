"""Gerador de carga open-loop (legítima) e closed-loop (ataque).

A carga legítima é agendada a uma taxa fixa, independentemente das respostas:
é o modelo de chegadas do artigo. A carga de ataque usa N conexões
concorrentes, cada uma enviando a próxima requisição assim que a anterior
termina — o modelo de um atacante com N conexões.
"""
from __future__ import annotations

import http.client
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass


@dataclass
class Result:
    kind: str
    scheduled_at: float
    started_at: float
    finished_at: float
    latency_ms: float
    status: str
    http_code: int
    response: str

    def as_row(self) -> dict:
        return asdict(self)


def post(
    host: str,
    port: int,
    body: bytes,
    timeout: float,
    kind: str = "legit",
    scheduled_at: float | None = None,
) -> Result:
    """Envia um POST e mede a latência de ponta a ponta."""
    started = time.perf_counter()
    code = 0
    status = "ok"
    response = ""

    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request(
            "POST",
            "/index.php",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        reply = conn.getresponse()
        payload = reply.read(256)
        code = reply.status
        response = payload.decode("latin-1", "replace").strip()
        conn.close()
        if code != 200:
            status = "http_error"
    except (socket.timeout, TimeoutError):
        status = "timeout"
    except Exception as exc:  # conexão recusada, reset, etc.
        status = "error"
        response = type(exc).__name__

    finished = time.perf_counter()
    return Result(
        kind=kind,
        scheduled_at=scheduled_at if scheduled_at is not None else started,
        started_at=started,
        finished_at=finished,
        latency_ms=(finished - started) * 1000.0,
        status=status,
        http_code=code,
        response=response,
    )


class LoadGenerator:
    def __init__(
        self,
        host: str,
        port: int,
        legit_body: bytes,
        attack_body: bytes,
        legit_timeout: float = 2.0,
        attack_timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.port = port
        self.legit_body = legit_body
        self.attack_body = attack_body
        self.legit_timeout = legit_timeout
        self.attack_timeout = attack_timeout

        self._stop = threading.Event()
        self._measure_start = float("inf")
        self._results: list[Result] = []
        self._executor: ThreadPoolExecutor | None = None
        self._attack_pool: ThreadPoolExecutor | None = None

    def _record(self, result: Result) -> None:
        # Descarta o aquecimento: só conta o que foi agendado após o início.
        if result.scheduled_at >= self._measure_start:
            self._results.append(result)

    def _legit_loop(self, rate: float) -> None:
        interval = 1.0 / rate
        next_slot = time.perf_counter()
        assert self._executor is not None
        while not self._stop.is_set():
            now = time.perf_counter()
            if now < next_slot:
                time.sleep(min(next_slot - now, 0.05))
                continue
            self._executor.submit(self._legit_request, next_slot)
            next_slot += interval
            if next_slot < now:  # não acumula atraso se o SO atrasar o laço
                next_slot = now + interval

    def _legit_request(self, scheduled_at: float) -> None:
        self._record(
            post(
                self.host,
                self.port,
                self.legit_body,
                self.legit_timeout,
                kind="legit",
                scheduled_at=scheduled_at,
            )
        )

    def _attack_loop(self) -> None:
        while not self._stop.is_set():
            self._record(
                post(
                    self.host,
                    self.port,
                    self.attack_body,
                    self.attack_timeout,
                    kind="attack",
                )
            )

    def _attack_request(self, scheduled_at: float) -> None:
        self._record(
            post(
                self.host,
                self.port,
                self.attack_body,
                self.attack_timeout,
                kind="attack",
                scheduled_at=scheduled_at,
            )
        )

    def _attack_scheduler(self, rate: float) -> None:
        interval = 1.0 / rate
        next_slot = time.perf_counter()
        assert self._attack_pool is not None
        while not self._stop.is_set():
            now = time.perf_counter()
            if now < next_slot:
                time.sleep(min(next_slot - now, 0.05))
                continue
            self._attack_pool.submit(self._attack_request, next_slot)
            next_slot += interval
            if next_slot < now:
                next_slot = now + interval

    def run(
        self,
        legit_rate: float,
        attack_workers: int,
        duration: float,
        warmup: float = 2.0,
        on_measure_start=None,
        on_measure_end=None,
        attack_rate: float | None = None,
    ) -> list[Result]:
        if legit_rate <= 0:
            raise ValueError("legit_rate deve ser positivo")
        if duration <= 0:
            raise ValueError("duration deve ser positivo")

        self._stop.clear()
        self._results = []
        # Espaço para todas as requisições legítimas em voo durante o timeout.
        pool_size = max(64, int(legit_rate * self.legit_timeout) + 16)
        self._executor = ThreadPoolExecutor(max_workers=pool_size)

        attack_threads: list[threading.Thread] = []
        attack_scheduler: threading.Thread | None = None
        if attack_rate is not None and attack_rate > 0:
            attack_pool_size = max(64, int(attack_rate * self.attack_timeout) + 16)
            self._attack_pool = ThreadPoolExecutor(max_workers=attack_pool_size)
            attack_scheduler = threading.Thread(
                target=self._attack_scheduler, args=(attack_rate,), daemon=True
            )
        else:
            attack_threads = [
                threading.Thread(target=self._attack_loop, daemon=True)
                for _ in range(attack_workers)
            ]

        legit_thread = threading.Thread(
            target=self._legit_loop, args=(legit_rate,), daemon=True
        )

        if attack_scheduler is not None:
            attack_scheduler.start()
        for thread in attack_threads:
            thread.start()
        legit_thread.start()

        time.sleep(warmup)
        self._measure_start = time.perf_counter()
        self._results.clear()
        if on_measure_start is not None:
            on_measure_start()
        time.sleep(duration)
        if on_measure_end is not None:
            on_measure_end()
        self._stop.set()

        legit_thread.join(timeout=10)
        if attack_scheduler is not None:
            attack_scheduler.join(timeout=10)
        for thread in attack_threads:
            thread.join(timeout=15)
        self._executor.shutdown(wait=True)
        if self._attack_pool is not None:
            self._attack_pool.shutdown(wait=True)

        return list(self._results)


def measure_single(
    host: str,
    port: int,
    body: bytes,
    reps: int = 10,
    timeout: float = 300.0,
) -> list[Result]:
    """Mede o custo de uma requisição isolada, sem carga concorrente."""
    return [post(host, port, body, timeout, kind="calibration") for _ in range(reps)]
