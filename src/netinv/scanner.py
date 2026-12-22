from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from netinv.models import HostRecord, ScanResult, ServiceRecord
from netinv.probes import Prober
from netinv.ratelimit import RateLimiter
from netinv.scope import IPAddress


@dataclass
class ScanSettings:
    concurrency: int = 200
    rate: float = 300.0
    connect_timeout: float = 1.0
    banner_timeout: float = 2.0
    reverse_dns: bool = False
    hints: dict[int, str] = field(default_factory=dict)


@dataclass
class ScanStats:
    attempts: int = 0
    open: int = 0
    refused: int = 0
    filtered: int = 0


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class Scanner:
    def __init__(
        self,
        settings: ScanSettings,
        limiter: RateLimiter | None = None,
        progress: Callable[[int, int], None] | None = None,
    ):
        self.settings = settings
        self.limiter = limiter or RateLimiter(settings.rate)
        self.progress = progress
        self.stats = ScanStats()
        self.prober = Prober(
            self._limited_connect,
            banner_timeout=settings.banner_timeout,
            connect_timeout=settings.connect_timeout,
            hints=settings.hints,
        )
        self._in_flight = 0
        self.peak_in_flight = 0

    async def _limited_connect(self, host: str, port: int, wait: float, **kwargs: object):
        await self.limiter.acquire()
        self.stats.attempts += 1
        return await asyncio.wait_for(asyncio.open_connection(host, port, **kwargs), wait)

    async def _probe(self, ip: str, port: int, alive: set[str], found: dict[str, list[ServiceRecord]]) -> None:
        self._in_flight += 1
        self.peak_in_flight = max(self.peak_in_flight, self._in_flight)
        try:
            try:
                reader, writer = await self._limited_connect(ip, port, self.settings.connect_timeout)
            except ConnectionRefusedError:
                self.stats.refused += 1
                alive.add(ip)
                return
            except (TimeoutError, OSError):
                self.stats.filtered += 1
                return
            self.stats.open += 1
            alive.add(ip)
            record = await self.prober.fingerprint(ip, port, reader, writer)
            found.setdefault(ip, []).append(record)
        finally:
            self._in_flight -= 1

    async def _worker(
        self,
        queue: asyncio.Queue[tuple[str, int]],
        alive: set[str],
        found: dict[str, list[ServiceRecord]],
        total: int,
    ) -> None:
        while True:
            try:
                ip, port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                await self._probe(ip, port, alive, found)
            finally:
                queue.task_done()
                if self.progress:
                    self.progress(total - queue.qsize(), total)

    async def run(self, addresses: Iterable[IPAddress], ports: list[int]) -> list[HostRecord]:
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        ordered = [str(address) for address in addresses]
        for port in ports:
            for ip in ordered:
                queue.put_nowait((ip, port))
        total = queue.qsize()
        alive: set[str] = set()
        found: dict[str, list[ServiceRecord]] = {}
        workers = [
            asyncio.create_task(self._worker(queue, alive, found, total))
            for _ in range(min(self.settings.concurrency, max(total, 1)))
        ]
        await asyncio.gather(*workers)
        hosts = []
        for ip in ordered:
            if ip not in alive:
                continue
            services = sorted(found.get(ip, []), key=lambda record: record.port)
            hostname = await reverse_lookup(ip) if self.settings.reverse_dns else None
            hosts.append(HostRecord(ip=ip, hostname=hostname, services=services))
        return hosts


async def reverse_lookup(ip: str, wait: float = 2.0) -> str | None:
    loop = asyncio.get_running_loop()
    with contextlib.suppress(TimeoutError, OSError, UnicodeError):
        name, _ = await asyncio.wait_for(loop.getnameinfo((ip, 0), socket.NI_NAMEREQD), wait)
        return name
    return None


async def scan_network(
    name: str,
    addresses: list[IPAddress],
    ports: list[int],
    settings: ScanSettings,
    progress: Callable[[int, int], None] | None = None,
) -> tuple[ScanResult, ScanStats]:
    scanner = Scanner(settings, progress=progress)
    started = utc_now()
    hosts = await scanner.run(addresses, ports)
    result = ScanResult(
        name=name,
        started_at=started,
        finished_at=utc_now(),
        target_count=len(addresses),
        port_count=len(ports),
        hosts=hosts,
    )
    return result, scanner.stats
