from __future__ import annotations

import ipaddress
import sqlite3
from dataclasses import dataclass, fields
from pathlib import Path
from types import TracebackType

from netinv.models import HostRecord, ScanResult, ServiceRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    target_count INTEGER NOT NULL,
    port_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    hostname TEXT,
    PRIMARY KEY (scan_id, ip)
);
CREATE TABLE IF NOT EXISTS services (
    scan_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    service TEXT NOT NULL,
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    banner TEXT NOT NULL DEFAULT '',
    tls_subject TEXT,
    tls_issuer TEXT,
    tls_not_after TEXT,
    http_status INTEGER,
    http_title TEXT NOT NULL DEFAULT '',
    http_server TEXT NOT NULL DEFAULT '',
    https_redirect INTEGER,
    auth_required INTEGER,
    PRIMARY KEY (scan_id, ip, port),
    FOREIGN KEY (scan_id, ip) REFERENCES hosts(scan_id, ip) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS services_by_address ON services(ip, port);
"""

SERVICE_COLUMNS = tuple(item.name for item in fields(ServiceRecord))
BOOLEAN_COLUMNS = {"https_redirect", "auth_required"}


@dataclass(frozen=True)
class ScanSummary:
    id: int
    name: str
    started_at: str
    finished_at: str
    host_count: int
    service_count: int


@dataclass(frozen=True)
class HostHistory:
    ip: str
    hostname: str | None
    first_seen: str
    last_seen: str
    times_seen: int
    open_ports: tuple[int, ...]


def ip_sort_key(ip: str) -> tuple[int, int]:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return (9, 0)
    return (address.version, int(address))


def _to_db(name: str, value: object) -> object:
    if name in BOOLEAN_COLUMNS and value is not None:
        return int(bool(value))
    return value


def _from_db(name: str, value: object) -> object:
    if name in BOOLEAN_COLUMNS and value is not None:
        return bool(value)
    return value


class Inventory:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(str(path))
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript(SCHEMA)

    def __enter__(self) -> Inventory:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> None:
        self.close()

    def close(self) -> None:
        self.connection.close()

    def save_scan(self, scan: ScanResult) -> int:
        placeholders = ", ".join("?" for _ in range(len(SERVICE_COLUMNS) + 1))
        insert_service = f"INSERT INTO services (scan_id, {', '.join(SERVICE_COLUMNS)}) VALUES ({placeholders})"  # noqa: S608
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO scans (name, started_at, finished_at, target_count, port_count) VALUES (?, ?, ?, ?, ?)",
                (scan.name, scan.started_at, scan.finished_at, scan.target_count, scan.port_count),
            )
            scan_id = int(cursor.lastrowid or 0)
            for host in scan.hosts:
                self.connection.execute(
                    "INSERT INTO hosts (scan_id, ip, hostname) VALUES (?, ?, ?)", (scan_id, host.ip, host.hostname)
                )
                for service in host.services:
                    values = [_to_db(name, getattr(service, name)) for name in SERVICE_COLUMNS]
                    self.connection.execute(insert_service, (scan_id, *values))
        scan.id = scan_id
        return scan_id

    def load_scan(self, scan_id: int) -> ScanResult | None:
        row = self.connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        hosts = {
            host["ip"]: HostRecord(ip=host["ip"], hostname=host["hostname"])
            for host in self.connection.execute("SELECT ip, hostname FROM hosts WHERE scan_id = ?", (scan_id,))
        }
        services = self.connection.execute(
            "SELECT * FROM services WHERE scan_id = ? ORDER BY port", (scan_id,)
        ).fetchall()
        for service_row in services:
            values = {name: _from_db(name, service_row[name]) for name in SERVICE_COLUMNS}
            hosts[service_row["ip"]].services.append(ServiceRecord(**values))
        return ScanResult(
            id=row["id"],
            name=row["name"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            target_count=row["target_count"],
            port_count=row["port_count"],
            hosts=sorted(hosts.values(), key=lambda host: ip_sort_key(host.ip)),
        )

    def scan_ids(self) -> list[int]:
        return [row[0] for row in self.connection.execute("SELECT id FROM scans ORDER BY id")]

    def latest(self, count: int = 1) -> list[ScanResult]:
        rows = self.connection.execute("SELECT id FROM scans ORDER BY id DESC LIMIT ?", (count,)).fetchall()
        scans = [self.load_scan(row[0]) for row in rows]
        return [scan for scan in reversed(scans) if scan is not None]

    def previous_scan_id(self, scan_id: int) -> int | None:
        row = self.connection.execute(
            "SELECT id FROM scans WHERE id < ? ORDER BY id DESC LIMIT 1", (scan_id,)
        ).fetchone()
        return row[0] if row else None

    def summaries(self) -> list[ScanSummary]:
        rows = self.connection.execute(
            """
            SELECT s.id, s.name, s.started_at, s.finished_at,
                   (SELECT COUNT(*) FROM hosts h WHERE h.scan_id = s.id) AS host_count,
                   (SELECT COUNT(*) FROM services v WHERE v.scan_id = s.id) AS service_count
            FROM scans s ORDER BY s.id
            """
        ).fetchall()
        return [ScanSummary(*row) for row in rows]

    def host_history(self) -> list[HostHistory]:
        latest_id = self.connection.execute("SELECT MAX(id) FROM scans").fetchone()[0]
        rows = self.connection.execute(
            """
            SELECT h.ip, MAX(h.hostname) AS hostname, MIN(s.started_at) AS first_seen,
                   MAX(s.started_at) AS last_seen, COUNT(*) AS times_seen
            FROM hosts h JOIN scans s ON s.id = h.scan_id
            GROUP BY h.ip
            """
        ).fetchall()
        open_ports: dict[str, list[int]] = {}
        for ip, port in self.connection.execute(
            "SELECT ip, port FROM services WHERE scan_id = ? ORDER BY port", (latest_id,)
        ):
            open_ports.setdefault(ip, []).append(port)
        history = [
            HostHistory(
                ip=row["ip"],
                hostname=row["hostname"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                times_seen=row["times_seen"],
                open_ports=tuple(open_ports.get(row["ip"], [])),
            )
            for row in rows
        ]
        return sorted(history, key=lambda item: ip_sort_key(item.ip))
