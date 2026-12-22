from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ServiceRecord:
    ip: str
    port: int
    service: str = "unknown"
    product: str = ""
    version: str = ""
    banner: str = ""
    tls_subject: str | None = None
    tls_issuer: str | None = None
    tls_not_after: str | None = None
    http_status: int | None = None
    http_title: str = ""
    http_server: str = ""
    https_redirect: bool | None = None
    auth_required: bool | None = None

    @property
    def label(self) -> str:
        parts = [self.product, self.version]
        text = " ".join(part for part in parts if part)
        return text or self.http_server or self.banner[:60]


@dataclass
class HostRecord:
    ip: str
    hostname: str | None = None
    services: list[ServiceRecord] = field(default_factory=list)

    def service_on(self, port: int) -> ServiceRecord | None:
        for service in self.services:
            if service.port == port:
                return service
        return None


@dataclass
class ScanResult:
    name: str
    started_at: str
    finished_at: str
    target_count: int
    port_count: int
    hosts: list[HostRecord] = field(default_factory=list)
    id: int | None = None

    def host(self, ip: str) -> HostRecord | None:
        for host in self.hosts:
            if host.ip == ip:
                return host
        return None

    @property
    def service_count(self) -> int:
        return sum(len(host.services) for host in self.hosts)
