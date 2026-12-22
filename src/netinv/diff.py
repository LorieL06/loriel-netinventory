from __future__ import annotations

from dataclasses import asdict, dataclass

from netinv.models import ScanResult, ServiceRecord
from netinv.storage import ip_sort_key

KIND_ORDER = ("host_new", "host_gone", "port_opened", "port_closed", "service_changed", "cert_changed")


@dataclass(frozen=True)
class Change:
    kind: str
    ip: str
    port: int | None
    detail: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def describe(service: ServiceRecord) -> str:
    text = service.service
    if service.label:
        text = f"{text} ({service.label})"
    return text


def fingerprint(service: ServiceRecord) -> tuple[str, ...]:
    identity = (service.service, service.product, service.version)
    if service.product:
        return identity
    return (*identity, service.banner.split(" | ")[0])


def compare(old: ScanResult, new: ScanResult) -> list[Change]:
    changes: list[Change] = []
    old_hosts = {host.ip: host for host in old.hosts}
    new_hosts = {host.ip: host for host in new.hosts}

    for ip, host in new_hosts.items():
        if ip not in old_hosts:
            ports = ", ".join(str(service.port) for service in host.services) or "no open ports"
            changes.append(Change("host_new", ip, None, f"new host ({ports})"))
            changes.extend(Change("port_opened", ip, s.port, describe(s)) for s in host.services)
    for ip in old_hosts:
        if ip not in new_hosts:
            changes.append(Change("host_gone", ip, None, "host did not answer on any scanned port"))

    for ip in old_hosts.keys() & new_hosts.keys():
        before = {service.port: service for service in old_hosts[ip].services}
        after = {service.port: service for service in new_hosts[ip].services}
        for port in after.keys() - before.keys():
            changes.append(Change("port_opened", ip, port, describe(after[port])))
        for port in before.keys() - after.keys():
            changes.append(Change("port_closed", ip, port, describe(before[port])))
        for port in before.keys() & after.keys():
            old_service, new_service = before[port], after[port]
            if fingerprint(old_service) != fingerprint(new_service):
                detail = f"{describe(old_service)} -> {describe(new_service)}"
                changes.append(Change("service_changed", ip, port, detail))
            if (old_service.tls_subject, old_service.tls_not_after) != (
                new_service.tls_subject,
                new_service.tls_not_after,
            ) and new_service.tls_not_after:
                detail = f"certificate now {new_service.tls_subject or '?'} until {new_service.tls_not_after[:10]}"
                changes.append(Change("cert_changed", ip, port, detail))

    return sorted(changes, key=lambda change: (KIND_ORDER.index(change.kind), ip_sort_key(change.ip), change.port or 0))
