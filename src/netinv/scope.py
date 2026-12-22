from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

NON_PUBLIC_RANGES: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(text)
    for text in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


class ScopeError(ValueError):
    pass


def parse_target(entry: str) -> IPNetwork:
    text = str(entry).strip()
    if not text:
        raise ScopeError("empty target entry")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        network = ipaddress.ip_network(_resolve(text))
    if network.is_multicast or network.network_address.is_unspecified:
        raise ScopeError(f"{text} is not a scannable range")
    return network


def _resolve(hostname: str) -> IPAddress:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve {hostname!r}") from exc
    addresses = [ipaddress.ip_address(info[4][0]) for info in infos]
    addresses.sort(key=lambda address: address.version)
    return addresses[0]


def is_public(network: IPNetwork) -> bool:
    return not any(network.version == private.version and network.subnet_of(private) for private in NON_PUBLIC_RANGES)


def _host_addresses(network: IPNetwork) -> Iterable[IPAddress]:
    if network.num_addresses <= 2:
        return iter(network)
    return network.hosts()


def host_count(network: IPNetwork) -> int:
    if network.num_addresses <= 2:
        return network.num_addresses
    return network.num_addresses - (2 if network.version == 4 else 1)


@dataclass(frozen=True)
class Scope:
    allowlist: tuple[IPNetwork, ...]
    allow_public: bool = False
    max_hosts: int = 4096

    @classmethod
    def from_entries(cls, entries: Iterable[str], allow_public: bool = False, max_hosts: int = 4096) -> Scope:
        networks = tuple(parse_target(entry) for entry in entries)
        if not networks:
            raise ScopeError("the allowlist is empty, nothing may be scanned")
        return cls(networks, allow_public, max_hosts)

    def permits(self, network: IPNetwork) -> bool:
        return any(network.version == allowed.version and network.subnet_of(allowed) for allowed in self.allowlist)

    def check(self, network: IPNetwork) -> None:
        if not self.permits(network):
            raise ScopeError(f"{network} is outside the allowlist")
        if is_public(network) and not self.allow_public:
            raise ScopeError(f"{network} is a public range, pass --allow-public to scan it")

    def expand(self, targets: Iterable[str] | None = None) -> list[IPAddress]:
        networks = [parse_target(entry) for entry in targets] if targets else list(self.allowlist)
        if not networks:
            raise ScopeError("no targets given")
        total = 0
        for network in networks:
            self.check(network)
            total += host_count(network)
            if total > self.max_hosts:
                raise ScopeError(f"target set is larger than max_hosts ({self.max_hosts})")
        seen: dict[IPAddress, None] = {}
        for network in networks:
            for address in _host_addresses(network):
                seen.setdefault(address, None)
        return sorted(seen, key=lambda address: (address.version, int(address)))
