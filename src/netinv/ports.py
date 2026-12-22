from __future__ import annotations

from importlib import resources

WELL_KNOWN: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    81: "http",
    110: "pop3",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "smtp",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1723: "pptp",
    2121: "ftp",
    3000: "http",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http",
    8008: "http",
    8080: "http",
    8081: "http",
    8443: "https",
    8888: "http",
    9100: "jetdirect",
    10000: "https",
    27017: "mongodb",
}

CLIENT_FIRST = frozenset(
    {
        "http",
        "https",
        "redis",
        "postgresql",
        "rdp",
        "smb",
        "netbios-ssn",
        "msrpc",
        "mssql",
        "mongodb",
        "jetdirect",
        "dns",
        "ldap",
        "ipp",
        "pptp",
    }
)

SERVICE_ALIASES = {"postgres": "postgresql", "tls": "https", "ssl": "https", "web": "http"}

PROFILE_NAMES = ("quick", "office", "top100")


class PortError(ValueError):
    pass


def check_port(value: object) -> int:
    try:
        port = int(str(value).strip())
    except ValueError as exc:
        raise PortError(f"invalid port {value!r}") from exc
    if not 1 <= port <= 65535:
        raise PortError(f"port {port} is out of range")
    return port


def parse_port_spec(spec: str) -> list[int]:
    ports: list[int] = []
    for chunk in spec.replace("\n", ",").split(","):
        item = chunk.strip()
        if not item:
            continue
        if "-" in item:
            low_text, high_text = item.split("-", 1)
            low, high = check_port(low_text), check_port(high_text)
            if low > high:
                raise PortError(f"bad range {item}")
            if high - low > 4096:
                raise PortError(f"range {item} is too wide")
            ports.extend(range(low, high + 1))
        else:
            ports.append(check_port(item))
    return unique(ports)


def unique(ports: list[int]) -> list[int]:
    return list(dict.fromkeys(ports))


def load_profile(name: str) -> list[int]:
    if name not in PROFILE_NAMES:
        raise PortError(f"unknown port profile {name!r}, choose one of {', '.join(PROFILE_NAMES)}")
    text = resources.files("netinv").joinpath("profiles", f"{name}.txt").read_text(encoding="utf-8")
    return parse_port_spec(text)


def normalize_service(name: str) -> str:
    key = name.strip().lower()
    return SERVICE_ALIASES.get(key, key)
