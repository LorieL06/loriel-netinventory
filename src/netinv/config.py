from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from netinv.ports import PortError, check_port, load_profile, normalize_service, parse_port_spec, unique


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    name: str
    allowlist: list[str]
    targets: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    hints: dict[int, str] = field(default_factory=dict)
    database: Path = Path("netinv.db")
    concurrency: int = 200
    rate: float = 300.0
    connect_timeout: float = 1.0
    banner_timeout: float = 2.0
    reverse_dns: bool = False
    max_hosts: int = 4096
    cert_warning_days: int = 30


def _section(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{key}' must be a mapping")
    return value


def _string_list(value: Any, key: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(item, str | int) for item in value):
        raise ConfigError(f"'{key}' must be a list of strings")
    return [str(item) for item in value]


def _number(section: dict[str, Any], key: str, default: float, low: float, high: float) -> float:
    value = section.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"'{key}' must be a number")
    if not low <= value <= high:
        raise ConfigError(f"'{key}' must be between {low} and {high}")
    return value


def _ports(section: dict[str, Any]) -> tuple[list[int], dict[int, str]]:
    try:
        ports: list[int] = []
        profile = section.get("profile", "office" if "list" not in section else None)
        if profile:
            ports.extend(load_profile(str(profile)))
        listed = section.get("list")
        if listed is not None:
            ports.extend(parse_port_spec(",".join(str(item) for item in _string_list(listed, "ports.list"))))
        extra = section.get("extra")
        if extra is not None:
            ports.extend(parse_port_spec(",".join(str(item) for item in _string_list(extra, "ports.extra"))))
        hints_raw = section.get("hints") or {}
        if not isinstance(hints_raw, dict):
            raise ConfigError("'ports.hints' must map port numbers to service names")
        hints = {check_port(port): normalize_service(str(name)) for port, name in hints_raw.items()}
    except PortError as exc:
        raise ConfigError(str(exc)) from exc
    ports = unique(ports)
    if not ports:
        raise ConfigError("no ports configured")
    return ports, hints


def parse_config(data: Any, base_dir: Path | None = None) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("config must be a mapping")
    allowlist = _string_list(data.get("allowlist"), "allowlist")
    if not allowlist:
        raise ConfigError("'allowlist' is required and must not be empty")
    scan = _section(data, "scan")
    report = _section(data, "report")
    ports, hints = _ports(_section(data, "ports"))
    database = Path(str(data.get("database", "netinv.db"))).expanduser()
    if base_dir is not None and not database.is_absolute():
        database = base_dir / database
    reverse_dns = scan.get("reverse_dns", False)
    if not isinstance(reverse_dns, bool):
        raise ConfigError("'reverse_dns' must be true or false")
    return Config(
        name=str(data.get("name", "default")),
        allowlist=allowlist,
        targets=_string_list(data.get("targets"), "targets"),
        ports=ports,
        hints=hints,
        database=database,
        concurrency=int(_number(scan, "concurrency", 200, 1, 2000)),
        rate=float(_number(scan, "rate", 300, 1, 10000)),
        connect_timeout=float(_number(scan, "connect_timeout", 1.0, 0.05, 30)),
        banner_timeout=float(_number(scan, "banner_timeout", 2.0, 0.05, 30)),
        reverse_dns=reverse_dns,
        max_hosts=int(_number(scan, "max_hosts", 4096, 1, 65536)),
        cert_warning_days=int(_number(report, "cert_warning_days", 30, 0, 3650)),
    )


def load_config(path: str | Path) -> Config:
    config_path = Path(path)
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {config_path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {config_path}: {exc}") from exc
    return parse_config(data, config_path.resolve().parent)
