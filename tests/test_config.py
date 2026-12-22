from pathlib import Path

import pytest

from netinv.config import ConfigError, load_config, parse_config


def test_full_config_file(tmp_path):
    path = tmp_path / "office.yml"
    path.write_text(
        """
name: diyarbakir-office
database: data/inventory.db
allowlist:
  - 192.168.1.0/24
  - 10.10.0.5
targets: [192.168.1.0/28]
ports:
  profile: quick
  extra: ["8000-8002", 9100]
  hints:
    8001: HTTPS
    8002: postgres
scan:
  concurrency: 50
  rate: 120
  connect_timeout: 0.5
  banner_timeout: 1.5
  reverse_dns: true
  max_hosts: 512
report:
  cert_warning_days: 14
""",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.name == "diyarbakir-office"
    assert config.database == tmp_path / "data" / "inventory.db"
    assert config.allowlist == ["192.168.1.0/24", "10.10.0.5"]
    assert config.targets == ["192.168.1.0/28"]
    assert config.ports == [22, 80, 443, 445, 3389, 8000, 8001, 8002, 9100]
    assert config.hints == {8001: "https", 8002: "postgresql"}
    assert (config.concurrency, config.rate, config.max_hosts) == (50, 120.0, 512)
    assert config.reverse_dns is True
    assert config.cert_warning_days == 14


def test_defaults():
    config = parse_config({"allowlist": "192.168.0.0/24"})
    assert config.allowlist == ["192.168.0.0/24"]
    assert config.database == Path("netinv.db")
    assert len(config.ports) == 30
    assert config.rate == 300
    assert config.reverse_dns is False


def test_explicit_list_without_profile():
    config = parse_config({"allowlist": ["10.0.0.0/24"], "ports": {"list": [22, "80", "8080-8081"]}})
    assert config.ports == [22, 80, 8080, 8081]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "mapping"),
        ({}, "allowlist"),
        ({"allowlist": []}, "allowlist"),
        ({"allowlist": [{"a": 1}]}, "list of strings"),
        ({"allowlist": ["10.0.0.0/8"], "scan": []}, "'scan' must be a mapping"),
        ({"allowlist": ["10.0.0.0/8"], "scan": {"rate": 0}}, "between"),
        ({"allowlist": ["10.0.0.0/8"], "scan": {"concurrency": "many"}}, "number"),
        ({"allowlist": ["10.0.0.0/8"], "scan": {"rate": True}}, "number"),
        ({"allowlist": ["10.0.0.0/8"], "scan": {"reverse_dns": "yes"}}, "true or false"),
        ({"allowlist": ["10.0.0.0/8"], "ports": {"list": [70000]}}, "out of range"),
        ({"allowlist": ["10.0.0.0/8"], "ports": {"list": ["abc"]}}, "invalid port"),
        ({"allowlist": ["10.0.0.0/8"], "ports": {"profile": "everything"}}, "unknown port profile"),
        ({"allowlist": ["10.0.0.0/8"], "ports": {"hints": ["http"]}}, "hints"),
        ({"allowlist": ["10.0.0.0/8"], "ports": {"list": []}}, "no ports"),
    ],
)
def test_invalid_configs(data, message):
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_unreadable_and_broken_files(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.yml")
    broken = tmp_path / "broken.yml"
    broken.write_text("allowlist: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(broken)
