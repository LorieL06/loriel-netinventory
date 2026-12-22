import pytest

from netinv.ports import PortError, load_profile, normalize_service, parse_port_spec


def test_parse_spec_with_ranges_and_duplicates():
    assert parse_port_spec("22, 80,80,8000-8003,\n443") == [22, 80, 8000, 8001, 8002, 8003, 443]


@pytest.mark.parametrize("spec", ["0", "65536", "http", "90-80", "1-9000"])
def test_bad_specs(spec):
    with pytest.raises(PortError):
        parse_port_spec(spec)


def test_profiles():
    assert load_profile("quick") == [22, 80, 443, 445, 3389]
    top = load_profile("top100")
    assert len(top) == 100
    assert {21, 22, 23, 3389, 6379} <= set(top)
    with pytest.raises(PortError):
        load_profile("../etc/passwd")


def test_service_aliases():
    assert normalize_service(" Postgres ") == "postgresql"
    assert normalize_service("TLS") == "https"
    assert normalize_service("ssh") == "ssh"
