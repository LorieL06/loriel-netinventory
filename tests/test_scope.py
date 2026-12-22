import ipaddress

import pytest

from netinv.scope import Scope, ScopeError, host_count, is_public, parse_target


def net(text):
    return ipaddress.ip_network(text)


@pytest.mark.parametrize(
    ("network", "public"),
    [
        ("192.168.1.0/24", False),
        ("10.20.0.0/16", False),
        ("172.16.5.0/24", False),
        ("127.0.0.1/32", False),
        ("100.64.1.0/24", False),
        ("fd00::/64", False),
        ("8.8.8.0/24", True),
        ("172.32.0.0/16", True),
        ("0.0.0.0/0", True),
        ("192.168.0.0/15", True),
        ("2001:db8::/64", True),
    ],
)
def test_public_detection(network, public):
    assert is_public(net(network)) is public


def test_expand_defaults_to_allowlist():
    scope = Scope.from_entries(["192.168.10.0/30", "192.168.10.9"])
    assert [str(a) for a in scope.expand()] == ["192.168.10.1", "192.168.10.2", "192.168.10.9"]


def test_expand_subset_of_allowlist_is_permitted():
    scope = Scope.from_entries(["10.0.0.0/24"])
    assert [str(a) for a in scope.expand(["10.0.0.5", "10.0.0.5/32", "10.0.0.4/31"])] == ["10.0.0.4", "10.0.0.5"]


def test_target_outside_allowlist_is_refused():
    scope = Scope.from_entries(["10.0.0.0/24"])
    with pytest.raises(ScopeError, match="outside the allowlist"):
        scope.expand(["10.0.1.1"])
    with pytest.raises(ScopeError, match="outside the allowlist"):
        scope.expand(["10.0.0.0/23"])


def test_public_range_refused_without_flag():
    scope = Scope.from_entries(["203.0.113.0/28"])
    with pytest.raises(ScopeError, match="allow-public"):
        scope.expand()


def test_public_range_allowed_with_flag_when_allowlisted():
    scope = Scope.from_entries(["203.0.113.0/30"], allow_public=True)
    assert [str(a) for a in scope.expand()] == ["203.0.113.1", "203.0.113.2"]


def test_public_flag_does_not_bypass_allowlist():
    scope = Scope.from_entries(["192.168.1.0/24"], allow_public=True)
    with pytest.raises(ScopeError, match="outside the allowlist"):
        scope.expand(["198.51.100.7"])


def test_max_hosts_cap():
    scope = Scope.from_entries(["10.0.0.0/16"], max_hosts=1000)
    with pytest.raises(ScopeError, match="max_hosts"):
        scope.expand()


def test_empty_allowlist_and_bad_entries():
    with pytest.raises(ScopeError):
        Scope.from_entries([])
    with pytest.raises(ScopeError):
        parse_target("   ")
    with pytest.raises(ScopeError, match="not a scannable"):
        parse_target("224.0.0.0/4")
    with pytest.raises(ScopeError, match="not a scannable"):
        parse_target("0.0.0.0")
    with pytest.raises(ScopeError, match="cannot resolve"):
        parse_target("no-such-host.invalid")


def test_hostname_target_resolves():
    assert parse_target("localhost").network_address.is_loopback


def test_host_count():
    assert host_count(net("10.0.0.0/24")) == 254
    assert host_count(net("10.0.0.0/31")) == 2
    assert host_count(net("10.0.0.1/32")) == 1
    assert host_count(net("fd00::/126")) == 3
