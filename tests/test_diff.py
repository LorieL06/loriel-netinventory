from factories import host, scan, svc

from netinv.diff import compare


def kinds(changes):
    return [(c.kind, c.ip, c.port) for c in changes]


def test_identical_scans_have_no_changes():
    before = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh", product="OpenSSH", version="9.6"))])
    after = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh", product="OpenSSH", version="9.6"))])
    assert compare(before, after) == []


def test_hosts_appear_and_disappear():
    before = scan(hosts=[host("10.0.0.1"), host("10.0.0.2", svc("10.0.0.2", 80, "http"))])
    after = scan(hosts=[host("10.0.0.1"), host("10.0.0.3", svc("10.0.0.3", 3389, "rdp"))])
    assert kinds(compare(before, after)) == [
        ("host_new", "10.0.0.3", None),
        ("host_gone", "10.0.0.2", None),
        ("port_opened", "10.0.0.3", 3389),
    ]


def test_ports_open_and_close():
    before = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh"), svc("10.0.0.1", 21, "ftp"))])
    after = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh"), svc("10.0.0.1", 6379, "redis"))])
    changes = compare(before, after)
    assert kinds(changes) == [("port_opened", "10.0.0.1", 6379), ("port_closed", "10.0.0.1", 21)]
    assert changes[0].detail == "redis"


def test_version_change_is_reported():
    before = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh", product="OpenSSH", version="8.9p1"))])
    after = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 22, "ssh", product="OpenSSH", version="9.6p1"))])
    changes = compare(before, after)
    assert kinds(changes) == [("service_changed", "10.0.0.1", 22)]
    assert changes[0].detail == "ssh (OpenSSH 8.9p1) -> ssh (OpenSSH 9.6p1)"


def test_banner_change_only_counts_without_product():
    before = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 9100, "jetdirect", banner="HP LaserJet v1"))])
    after = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 9100, "jetdirect", banner="HP LaserJet v2"))])
    assert kinds(compare(before, after)) == [("service_changed", "10.0.0.1", 9100)]
    smtp_before = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 25, "smtp", product="Postfix", banner="220 a"))])
    smtp_after = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 25, "smtp", product="Postfix", banner="220 b"))])
    assert compare(smtp_before, smtp_after) == []


def test_certificate_renewal():
    old = svc("10.0.0.1", 443, "https", tls_subject="CN=nas", tls_not_after="2026-12-30T00:00:00+00:00")
    new = svc("10.0.0.1", 443, "https", tls_subject="CN=nas", tls_not_after="2027-12-30T00:00:00+00:00")
    changes = compare(scan(hosts=[host("10.0.0.1", old)]), scan(hosts=[host("10.0.0.1", new)]))
    assert kinds(changes) == [("cert_changed", "10.0.0.1", 443)]
    assert "2027-12-30" in changes[0].detail
    assert changes[0].to_dict()["kind"] == "cert_changed"
