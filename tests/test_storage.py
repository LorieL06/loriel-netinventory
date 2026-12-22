import sqlite3
from contextlib import closing

from factories import host, scan, svc

from netinv.storage import Inventory, ip_sort_key


def sample_scan(started="2026-12-01T09:00:00+00:00"):
    return scan(
        hosts=[
            host(
                "192.168.1.20",
                svc("192.168.1.20", 22, "ssh", product="OpenSSH", version="9.6p1", banner="SSH-2.0-OpenSSH_9.6p1"),
                svc("192.168.1.20", 6379, "redis", auth_required=False),
                hostname="nas.office.local",
            ),
            host(
                "192.168.1.3",
                svc(
                    "192.168.1.3",
                    443,
                    "https",
                    tls_subject="CN=router",
                    tls_issuer="CN=router",
                    tls_not_after="2027-01-10T00:00:00+00:00",
                    http_status=200,
                    http_title="Router",
                ),
            ),
            host("192.168.1.9"),
        ],
        started=started,
    )


def test_round_trip(tmp_path):
    path = tmp_path / "nested" / "inv.db"
    original = sample_scan()
    with Inventory(path) as inventory:
        scan_id = inventory.save_scan(original)
        loaded = inventory.load_scan(scan_id)
    assert original.id == scan_id
    assert [h.ip for h in loaded.hosts] == ["192.168.1.3", "192.168.1.9", "192.168.1.20"]
    nas = loaded.host("192.168.1.20")
    assert nas.hostname == "nas.office.local"
    assert nas.service_on(22).version == "9.6p1"
    assert nas.service_on(6379).auth_required is False
    assert nas.service_on(22).auth_required is None
    router = loaded.host("192.168.1.3").service_on(443)
    assert router.tls_not_after == "2027-01-10T00:00:00+00:00"
    assert router.https_redirect is None
    assert loaded.host("192.168.1.9").services == []


def test_missing_scan_and_ordering():
    with Inventory(":memory:") as inventory:
        assert inventory.load_scan(99) is None
        assert inventory.latest() == []
        first = inventory.save_scan(sample_scan("2026-12-01T09:00:00+00:00"))
        second = inventory.save_scan(sample_scan("2026-12-02T09:00:00+00:00"))
        assert inventory.scan_ids() == [first, second]
        assert inventory.previous_scan_id(second) == first
        assert inventory.previous_scan_id(first) is None
        assert [s.id for s in inventory.latest(2)] == [first, second]
        summary = inventory.summaries()[0]
        assert (summary.host_count, summary.service_count) == (3, 3)


def test_host_history_tracks_first_and_last_seen():
    with Inventory(":memory:") as inventory:
        inventory.save_scan(sample_scan("2026-12-01T09:00:00+00:00"))
        later = scan(
            hosts=[host("192.168.1.20", svc("192.168.1.20", 22, "ssh")), host("192.168.1.50")],
            started="2026-12-05T09:00:00+00:00",
        )
        inventory.save_scan(later)
        history = {item.ip: item for item in inventory.host_history()}
    assert history["192.168.1.20"].first_seen.startswith("2026-12-01")
    assert history["192.168.1.20"].last_seen.startswith("2026-12-05")
    assert history["192.168.1.20"].times_seen == 2
    assert history["192.168.1.20"].open_ports == (22,)
    assert history["192.168.1.3"].open_ports == ()
    assert history["192.168.1.50"].times_seen == 1


def test_hostile_values_are_stored_literally(tmp_path):
    path = tmp_path / "inv.db"
    nasty = "x'); DROP TABLE scans; --"
    with Inventory(path) as inventory:
        scan_id = inventory.save_scan(
            scan(name=nasty, hosts=[host("10.0.0.1", svc("10.0.0.1", 21, "ftp", banner=nasty), hostname=nasty)])
        )
        loaded = inventory.load_scan(scan_id)
    assert loaded.name == nasty
    assert loaded.hosts[0].services[0].banner == nasty
    with closing(sqlite3.connect(path)) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"scans", "hosts", "services"} <= tables


def test_ip_sort_key():
    ips = ["10.0.0.10", "fd00::1", "10.0.0.9", "weird"]
    assert sorted(ips, key=ip_sort_key) == ["10.0.0.9", "10.0.0.10", "fd00::1", "weird"]
