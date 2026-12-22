from datetime import UTC, datetime

from factories import host, scan, svc

from netinv.risks import assess, severity_counts

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def rules_for(*services, days=30):
    result = scan(hosts=[host("10.0.0.5", *services)])
    return [(f.severity, f.rule) for f in assess(result, days, NOW)]


def test_risky_services():
    found = rules_for(
        svc("10.0.0.5", 23, "telnet"),
        svc("10.0.0.5", 21, "ftp"),
        svc("10.0.0.5", 445, "smb"),
        svc("10.0.0.5", 3389, "rdp"),
        svc("10.0.0.5", 5900, "vnc"),
        svc("10.0.0.5", 3306, "mysql"),
        svc("10.0.0.5", 5432, "postgresql"),
    )
    assert found == [
        ("high", "telnet-open"),
        ("high", "rdp-exposed"),
        ("medium", "ftp-open"),
        ("medium", "smb-exposed"),
        ("medium", "database-exposed"),
        ("medium", "database-exposed"),
        ("medium", "vnc-exposed"),
    ]


def test_redis_rules():
    assert rules_for(svc("10.0.0.5", 6379, "redis", auth_required=False)) == [("high", "redis-no-auth")]
    assert rules_for(svc("10.0.0.5", 6379, "redis", auth_required=True)) == [("medium", "redis-exposed")]


def test_http_without_https_redirect():
    assert rules_for(svc("10.0.0.5", 80, "http", http_status=200, https_redirect=False)) == [("low", "http-no-https")]
    assert rules_for(svc("10.0.0.5", 80, "http", http_status=301, https_redirect=True)) == []
    assert rules_for(svc("10.0.0.5", 80, "http")) == []


def test_certificate_rules():
    expired = svc("10.0.0.5", 443, "https", tls_not_after="2026-12-01T00:00:00+00:00")
    soon = svc("10.0.0.5", 8443, "https", tls_not_after="2027-01-05T00:00:00")
    fine = svc("10.0.0.5", 9443, "https", tls_not_after="2028-01-01T00:00:00+00:00")
    selfsigned = svc("10.0.0.5", 10443, "https", tls_subject="CN=a", tls_issuer="CN=a", tls_not_after="2030-01-01")
    assert rules_for(expired, soon, fine, selfsigned) == [
        ("high", "cert-expired"),
        ("medium", "cert-expiring"),
        ("info", "cert-self-signed"),
    ]
    assert rules_for(soon, days=7) == []


def test_severity_counts():
    result = scan(hosts=[host("10.0.0.5", svc("10.0.0.5", 23, "telnet"), svc("10.0.0.5", 21, "ftp"))])
    assert severity_counts(assess(result, now=NOW)) == {"high": 1, "medium": 1, "low": 0, "info": 0}
