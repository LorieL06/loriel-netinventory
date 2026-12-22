import csv
import io
import json
import re
from datetime import UTC, datetime

import pytest
from factories import host, scan, svc

from netinv.diff import Change
from netinv.report import Report, csv_safe, render
from netinv.risks import assess

XSS = '<script>alert("x")</script><img src=x onerror=alert(1)>'


def hostile_report(changes=None):
    result = scan(
        name="ofis <b>lan</b>",
        hosts=[
            host(
                "192.168.1.7",
                svc("192.168.1.7", 21, "ftp", banner=f"220 {XSS}", product="vsFTPd", version="3.0.5"),
                svc("192.168.1.7", 80, "http", http_status=200, https_redirect=False, http_title=XSS),
                hostname="evil|name",
            ),
            host("192.168.1.8"),
        ],
    )
    result.id = 4
    findings = assess(result, now=datetime(2026, 12, 22, tzinfo=UTC))
    return Report(scan=result, findings=findings, changes=changes, previous_id=3 if changes is not None else None)


def test_html_escapes_banners_and_is_self_contained():
    page = render(hostile_report([Change("port_opened", "192.168.1.7", 21, XSS)]), "html")
    assert "<script>" not in page
    assert "<img" not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
    assert "ofis &lt;b&gt;lan&lt;/b&gt;" in page
    assert not re.search(r"<(link|script|img|iframe)\b", page, re.IGNORECASE)
    assert not re.search(r"<[^>]*\s(src|href|on\w+)\s*=", page, re.IGNORECASE)
    assert "Content-Security-Policy" in page
    assert page.startswith("<!DOCTYPE html>")


def test_markdown_escapes_table_breakers():
    text = render(hostile_report(), "md")
    assert "<script>" not in text
    assert "evil\\|name" in text
    assert "First scan in this inventory" in text
    assert "| 192.168.1.8 |" in text
    assert "## Findings" in text


def test_markdown_change_lines():
    text = render(hostile_report([Change("host_gone", "192.168.1.99", None, "gone")]), "md")
    assert "1 change(s) since scan #3" in text
    assert "| host_gone | 192.168.1.99 |  | gone |" in text
    assert "No changes since scan #3" in render(hostile_report([]), "md")


def test_json_report_structure():
    data = json.loads(render(hostile_report([]), "json"))
    assert data["scan"]["id"] == 4
    assert data["previous_scan_id"] == 3
    assert data["changes"] == []
    assert data["summary"]["medium"] == 1
    assert data["hosts"][0]["services"][0]["banner"].endswith("onerror=alert(1)>")
    assert json.loads(render(hostile_report(), "json"))["changes"] is None


def test_csv_report_guards_formulas():
    result = scan(hosts=[host("10.0.0.1", svc("10.0.0.1", 80, "http", http_title='=HYPERLINK("x")'))])
    result.id = 1
    rows = list(csv.reader(io.StringIO(render(Report(result, findings=[]), "csv"))))
    assert rows[0][:4] == ["scan_id", "ip", "hostname", "port"]
    assert rows[1][7] == '\'=HYPERLINK("x")'


@pytest.mark.parametrize(("value", "expected"), [("=1+1", "'=1+1"), ("-2", "'-2"), ("@cmd", "'@cmd"), ("ok", "ok")])
def test_csv_safe(value, expected):
    assert csv_safe(value) == expected
    assert csv_safe(None) == ""


def test_unknown_format():
    with pytest.raises(ValueError):
        render(hostile_report(), "pdf")


def test_redirect_and_cert_details_in_inventory():
    result = scan(
        hosts=[
            host(
                "10.0.0.2",
                svc("10.0.0.2", 80, "http", http_status=301, https_redirect=True),
                svc("10.0.0.2", 443, "https", tls_not_after="2027-03-01T00:00:00+00:00", http_title="Kamera"),
            )
        ]
    )
    text = render(Report(result, findings=[]), "md")
    assert "redirects to https" in text
    assert "title: Kamera; cert until 2027-03-01" in text
