import pytest
from servers import mysql_greeting

from netinv.models import ServiceRecord
from netinv.probes import classify_greeting, clean_text, http_request, parse_http_response


def classify(data, hint=None):
    record = ServiceRecord(ip="10.0.0.1", port=1)
    classify_greeting(record, data, hint)
    return record


@pytest.mark.parametrize(
    ("data", "hint", "service", "product", "version"),
    [
        (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", None, "ssh", "OpenSSH", "9.6p1"),
        (b"SSH-2.0-dropbear_2022.83\r\n", None, "ssh", "dropbear", "2022.83"),
        (b"220 (vsFTPd 3.0.5)\r\n", None, "ftp", "vsFTPd", "3.0.5"),
        (b"220 ProFTPD 1.3.8 Server ready.\r\n", None, "ftp", "ProFTPD", "1.3.8"),
        (b"220 Welcome\r\n", "ftp", "ftp", "", ""),
        (b"220 mail.office.local ESMTP Postfix (Ubuntu)\r\n", None, "smtp", "Postfix", ""),
        (b"220 mx ESMTP Exim 4.97 ready\r\n", None, "smtp", "Exim", "4.97"),
        (b"220 relay ready\r\n", "smtp", "smtp", "", ""),
        (b"+OK Dovecot ready.\r\n", None, "pop3", "", ""),
        (b"* OK IMAP4rev1 ready\r\n", None, "imap", "", ""),
        (b"RFB 003.008\n", None, "vnc", "RFB", "003.008"),
        (b"hello there\r\n", None, "unknown", "", ""),
        (b"hello there\r\n", "jetdirect", "jetdirect", "", ""),
    ],
)
def test_greetings(data, hint, service, product, version):
    record = classify(data, hint)
    assert (record.service, record.product, record.version) == (service, product, version)


def test_mysql_and_mariadb_greetings():
    mysql = classify(mysql_greeting("8.0.36-0ubuntu0.24.04.1"))
    assert (mysql.service, mysql.product, mysql.version) == ("mysql", "MySQL", "8.0.36")
    maria = classify(mysql_greeting("5.5.5-10.11.6-MariaDB-0+deb12u1"))
    assert (maria.product, maria.version) == ("MariaDB", "10.11.6-MariaDB-0+deb12u1")


def test_mysql_host_not_allowed():
    message = b"\xff\x6a\x04Host '10.0.0.9' is not allowed to connect"
    packet = len(message).to_bytes(3, "little") + b"\x00" + message
    record = classify(packet)
    assert record.service == "mysql"
    assert "not allowed" in record.banner


def test_telnet_negotiation_bytes():
    record = classify(b"\xff\xfd\x18\xff\xfd\x20login: ")
    assert record.service == "telnet"
    assert "login" in record.banner


def test_clean_text_strips_control_chars_and_limits():
    assert clean_text(b"a\x00b\x1b[31mc\r\nnext line\r\n") == "ab[31mc | next line"
    assert len(clean_text("x" * 1000)) == 200


def test_parse_http_response_fields():
    record = ServiceRecord(ip="10.0.0.1", port=80)
    data = (
        b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n"
        b"<html><head><TITLE>\n  Ofis &amp; Depo  </TITLE></head></html>"
    )
    assert parse_http_response(record, data, secure=False)
    assert (record.service, record.http_status, record.product, record.version) == ("http", 200, "Apache", "2.4.58")
    assert record.http_title == "Ofis & Depo"
    assert record.https_redirect is False


def test_parse_http_redirect_to_https():
    record = ServiceRecord(ip="10.0.0.1", port=80)
    data = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://10.0.0.1/\r\nServer: nginx\r\n\r\n"
    assert parse_http_response(record, data, secure=False)
    assert record.https_redirect is True
    assert (record.product, record.version) == ("nginx", "")


def test_parse_http_rejects_non_http():
    record = ServiceRecord(ip="10.0.0.1", port=80)
    assert not parse_http_response(record, b"SSH-2.0-x", secure=False)
    assert not parse_http_response(record, b"HTTP/1.1 abc\r\n\r\n", secure=False)


def test_http_request_is_plain_get():
    request = http_request("192.168.1.10")
    assert request.startswith(b"GET / HTTP/1.1\r\nHost: 192.168.1.10\r\n")
    assert request.endswith(b"\r\n\r\n")
