import asyncio
import ipaddress

import servers as fake

from netinv.scanner import ScanSettings, Scanner, reverse_lookup, scan_network

LOCAL = [ipaddress.ip_address("127.0.0.1")]


def settings(**overrides):
    values = {"concurrency": 20, "rate": 500, "connect_timeout": 1.0, "banner_timeout": 0.4}
    values.update(overrides)
    return ScanSettings(**values)


async def scan_one(port, **overrides):
    scanner = Scanner(settings(**overrides))
    hosts = await scanner.run(LOCAL, [port])
    assert len(hosts) == 1
    return hosts[0].services[0] if hosts[0].services else None


async def test_ssh_banner(servers):
    port = servers.start(fake.greeting(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
    service = await scan_one(port)
    assert (service.service, service.product, service.version) == ("ssh", "OpenSSH", "9.6p1")


async def test_ftp_and_smtp_banners(servers):
    ftp_port = servers.start(fake.greeting(b"220 (vsFTPd 3.0.5)\r\n"))
    smtp_port = servers.start(fake.greeting(b"220 mail.office.local ESMTP Postfix (Ubuntu)\r\n"))
    scanner = Scanner(settings())
    host = (await scanner.run(LOCAL, [ftp_port, smtp_port]))[0]
    assert host.service_on(ftp_port).service == "ftp"
    assert host.service_on(smtp_port).product == "Postfix"


async def test_http_without_hint_falls_back_to_get(servers):
    port = servers.start(
        fake.http(headers={"Server": "nginx/1.24.0"}, body="<html><title>Muhasebe Paneli</title></html>")
    )
    service = await scan_one(port)
    assert (service.service, service.product, service.version) == ("http", "nginx", "1.24.0")
    assert service.http_title == "Muhasebe Paneli"
    assert service.https_redirect is False


async def test_http_redirect_detected(servers):
    port = servers.start(fake.http("301 Moved Permanently", {"Location": "https://127.0.0.1/"}))
    service = await scan_one(port, hints={0: "x"})
    assert service.https_redirect is True


async def test_tls_certificate_is_read(servers, tls_context):
    port = servers.start(fake.http(body="<title>Printer</title>"), tls=tls_context("expiring"))
    service = await scan_one(port, hints={port: "https"})
    assert service.service == "https"
    assert service.tls_subject == "CN=nas.office.local, O=Test Office"
    assert service.tls_issuer == service.tls_subject
    assert service.tls_not_after
    assert service.http_title == "Printer"


async def test_tls_detected_on_unknown_silent_port(servers, tls_context):
    port = servers.start(fake.http(), tls=tls_context())
    service = await scan_one(port)
    assert service.service == "https"
    assert service.tls_subject.startswith("CN=printer.office.local")


async def test_tls_handshake_failure_on_hinted_port(servers):
    port = servers.start(fake.silent())
    service = await scan_one(port, hints={port: "https"}, connect_timeout=0.3)
    assert service.service == "https"
    assert service.banner == "tls handshake failed"


async def test_redis_without_auth(servers):
    port = servers.start(fake.redis())
    service = await scan_one(port, hints={port: "redis"})
    assert service.service == "redis"
    assert service.auth_required is False
    assert service.version == "7.2.4"


async def test_redis_with_auth(servers):
    port = servers.start(fake.redis(require_auth=True))
    service = await scan_one(port, hints={port: "redis"})
    assert service.auth_required is True
    assert service.version == ""


async def test_mysql_greeting(servers):
    port = servers.start(fake.greeting(fake.mysql_greeting()))
    service = await scan_one(port)
    assert (service.service, service.product, service.version) == ("mysql", "MySQL", "8.0.36")


async def test_postgres_ssl_request(servers):
    plain = servers.start(fake.postgres(b"N"))
    secure = servers.start(fake.postgres(b"S"))
    scanner = Scanner(settings(hints={plain: "postgresql", secure: "postgresql"}))
    host = (await scanner.run(LOCAL, [plain, secure]))[0]
    assert host.service_on(plain).banner == "ssl not offered"
    assert host.service_on(secure).banner == "ssl supported"


async def test_rdp_negotiation(servers):
    port = servers.start(fake.rdp())
    service = await scan_one(port, hints={port: "rdp"})
    assert service.service == "rdp"
    assert service.banner == "x224 confirm, protocol credssp"


async def test_presence_only_services(servers):
    port = servers.start(fake.silent())
    service = await scan_one(port, hints={port: "smb"})
    assert service.service == "smb"


async def test_unknown_silent_service(servers):
    port = servers.start(fake.silent())
    service = await scan_one(port, connect_timeout=0.3)
    assert service.service == "unknown"


async def test_closed_port_marks_host_alive_without_services():
    scanner = Scanner(settings())
    hosts = await scanner.run(LOCAL, [fake.free_port()])
    assert hosts[0].ip == "127.0.0.1"
    assert hosts[0].services == []
    assert scanner.stats.refused == 1


async def test_filtered_ports_do_not_create_hosts(monkeypatch):
    async def no_answer(host, port, **kwargs):
        if port == 80:
            raise OSError(113, "No route to host")
        await asyncio.sleep(5)

    monkeypatch.setattr(asyncio, "open_connection", no_answer)
    scanner = Scanner(settings(connect_timeout=0.2))
    hosts = await scanner.run(LOCAL, [80, 81])
    assert hosts == []
    assert scanner.stats.filtered == 2


async def test_concurrency_cap_and_rate_limit(servers):
    ports = [servers.start(fake.greeting(b"SSH-2.0-OpenSSH_9.0\r\n")) for _ in range(6)]
    ports += [fake.free_port() for _ in range(14)]
    progress = []
    scanner = Scanner(settings(concurrency=3, rate=50), progress=lambda done, total: progress.append((done, total)))
    hosts = await scanner.run(LOCAL, ports)
    assert scanner.peak_in_flight <= 3
    assert len(hosts[0].services) == 6
    assert scanner.stats.attempts == 20
    assert progress[-1] == (20, 20)


async def test_scan_network_result(servers):
    port = servers.start(fake.greeting(b"SSH-2.0-OpenSSH_9.0\r\n"))
    result, stats = await scan_network("lab", LOCAL, [port], settings(reverse_dns=True))
    assert result.name == "lab"
    assert result.target_count == 1
    assert result.port_count == 1
    assert result.service_count == 1
    assert stats.open == 1
    assert result.started_at <= result.finished_at


async def test_reverse_lookup_success_and_failure(monkeypatch):
    loop = asyncio.get_running_loop()

    async def named(address, flags):
        return ("fileserver.office.local", "0")

    async def unnamed(address, flags):
        raise OSError("not found")

    monkeypatch.setattr(loop, "getnameinfo", named)
    assert await reverse_lookup("127.0.0.1") == "fileserver.office.local"
    monkeypatch.setattr(loop, "getnameinfo", unnamed)
    assert await reverse_lookup("127.0.0.1") is None
