from __future__ import annotations

import asyncio
import contextlib
import html
import re
import ssl
import struct
from collections.abc import Awaitable, Callable

from netinv import __version__
from netinv.models import ServiceRecord
from netinv.ports import CLIENT_FIRST, WELL_KNOWN
from netinv.x509lite import CertificateParseError, parse_certificate

MAX_BANNER = 200
MAX_HTTP_BYTES = 32768

POSTGRES_SSL_REQUEST = struct.pack("!II", 8, 80877103)
RDP_NEGOTIATION_REQUEST = bytes.fromhex("030000130ee000000000000100080003000000")
RDP_PROTOCOLS = {0: "standard", 1: "tls", 2: "credssp", 8: "rdstls"}

SSH_PATTERN = re.compile(r"^SSH-([\d.]+)-([A-Za-z]+)[_-]?([\w.]*)")
SERVER_PATTERN = re.compile(r"^([A-Za-z][\w.-]*?)(?:/([\w.]+))?(?:\s|$)")
FTP_PRODUCTS = re.compile(
    r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server|Microsoft FTP Service|Serv-U)[ /]?v?([\d.]+[a-z]?)?",
    re.IGNORECASE,
)
SMTP_PRODUCTS = re.compile(r"(Postfix|Exim|Sendmail|hMailServer|Microsoft ESMTP MAIL Service)\s*([\d.]+)?")
TITLE_PATTERN = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

Connector = Callable[..., Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


def clean_text(raw: bytes | str, limit: int = MAX_BANNER) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = CONTROL_CHARS.sub("", text).replace("\r", "").strip()
    text = " | ".join(line.strip() for line in text.split("\n") if line.strip())
    return text[:limit]


def insecure_tls_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def read_some(reader: asyncio.StreamReader, wait: float, limit: int = 4096) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(limit), wait)
    except (TimeoutError, ConnectionError, OSError):
        return b""


async def read_until_close(reader: asyncio.StreamReader, wait: float, limit: int = MAX_HTTP_BYTES) -> bytes:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    chunks: list[bytes] = []
    size = 0
    while size < limit:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(min(4096, limit - size)), remaining)
        except (TimeoutError, ConnectionError, OSError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


async def close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), 1.0)


def classify_greeting(record: ServiceRecord, data: bytes, hint: str | None) -> None:
    if data.startswith(b"SSH-"):
        line = clean_text(data.split(b"\n", 1)[0])
        record.service, record.banner = "ssh", line
        match = SSH_PATTERN.match(line)
        if match:
            record.product, record.version = match.group(2), match.group(3)
        return
    if data[:1] == b"\xff":
        record.service = "telnet"
        record.banner = clean_text(bytes(byte for byte in data if byte < 0xF0))
        return
    if len(data) > 5 and data[3] == 0 and data[4] in (0x0A, 0xFF):
        _classify_mysql(record, data)
        return
    if data.startswith(b"RFB "):
        record.service, record.banner = "vnc", clean_text(data)
        record.product, record.version = "RFB", clean_text(data[4:])
        return
    text = clean_text(data)
    record.banner = text
    if data.startswith(b"220"):
        _classify_220(record, text, hint)
        return
    if data.startswith((b"+OK", b"* OK")):
        record.service = "pop3" if data.startswith(b"+OK") else "imap"
        return
    record.service = hint or "unknown"


def _classify_mysql(record: ServiceRecord, data: bytes) -> None:
    record.service = "mysql"
    if data[4] == 0xFF:
        record.banner = clean_text(data[7:])
        return
    version = data[5:].split(b"\x00", 1)[0].decode("ascii", "replace")
    record.banner = f"protocol 10, {version}"
    record.product = "MariaDB" if "mariadb" in version.lower() else "MySQL"
    record.version = version.split("-")[0] if record.product == "MySQL" else version.replace("5.5.5-", "")


def _classify_220(record: ServiceRecord, text: str, hint: str | None) -> None:
    smtp = SMTP_PRODUCTS.search(text)
    ftp = FTP_PRODUCTS.search(text)
    looks_like_smtp = "SMTP" in text.upper() or smtp is not None
    if hint in ("smtp", "smtps") or (looks_like_smtp and hint != "ftp"):
        record.service = "smtp"
        if smtp:
            record.product, record.version = smtp.group(1), smtp.group(2) or ""
        return
    record.service = "ftp"
    if ftp:
        record.product, record.version = ftp.group(1), ftp.group(2) or ""


def parse_http_response(record: ServiceRecord, data: bytes, secure: bool) -> bool:
    if not data.startswith(b"HTTP/"):
        return False
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    try:
        record.http_status = int(status_parts[1])
    except (IndexError, ValueError):
        return False
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), value.strip())
    record.service = "https" if secure else "http"
    record.http_server = clean_text(headers.get("server", ""), 120)
    record.banner = clean_text(lines[0], 120)
    title = TITLE_PATTERN.search(body)
    if title:
        record.http_title = clean_text(" ".join(html.unescape(title.group(1).decode("utf-8", "replace")).split()), 120)
    match = SERVER_PATTERN.match(record.http_server)
    if match:
        record.product, record.version = match.group(1), match.group(2) or ""
    if not secure:
        location = headers.get("location", "").lower()
        record.https_redirect = record.http_status in (301, 302, 303, 307, 308) and location.startswith("https://")
    return True


def http_request(host: str) -> bytes:
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netinv/{__version__}\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


class Prober:
    def __init__(
        self,
        connect: Connector,
        banner_timeout: float = 2.0,
        connect_timeout: float = 1.0,
        hints: dict[int, str] | None = None,
    ):
        self._connect = connect
        self.banner_timeout = banner_timeout
        self.connect_timeout = connect_timeout
        self.hints = hints or {}

    def hint_for(self, port: int) -> str | None:
        return self.hints.get(port) or WELL_KNOWN.get(port)

    async def fingerprint(
        self, ip: str, port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> ServiceRecord:
        record = ServiceRecord(ip=ip, port=port)
        hint = self.hint_for(port)
        try:
            await self._dispatch(record, hint, reader, writer)
        finally:
            await close_writer(writer)
        return record

    async def _dispatch(
        self, record: ServiceRecord, hint: str | None, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if hint not in CLIENT_FIRST:
            greeting = await read_some(reader, self.banner_timeout)
            if greeting:
                classify_greeting(record, greeting, hint)
                return
        if hint == "https":
            await close_writer(writer)
            await self.probe_tls(record)
        elif hint == "redis":
            await self.probe_redis(record, reader, writer)
        elif hint == "postgresql":
            await self.probe_postgres(record, reader, writer)
        elif hint == "rdp":
            await self.probe_rdp(record, reader, writer)
        elif hint in (None, "http", "unknown"):
            matched = await self.probe_http(record, reader, writer)
            if not matched and hint != "http":
                await self.probe_tls(record, quiet=True)
        else:
            record.service = hint

    async def _exchange(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, payload: bytes, until_close: bool = False
    ) -> bytes:
        try:
            writer.write(payload)
            await asyncio.wait_for(writer.drain(), self.banner_timeout)
        except (TimeoutError, ConnectionError, OSError):
            return b""
        if until_close:
            return await read_until_close(reader, self.banner_timeout)
        return await read_some(reader, self.banner_timeout)

    async def probe_http(
        self, record: ServiceRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        data = await self._exchange(reader, writer, http_request(record.ip), until_close=True)
        if b"plain http request was sent to https port" in data.lower():
            return False
        if parse_http_response(record, data, secure=False):
            return True
        if data:
            record.banner = clean_text(data)
        return False

    async def probe_tls(self, record: ServiceRecord, quiet: bool = False) -> None:
        try:
            reader, writer = await self._connect(
                record.ip, record.port, wait=self.connect_timeout * 3, ssl=insecure_tls_context()
            )
        except (TimeoutError, ConnectionError, OSError, ssl.SSLError):
            if not quiet:
                record.service = "https"
                record.banner = "tls handshake failed"
            return
        try:
            record.service = "https"
            ssl_object = writer.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
            if der:
                try:
                    certificate = parse_certificate(der)
                except CertificateParseError:
                    record.banner = "unreadable certificate"
                else:
                    record.tls_subject = certificate.subject
                    record.tls_issuer = certificate.issuer
                    record.tls_not_after = certificate.not_after.isoformat()
            data = await self._exchange(reader, writer, http_request(record.ip), until_close=True)
            if not parse_http_response(record, data, secure=True) and ssl_object:
                record.banner = record.banner or f"{ssl_object.version()}"
        finally:
            await close_writer(writer)

    async def probe_redis(
        self, record: ServiceRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        record.service = "redis"
        reply = await self._exchange(reader, writer, b"PING\r\n")
        record.banner = clean_text(reply.split(b"\r\n", 1)[0])
        if reply.startswith(b"+PONG"):
            record.auth_required = False
            record.product = "Redis"
            info = await self._exchange(reader, writer, b"INFO server\r\n", until_close=False)
            match = re.search(rb"redis_version:([\w.]+)", info)
            if match:
                record.version = match.group(1).decode("ascii")
        elif reply.startswith(b"-") and (b"AUTH" in reply.upper() or b"DENIED" in reply):
            record.auth_required = True
            record.product = "Redis"

    async def probe_postgres(
        self, record: ServiceRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        record.service = "postgresql"
        reply = await self._exchange(reader, writer, POSTGRES_SSL_REQUEST)
        if reply[:1] == b"S":
            record.product, record.banner = "PostgreSQL", "ssl supported"
        elif reply[:1] == b"N":
            record.product, record.banner = "PostgreSQL", "ssl not offered"

    async def probe_rdp(
        self, record: ServiceRecord, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        record.service = "rdp"
        reply = await self._exchange(reader, writer, RDP_NEGOTIATION_REQUEST)
        if len(reply) >= 11 and reply[:2] == b"\x03\x00" and reply[5] == 0xD0:
            record.product = "RDP"
            if len(reply) >= 19 and reply[11] == 0x02:
                protocol = int.from_bytes(reply[15:19], "little")
                record.banner = f"x224 confirm, protocol {RDP_PROTOCOLS.get(protocol, protocol)}"
            elif len(reply) >= 12 and reply[11] == 0x03:
                record.banner = "x224 confirm, negotiation failure"
            else:
                record.banner = "x224 confirm"
