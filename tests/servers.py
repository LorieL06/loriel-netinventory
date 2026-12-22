from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import struct
import threading
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class BackgroundLoop:
    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.servers: dict[int, asyncio.Server] = {}

    def start(self, handler: Handler, tls: ssl.SSLContext | None = None) -> int:
        async def create() -> asyncio.Server:
            return await asyncio.start_server(handler, "127.0.0.1", 0, ssl=tls)

        server = asyncio.run_coroutine_threadsafe(create(), self.loop).result(5)
        port = server.sockets[0].getsockname()[1]
        self.servers[port] = server
        return port

    def stop(self, port: int) -> None:
        server = self.servers.pop(port)

        async def shutdown() -> None:
            server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), 2)

        asyncio.run_coroutine_threadsafe(shutdown(), self.loop).result(5)

    def close(self) -> None:
        for port in list(self.servers):
            self.stop(port)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def _finish(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        await writer.drain()
        writer.close()
        await writer.wait_closed()


def greeting(text: bytes) -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(text)
        await writer.drain()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(1024), 2)
        await _finish(writer)

    return handle


def http(status: str = "200 OK", headers: dict[str, str] | None = None, body: str = "") -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
        lines = [f"HTTP/1.1 {status}"]
        merged = {"Content-Type": "text/html", "Connection": "close"} | (headers or {})
        lines += [f"{name}: {value}" for name, value in merged.items()]
        payload = body.encode()
        lines.append(f"Content-Length: {len(payload)}")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
        await _finish(writer)

    return handle


def redis(require_auth: bool = False, version: str = "7.2.4") -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            try:
                line = await asyncio.wait_for(reader.readline(), 2)
            except (TimeoutError, ConnectionError):
                break
            if not line:
                break
            command = line.strip().upper()
            if require_auth:
                writer.write(b"-NOAUTH Authentication required.\r\n")
            elif command == b"PING":
                writer.write(b"+PONG\r\n")
            elif command.startswith(b"INFO"):
                info = f"# Server\r\nredis_version:{version}\r\nredis_mode:standalone\r\n".encode()
                writer.write(b"$%d\r\n%s\r\n" % (len(info), info))
            else:
                writer.write(b"-ERR unknown command\r\n")
            await writer.drain()
        await _finish(writer)

    return handle


def mysql_greeting(version: str = "8.0.36") -> bytes:
    body = b"\x0a" + version.encode() + b"\x00" + struct.pack("<I", 42) + b"abcdefgh\x00" + b"\xff\xf7"
    return struct.pack("<I", len(body))[:3] + b"\x00" + body


def postgres(answer: bytes = b"N") -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            request = await asyncio.wait_for(reader.readexactly(8), 2)
            if request == struct.pack("!II", 8, 80877103):
                writer.write(answer)
        await _finish(writer)

    return handle


def rdp() -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.readexactly(19), 2)
            writer.write(bytes.fromhex("030000130ed000001234000201080002000000"))
        await _finish(writer)

    return handle


def silent() -> Handler:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(1024), 1)
        await _finish(writer)

    return handle


def make_certificate(directory: Path, common_name: str, days_valid: int, days_offset: int = 0) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Office"),
        ]
    )
    start = datetime.now(UTC).replace(microsecond=0) + timedelta(days=days_offset)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start - timedelta(days=1))
        .not_valid_after(start + timedelta(days=days_valid))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{common_name}.crt"
    key_path = directory / f"{common_name}.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return cert_path, key_path


def server_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context
