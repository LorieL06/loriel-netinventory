from __future__ import annotations

import argparse
import asyncio
import contextlib
import ssl
import struct
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

HOST = "127.0.0.1"


def greeting(text: bytes):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(text)
        with contextlib.suppress(Exception):
            await writer.drain()
            await asyncio.wait_for(reader.read(1024), 3)
        writer.close()

    return handle


def web(status: str, headers: dict[str, str], body: str = ""):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        payload = body.encode()
        lines = [f"HTTP/1.1 {status}", "Connection: close", f"Content-Length: {len(payload)}"]
        lines += [f"{name}: {value}" for name, value in headers.items()]
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
        with contextlib.suppress(Exception):
            await writer.drain()
        writer.close()

    return handle


async def redis(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while line := await reader.readline():
        if line.strip().upper() == b"PING":
            writer.write(b"+PONG\r\n")
        else:
            info = b"# Server\r\nredis_version:7.0.15\r\n"
            writer.write(b"$%d\r\n%s\r\n" % (len(info), info))
        await writer.drain()
    writer.close()


def mysql_greeting(version: str) -> bytes:
    body = b"\x0a" + version.encode() + b"\x00" + struct.pack("<I", 7) + b"12345678\x00\xff\xf7"
    return struct.pack("<I", len(body))[:3] + b"\x00" + body


def tls_context(days_left: int) -> ssl.SSLContext | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nas.ofis.local")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=300))
        .not_valid_after(now + timedelta(days=days_left))
        .sign(key, hashes.SHA256())
    )
    folder = Path(tempfile.mkdtemp(prefix="netinv-lab-"))
    cert_file, key_file = folder / "lab.crt", folder / "lab.key"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context


def services(variant: int) -> dict[int, tuple[object, ssl.SSLContext | None]]:
    ssh_version = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n" if variant == 1 else b"SSH-2.0-OpenSSH_9.6p1\r\n"
    lab = {
        2222: (greeting(ssh_version), None),
        8080: (web("200 OK", {"Server": "nginx/1.24.0"}, "<title>Muhasebe Paneli</title>"), None),
        8081: (web("301 Moved Permanently", {"Location": "https://127.0.0.1:8443/"}), None),
        6380: (redis, None),
        3307: (greeting(mysql_greeting("8.0.36-0ubuntu0.24.04.1")), None),
    }
    if variant == 1:
        lab[2121] = (greeting(b"220 (vsFTPd 3.0.5)\r\n"), None)
    else:
        lab[2323] = (greeting(b"\xff\xfd\x18\xff\xfd\x20\r\nlogin: "), None)
    context = tls_context(12)
    if context:
        lab[8443] = (web("200 OK", {"Server": "lighttpd/1.4.69"}, "<title>NAS</title>"), context)
    return lab


async def run(variant: int) -> None:
    servers = []
    for port, (handler, context) in sorted(services(variant).items()):
        servers.append(await asyncio.start_server(handler, HOST, port, ssl=context))
        print(f"listening on {HOST}:{port}")
    print("demo lab is up, press Ctrl+C to stop")
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main() -> None:
    parser = argparse.ArgumentParser(description="Fake office services on 127.0.0.1 for trying netinv.")
    parser.add_argument("--variant", type=int, choices=(1, 2), default=1, help="2 simulates a changed network")
    args = parser.parse_args()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run(args.variant))


if __name__ == "__main__":
    main()
