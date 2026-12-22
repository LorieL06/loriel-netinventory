from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

NAME_LABELS = {
    bytes.fromhex("550403"): "CN",
    bytes.fromhex("55040a"): "O",
    bytes.fromhex("55040b"): "OU",
    bytes.fromhex("550406"): "C",
    bytes.fromhex("550407"): "L",
    bytes.fromhex("550408"): "ST",
}

TAG_SEQUENCE = 0x30
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_EXPLICIT_VERSION = 0xA0


class CertificateParseError(ValueError):
    pass


@dataclass(frozen=True)
class CertificateInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    def days_left(self, now: datetime | None = None) -> int:
        moment = now or datetime.now(UTC)
        return (self.not_after - moment).days


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise CertificateParseError("truncated element")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        size = length & 0x7F
        if size == 0 or size > 4 or offset + size > len(data):
            raise CertificateParseError("bad length field")
        length = int.from_bytes(data[offset : offset + size], "big")
        offset += size
    end = offset + length
    if end > len(data):
        raise CertificateParseError("element runs past the end")
    return tag, data[offset:end], end


def _children(data: bytes) -> list[tuple[int, bytes]]:
    items = []
    offset = 0
    while offset < len(data):
        tag, value, offset = _read_tlv(data, offset)
        items.append((tag, value))
    return items


def _decode_name(data: bytes) -> str:
    parts = []
    for _, relative_name in _children(data):
        for _, attribute in _children(relative_name):
            pair = _children(attribute)
            if len(pair) < 2:
                continue
            label = NAME_LABELS.get(pair[0][1])
            if label:
                parts.append(f"{label}={pair[1][1].decode('utf-8', 'replace')}")
    return ", ".join(parts)


def _decode_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if tag == TAG_UTC_TIME:
        year = int(text[:2])
        text = f"{1900 + year if year >= 50 else 2000 + year}{text[2:]}"
    elif tag != TAG_GENERALIZED_TIME:
        raise CertificateParseError("unexpected time type")
    if not text.endswith("Z"):
        raise CertificateParseError("only UTC times are supported")
    return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)


def parse_certificate(der: bytes) -> CertificateInfo:
    try:
        tag, certificate, _ = _read_tlv(der, 0)
        if tag != TAG_SEQUENCE:
            raise CertificateParseError("not a DER certificate")
        fields = _children(_children(certificate)[0][1])
        if fields[0][0] == TAG_EXPLICIT_VERSION:
            fields = fields[1:]
        issuer = _decode_name(fields[2][1])
        validity = _children(fields[3][1])
        subject = _decode_name(fields[4][1])
        not_before = _decode_time(*validity[0])
        not_after = _decode_time(*validity[1])
    except (IndexError, ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, CertificateParseError):
            raise
        raise CertificateParseError(str(exc)) from exc
    return CertificateInfo(subject, issuer, not_before, not_after)
