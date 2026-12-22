import ssl

import pytest
from cryptography import x509

from netinv.x509lite import CertificateParseError, parse_certificate


@pytest.mark.parametrize("kind", ["valid", "expiring", "expired"])
def test_matches_cryptography(certificates, kind):
    cert_path, _ = certificates[kind]
    pem = cert_path.read_text()
    der = ssl.PEM_cert_to_DER_cert(pem)
    reference = x509.load_pem_x509_certificate(pem.encode())
    info = parse_certificate(der)
    common_name = reference.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    assert info.subject == f"CN={common_name}, O=Test Office"
    assert info.self_signed
    assert info.not_after == reference.not_valid_after_utc
    assert info.not_before == reference.not_valid_before_utc


def test_days_left(certificates):
    der = ssl.PEM_cert_to_DER_cert(certificates["expired"][0].read_text())
    assert parse_certificate(der).days_left() < 0


@pytest.mark.parametrize("blob", [b"", b"\x02\x01\x00", b"\x30\x05\x30\x03", b"\x30\x84\xff\xff\xff\xff", b"\x30"])
def test_garbage_is_rejected(blob):
    with pytest.raises(CertificateParseError):
        parse_certificate(blob)
