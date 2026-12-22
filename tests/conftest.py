from __future__ import annotations

import pytest
from servers import BackgroundLoop, make_certificate, server_tls_context


@pytest.fixture
def servers():
    loop = BackgroundLoop()
    yield loop
    loop.close()


@pytest.fixture(scope="session")
def certificates(tmp_path_factory):
    directory = tmp_path_factory.mktemp("certs")
    return {
        "valid": make_certificate(directory, "printer.office.local", 365),
        "expiring": make_certificate(directory, "nas.office.local", 10),
        "expired": make_certificate(directory, "old-router.office.local", 30, days_offset=-60),
    }


@pytest.fixture
def tls_context(certificates):
    def build(kind: str = "valid"):
        return server_tls_context(*certificates[kind])

    return build
