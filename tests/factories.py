from netinv.models import HostRecord, ScanResult, ServiceRecord


def svc(ip, port, service="unknown", **fields):
    return ServiceRecord(ip=ip, port=port, service=service, **fields)


def scan(name="office", hosts=None, started="2026-12-01T09:00:00+00:00"):
    return ScanResult(
        name=name,
        started_at=started,
        finished_at=started,
        target_count=254,
        port_count=30,
        hosts=hosts or [],
    )


def host(ip, *services, hostname=None):
    return HostRecord(ip=ip, hostname=hostname, services=list(services))
