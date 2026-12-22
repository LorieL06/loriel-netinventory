from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from netinv.models import ScanResult, ServiceRecord
from netinv.storage import ip_sort_key

SEVERITY_ORDER = ("high", "medium", "low", "info")
DATABASE_SERVICES = {"mysql": "MySQL", "postgresql": "PostgreSQL", "mssql": "SQL Server", "mongodb": "MongoDB"}


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    ip: str
    port: int
    message: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _service_rules(service: ServiceRecord) -> list[tuple[str, str, str]]:
    name = service.service
    port = service.port
    results: list[tuple[str, str, str]] = []
    if name == "telnet" or port == 23:
        results.append(("high", "telnet-open", "Telnet is open, logins travel in clear text"))
    if name == "ftp":
        results.append(("medium", "ftp-open", "FTP is open, credentials are not encrypted, prefer SFTP"))
    if name in ("smb", "netbios-ssn") or port in (139, 445):
        results.append(("medium", "smb-exposed", "SMB file sharing is reachable, keep it inside the LAN"))
    if name == "rdp" or port == 3389:
        results.append(("high", "rdp-exposed", "RDP is reachable, put it behind a VPN and require NLA"))
    if name == "vnc":
        results.append(("medium", "vnc-exposed", "VNC remote desktop is reachable"))
    if name == "redis":
        if service.auth_required is False:
            results.append(("high", "redis-no-auth", "Redis answers commands without a password"))
        else:
            results.append(("medium", "redis-exposed", "Redis port is reachable from the network"))
    if name in DATABASE_SERVICES:
        label = DATABASE_SERVICES[name]
        results.append(("medium", "database-exposed", f"{label} port is reachable from the network"))
    if name == "http" and service.http_status is not None and service.https_redirect is False:
        results.append(("low", "http-no-https", "plain HTTP does not redirect to HTTPS"))
    return results


def _certificate_rules(service: ServiceRecord, warning_days: int, now: datetime) -> list[tuple[str, str, str]]:
    if not service.tls_not_after:
        return []
    expires = datetime.fromisoformat(service.tls_not_after)
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    days_left = (expires - now).days
    results: list[tuple[str, str, str]] = []
    if expires <= now:
        results.append(("high", "cert-expired", f"TLS certificate expired on {expires.date()}"))
    elif days_left <= warning_days:
        results.append(("medium", "cert-expiring", f"TLS certificate expires in {days_left} days"))
    if service.tls_subject and service.tls_subject == service.tls_issuer:
        results.append(("info", "cert-self-signed", "TLS certificate is self-signed"))
    return results


def assess(scan: ScanResult, warning_days: int = 30, now: datetime | None = None) -> list[Finding]:
    moment = now or datetime.now(UTC)
    findings = []
    for host in scan.hosts:
        for service in host.services:
            rules = _service_rules(service) + _certificate_rules(service, warning_days, moment)
            findings.extend(
                Finding(severity, rule, host.ip, service.port, message) for severity, rule, message in rules
            )
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.index(item.severity), ip_sort_key(item.ip), item.port, item.rule),
    )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts
