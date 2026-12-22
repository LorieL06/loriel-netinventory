from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from netinv import __version__
from netinv.config import Config, ConfigError, load_config
from netinv.diff import Change, compare
from netinv.ports import PortError, load_profile, parse_port_spec
from netinv.report import FORMATS, Report, csv_rows, render, write_csv
from netinv.risks import assess
from netinv.scanner import ScanSettings, scan_network
from netinv.scope import Scope, ScopeError
from netinv.storage import Inventory

DEFAULT_DB = Path("netinv.db")


class CliError(Exception):
    pass


def _optional_config(args: argparse.Namespace) -> Config | None:
    if not getattr(args, "config", None):
        return None
    return load_config(args.config)


def _database(args: argparse.Namespace, config: Config | None) -> Path:
    if args.db:
        return Path(args.db)
    if config is not None:
        return config.database
    return DEFAULT_DB


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _short_time(value: str) -> str:
    return value[:16].replace("T", " ")


def _format_change(change: Change) -> str:
    where = change.ip if change.port is None else f"{change.ip}:{change.port}"
    return f"  {change.kind:<16} {where:<22} {change.detail}"


def _progress_printer(quiet: bool):
    if quiet or not sys.stderr.isatty():
        return None
    last = [0.0]

    def show(done: int, total: int) -> None:
        now = time.monotonic()
        if done == total or now - last[0] > 0.2:
            last[0] = now
            sys.stderr.write(f"\r  probing {done}/{total}")
            if done == total:
                sys.stderr.write("\n")
            sys.stderr.flush()

    return show


def cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    scope = Scope.from_entries(config.allowlist, allow_public=args.allow_public, max_hosts=config.max_hosts)
    targets = args.target or config.targets or None
    addresses = scope.expand(targets)
    ports = config.ports
    if args.profile:
        ports = load_profile(args.profile)
    if args.ports:
        ports = parse_port_spec(args.ports)
    settings = ScanSettings(
        concurrency=config.concurrency,
        rate=config.rate,
        connect_timeout=config.connect_timeout,
        banner_timeout=config.banner_timeout,
        reverse_dns=config.reverse_dns and not args.no_dns,
        hints=config.hints,
    )
    if not args.quiet:
        print(
            f"scanning {len(addresses)} address(es) x {len(ports)} port(s), "
            f"rate {settings.rate:g}/s, concurrency {settings.concurrency}",
            file=sys.stderr,
        )
    started = time.monotonic()
    result, stats = asyncio.run(
        scan_network(config.name, addresses, ports, settings, progress=_progress_printer(args.quiet))
    )
    elapsed = time.monotonic() - started
    with Inventory(_database(args, config)) as inventory:
        scan_id = inventory.save_scan(result)
        previous_id = inventory.previous_scan_id(scan_id)
        previous = inventory.load_scan(previous_id) if previous_id else None
    print(
        f"scan #{scan_id}: {len(result.hosts)} live host(s), {result.service_count} open service(s), "
        f"{stats.attempts} connection attempts in {elapsed:.1f}s"
    )
    findings = assess(result, config.cert_warning_days)
    high = sum(1 for item in findings if item.severity == "high")
    if findings:
        print(f"{len(findings)} finding(s), {high} high")
    if previous is None:
        print("first scan stored as baseline")
        return 0
    changes = compare(previous, result)
    if changes:
        print(f"{len(changes)} change(s) since scan #{previous_id}:")
        for change in changes:
            print(_format_change(change))
    else:
        print(f"no changes since scan #{previous_id}")
    return 0


def _pick_pair(inventory: Inventory, args: argparse.Namespace) -> tuple[int, int]:
    if args.from_id is not None or args.to_id is not None:
        if args.from_id is None or args.to_id is None:
            raise CliError("--from and --to must be used together")
        return args.from_id, args.to_id
    ids = inventory.scan_ids()
    if len(ids) < 2:
        raise CliError("need at least two scans to diff, run 'netinv scan' again later")
    return ids[-2], ids[-1]


def cmd_diff(args: argparse.Namespace) -> int:
    config = _optional_config(args)
    with Inventory(_database(args, config)) as inventory:
        old_id, new_id = _pick_pair(inventory, args)
        old, new = inventory.load_scan(old_id), inventory.load_scan(new_id)
    if old is None or new is None:
        raise CliError(f"scan #{old_id if old is None else new_id} does not exist")
    changes = compare(old, new)
    if args.json:
        payload = {"from": old_id, "to": new_id, "changes": [change.to_dict() for change in changes]}
        print(json.dumps(payload, indent=2))
    elif changes:
        print(f"{len(changes)} change(s) between scan #{old_id} and #{new_id}:")
        for change in changes:
            print(_format_change(change))
    else:
        print(f"no changes between scan #{old_id} and #{new_id}")
    return 1 if args.exit_code and changes else 0


def cmd_report(args: argparse.Namespace) -> int:
    config = _optional_config(args)
    warning_days = args.cert_days if args.cert_days is not None else (config.cert_warning_days if config else 30)
    with Inventory(_database(args, config)) as inventory:
        scan_id = args.scan if args.scan is not None else (inventory.scan_ids() or [None])[-1]
        if scan_id is None:
            raise CliError("the inventory is empty, run 'netinv scan' first")
        scan = inventory.load_scan(scan_id)
        if scan is None:
            raise CliError(f"scan #{scan_id} does not exist")
        previous_id = inventory.previous_scan_id(scan_id)
        previous = inventory.load_scan(previous_id) if previous_id else None
    changes = compare(previous, scan) if previous else None
    report = Report(scan=scan, findings=assess(scan, warning_days), changes=changes, previous_id=previous_id)
    _write(render(report, args.format), args.out)
    return 0


def cmd_hosts(args: argparse.Namespace) -> int:
    config = _optional_config(args)
    with Inventory(_database(args, config)) as inventory:
        history = inventory.host_history()
    if not history:
        print("no hosts recorded yet")
        return 0
    print(f"{'HOST':<18}{'NAME':<26}{'FIRST SEEN':<18}{'LAST SEEN':<18}{'SEEN':>5}  OPEN PORTS (latest)")
    for item in history:
        ports = ",".join(str(port) for port in item.open_ports) or "-"
        name = (item.hostname or "-")[:24]
        first, last = _short_time(item.first_seen), _short_time(item.last_seen)
        print(f"{item.ip:<18}{name:<26}{first:<18}{last:<18}{item.times_seen:>5}  {ports}")
    return 0


def cmd_scans(args: argparse.Namespace) -> int:
    config = _optional_config(args)
    with Inventory(_database(args, config)) as inventory:
        summaries = inventory.summaries()
    if not summaries:
        print("no scans recorded yet")
        return 0
    print(f"{'ID':>4}  {'STARTED (UTC)':<18}{'NAME':<20}{'HOSTS':>6}{'SERVICES':>10}")
    for item in summaries:
        started = _short_time(item.started_at)
        print(f"{item.id:>4}  {started:<18}{item.name[:18]:<20}{item.host_count:>6}{item.service_count:>10}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    config = _optional_config(args)
    warning_days = config.cert_warning_days if config else 30
    with Inventory(_database(args, config)) as inventory:
        scans = [scan for scan in (inventory.load_scan(i) for i in inventory.scan_ids()) if scan]
    if args.format == "json":
        payload = {"generator": f"netinv {__version__}", "scans": [asdict(scan) for scan in scans]}
        _write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", args.out)
    else:
        rows = [row for scan in scans for row in csv_rows(scan, assess(scan, warning_days))]
        _write(write_csv(rows), args.out)
    return 0


def _add_db_options(parser: argparse.ArgumentParser, config_required: bool = False) -> None:
    parser.add_argument("--config", "-c", required=config_required, help="YAML config file")
    parser.add_argument("--db", help="SQLite inventory file (overrides the config)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netinv",
        description="Network asset inventory and change detection for networks you are allowed to scan.",
    )
    parser.add_argument("--version", action="version", version=f"netinv {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="discover hosts and services and store the result")
    _add_db_options(scan, config_required=True)
    scan.add_argument("--target", "-t", action="append", help="limit to a subset of the allowlist, repeatable")
    scan.add_argument("--profile", help="port profile: quick, office or top100")
    scan.add_argument("--ports", "-p", help="explicit port list, e.g. 22,80,8000-8010")
    scan.add_argument("--allow-public", action="store_true", help="permit public ranges that are in the allowlist")
    scan.add_argument("--no-dns", action="store_true", help="skip reverse DNS even if the config enables it")
    scan.add_argument("--quiet", "-q", action="store_true")
    scan.set_defaults(handler=cmd_scan)

    diff = sub.add_parser("diff", help="show what changed between two scans")
    _add_db_options(diff)
    diff.add_argument("--last", action="store_true", help="compare the two most recent scans (default)")
    diff.add_argument("--from", dest="from_id", type=int, help="older scan id")
    diff.add_argument("--to", dest="to_id", type=int, help="newer scan id")
    diff.add_argument("--json", action="store_true", help="print the changes as JSON")
    diff.add_argument("--exit-code", action="store_true", help="exit with 1 when something changed")
    diff.set_defaults(handler=cmd_diff)

    report = sub.add_parser("report", help="render a report for a scan")
    _add_db_options(report)
    report.add_argument("--format", "-f", choices=FORMATS, default="md")
    report.add_argument("--scan", type=int, help="scan id, defaults to the latest")
    report.add_argument("--out", "-o", help="write to a file instead of stdout")
    report.add_argument("--cert-days", type=int, help="warn when a certificate expires within this many days")
    report.set_defaults(handler=cmd_report)

    hosts = sub.add_parser("hosts", help="list every host ever seen with first and last sighting")
    _add_db_options(hosts)
    hosts.set_defaults(handler=cmd_hosts)

    scans = sub.add_parser("scans", help="list stored scans")
    _add_db_options(scans)
    scans.set_defaults(handler=cmd_scans)

    export = sub.add_parser("export", help="dump the whole scan history")
    _add_db_options(export)
    export.add_argument("--format", "-f", choices=("json", "csv"), default="json")
    export.add_argument("--out", "-o", help="write to a file instead of stdout")
    export.set_defaults(handler=cmd_export)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ConfigError, ScopeError, PortError, CliError) as exc:
        print(f"netinv: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("netinv: interrupted", file=sys.stderr)
        return 130
