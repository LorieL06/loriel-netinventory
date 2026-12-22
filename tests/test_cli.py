import json

import pytest
import servers as fake

from netinv.cli import main


@pytest.fixture
def lab(servers, tmp_path, tls_context):
    ports = {
        "ssh": servers.start(fake.greeting(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")),
        "ftp": servers.start(fake.greeting(b"220 (vsFTPd 3.0.5)\r\n")),
        "http": servers.start(fake.http(headers={"Server": "nginx/1.24.0"}, body="<title>Panel</title>")),
        "https": servers.start(fake.http(body="<title>NAS</title>"), tls=tls_context("expiring")),
        "redis": servers.start(fake.redis()),
    }
    config = tmp_path / "lab.yml"
    config.write_text(
        "\n".join(
            [
                "name: lab",
                "database: lab.db",
                "allowlist: [127.0.0.1/32]",
                "ports:",
                f"  list: [{', '.join(str(port) for port in ports.values())}]",
                "  hints:",
                f"    {ports['https']}: https",
                f"    {ports['redis']}: redis",
                "scan:",
                "  rate: 500",
                "  connect_timeout: 1",
                "  banner_timeout: 0.4",
            ]
        ),
        encoding="utf-8",
    )
    return {"servers": servers, "ports": ports, "config": str(config), "dir": tmp_path}


def test_full_workflow(lab, capsys):
    config = lab["config"]
    assert main(["scan", "--config", config, "--quiet"]) == 0
    out = capsys.readouterr().out
    assert "scan #1: 1 live host(s), 5 open service(s)" in out
    assert "first scan stored as baseline" in out

    lab["servers"].stop(lab["ports"]["ftp"])
    assert main(["scan", "--config", config, "--quiet"]) == 0
    out = capsys.readouterr().out
    assert "1 change(s) since scan #1" in out
    assert f"port_closed      127.0.0.1:{lab['ports']['ftp']}" in out

    assert main(["diff", "--last", "--config", config, "--exit-code"]) == 1
    assert "port_closed" in capsys.readouterr().out
    assert main(["diff", "--from", "1", "--to", "1", "--config", config, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["changes"] == []

    for fmt in ("md", "html", "json", "csv"):
        out_file = lab["dir"] / f"report.{fmt}"
        assert main(["report", "--config", config, "--format", fmt, "--out", str(out_file)]) == 0
        assert out_file.stat().st_size > 0
    capsys.readouterr()
    markdown = (lab["dir"] / "report.md").read_text()
    assert "redis-no-auth" in markdown
    assert "cert-expiring" in markdown
    assert "OpenSSH 9.6p1" in markdown

    assert main(["report", "--config", config, "--scan", "1"]) == 0
    assert "First scan in this inventory" in capsys.readouterr().out

    assert main(["hosts", "--config", config]) == 0
    assert "127.0.0.1" in capsys.readouterr().out
    assert main(["scans", "--config", config]) == 0
    assert capsys.readouterr().out.count("lab") == 2

    assert main(["export", "--config", config]) == 0
    assert len(json.loads(capsys.readouterr().out)["scans"]) == 2
    assert main(["export", "--config", config, "--format", "csv"]) == 0
    assert capsys.readouterr().out.count("127.0.0.1") == 9


def test_scan_overrides_and_no_changes(lab, capsys):
    port = str(lab["ports"]["ssh"])
    assert main(["scan", "-c", lab["config"], "-q", "--ports", port, "--target", "127.0.0.1"]) == 0
    assert main(["scan", "-c", lab["config"], "-q", "--ports", port, "--no-dns"]) == 0
    assert "no changes since scan #1" in capsys.readouterr().out
    assert main(["diff", "-c", lab["config"]]) == 0
    assert "no changes" in capsys.readouterr().out


def test_scan_refuses_out_of_scope_targets(lab, capsys):
    assert main(["scan", "-c", lab["config"], "-t", "127.0.0.2"]) == 2
    assert "outside the allowlist" in capsys.readouterr().err


def test_scan_refuses_public_range(tmp_path, capsys):
    config = tmp_path / "public.yml"
    config.write_text("allowlist: [198.51.100.0/30]\nports: {list: [80]}\n", encoding="utf-8")
    assert main(["scan", "-c", str(config)]) == 2
    assert "--allow-public" in capsys.readouterr().err


def test_errors_on_empty_inventory(tmp_path, capsys):
    db = str(tmp_path / "empty.db")
    assert main(["diff", "--db", db]) == 2
    assert "two scans" in capsys.readouterr().err
    assert main(["diff", "--db", db, "--from", "1"]) == 2
    assert main(["diff", "--db", db, "--from", "1", "--to", "2"]) == 2
    assert main(["report", "--db", db]) == 2
    assert main(["report", "--db", db, "--scan", "7"]) == 2
    assert main(["hosts", "--db", db]) == 0
    assert main(["scans", "--db", db]) == 0
    assert "no scans" in capsys.readouterr().out


def test_bad_config_and_profile(tmp_path, capsys):
    assert main(["scan", "-c", str(tmp_path / "nope.yml")]) == 2
    config = tmp_path / "c.yml"
    config.write_text("allowlist: [127.0.0.1]\n", encoding="utf-8")
    assert main(["scan", "-c", str(config), "--profile", "huge"]) == 2
    assert "unknown port profile" in capsys.readouterr().err


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "netinv 0.1.0" in capsys.readouterr().out


def test_module_entry_point():
    import subprocess
    import sys

    completed = subprocess.run([sys.executable, "-m", "netinv", "--version"], capture_output=True, text=True)
    assert completed.stdout.strip() == "netinv 0.1.0"
