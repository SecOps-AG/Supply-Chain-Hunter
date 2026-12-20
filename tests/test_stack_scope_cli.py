"""The scan-host, github and where commands, and the assets line in alerts. Offline: GitHub is faked."""

from __future__ import annotations

import json

import pytest

from hunter.cli import main
from hunter.db import Database
from hunter.webhook import watch_line


def _write(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    db_path = tmp_path / "hunter.sqlite3"
    for name in ("HUNTER_WATCH_MODE", "HUNTER_ALERT_SCOPE", "HUNTER_WATCHLIST_PATHS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HUNTER_DB", str(db_path))
    monkeypatch.setenv("HUNTER_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.delenv("HUNTER_GITHUB_TOKEN", raising=False)
    return db_path


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "srv"
    folder = root / "app" / "venv" / "lib" / "python3.12" / "site-packages" / "flask-3.0.3.dist-info"
    _write(folder / "METADATA", "Name: Flask\nVersion: 3.0.3\n")
    _write(root / "app" / "node_modules" / "left-pad" / "package.json", json.dumps({"name": "left-pad", "version": "1.3.0"}))
    return root


def test_scan_host_stores_rows_under_the_asset(cli_env, project, capsys):
    assert main(["watchlist", "scan-host", "--no-defaults", "--root", str(project), "--asset", "web-01"]) == 0
    out = capsys.readouterr().out
    assert "host:web-01/pypi:" in out
    db = Database(cli_env)
    assert db.user_watch_names("pypi") == {"flask"}
    assert db.user_watch_names("npm") == {"left-pad"}
    db.close()


def test_scan_host_output_writes_an_sbom_and_stores_nothing(cli_env, project, tmp_path, capsys):
    out_file = tmp_path / "web-01.cdx.json"
    assert main(
        ["watchlist", "scan-host", "--no-defaults", "--root", str(project), "--asset", "web-01", "--output", str(out_file)]
    ) == 0
    bom = json.loads(out_file.read_text(encoding="utf-8"))
    assert {item["purl"] for item in bom["components"]} == {"pkg:pypi/Flask@3.0.3", "pkg:npm/left-pad@1.3.0"}
    db = Database(cli_env)
    assert not db.has_user_watch()
    db.close()
    assert main(["watchlist", "import", str(out_file)]) == 0
    db = Database(cli_env)
    assert db.user_watch_names("pypi") == {"flask"}
    db.close()


def test_where_reports_assets_and_exit_codes(cli_env, project, capsys):
    main(["watchlist", "scan-host", "--no-defaults", "--root", str(project), "--asset", "web-01"])
    capsys.readouterr()
    assert main(["watchlist", "where", "pypi", "Flask", "3.0.3"]) == 0
    out = capsys.readouterr().out
    assert "pypi flask: listed by 1 assets; 3.0.3 listed exactly: yes" in out
    assert "host:web-01\t3.0.3" in out
    assert main(["watchlist", "where", "npm", "is-odd"]) == 1
    assert "not on your watchlist" in capsys.readouterr().out


def test_github_needs_a_target(cli_env, capsys):
    assert main(["watchlist", "github"]) == 2
    assert "OWNER/REPO" in capsys.readouterr().err


def test_github_command_scans_with_a_faked_client(cli_env, monkeypatch, capsys):
    calls = []

    def fake_fetch(method, url, body, headers, timeout):
        calls.append(url)
        if url.endswith("/repos/acme/api"):
            return 200, json.dumps({"default_branch": "main"}).encode()
        if url.endswith("/git/trees/main?recursive=1"):
            tree = [{"path": "requirements.txt", "type": "blob", "sha": "s1", "size": 17}]
            return 200, json.dumps({"tree": tree, "truncated": False}).encode()
        if url.endswith("/git/blobs/s1"):
            return 200, b"requests==2.31.0\n"
        return 404, b"{}"

    import hunter.actions.github as github_module

    real = github_module.GitHubClient

    class FakeClient(real):
        def __init__(self, token="", **kwargs):
            super().__init__(token, fetch=fake_fetch, api="https://api.github.test")

    monkeypatch.setattr(github_module, "GitHubClient", FakeClient)
    assert main(["watchlist", "github", "acme/api"]) == 0
    out = capsys.readouterr().out
    assert "github:acme/api/requirements.txt" in out
    assert "HUNTER_GITHUB_TOKEN is not set" in out
    db = Database(cli_env)
    assert db.user_watch_names("pypi") == {"requests"}
    db.close()


def test_alert_line_names_the_assets():
    watch = {
        "listed": True,
        "direct": True,
        "exact_match": True,
        "pinned_versions": ["1.0.1"],
        "assets": ["github:acme/api", "host:web-01"],
    }
    assert watch_line(watch) == (
        "On your watchlist (direct). Your files pin this exact version. Used by: github:acme/api, host:web-01."
    )


def test_formats_lists_the_new_report_formats(cli_env, capsys):
    assert main(["watchlist", "formats"]) == 0
    out = capsys.readouterr().out
    for fmt in ("osv-scanner", "trivy", "syft-json"):
        assert f"{fmt}\t" in out
