"""Storing machine scans, naming assets in alerts, and answering "do we use this?"."""

from __future__ import annotations

from hunter.db import Database
from hunter.inventory.hostscan import Found, HostScan
from hunter.inventory.scope import asset_of, watch_context, where_used
from hunter.inventory.sync import host_label, store_host_scan


def _scan(asset: str, *found: Found, partial: bool = False) -> HostScan:
    return HostScan(asset=asset, packages=list(found), partial=partial)


VENV = "~/.venv/lib/python3.12/site-packages"
GLOBAL = "/usr/lib/node_modules"


def test_asset_names_come_from_the_label_shape():
    assert asset_of("host:web-01/pypi:/opt/app/site-packages") == "host:web-01"
    assert asset_of("github:acme/api/services/web/package-lock.json") == "github:acme/api"
    assert asset_of("github:acme/api/dependency-graph.spdx.json") == "github:acme/api"
    assert asset_of("acme/api/package-lock.json") == "acme/api/package-lock.json"
    assert asset_of("manual") == "manual"


def test_host_scan_stores_one_source_per_location_and_normalizes_names(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    report = store_host_scan(
        db,
        _scan(
            "web-01",
            Found("pypi", "Django", "5.1.4", VENV),
            Found("npm", "typescript", "5.4.5", GLOBAL, 1),
            Found("openvsx", "MS-Python.python", "2024.4.1", "~/.vscode/extensions"),
            Found("pypi", "not a name!", "1", VENV),
        ),
    )
    assert {item.source for item in report.files} == {
        host_label("web-01", "pypi", VENV),
        host_label("web-01", "npm", GLOBAL),
        host_label("web-01", "openvsx", "~/.vscode/extensions"),
    }
    assert host_label("web-01", "pypi", VENV) == f"host:web-01/pypi:{VENV}"
    assert db.user_watch_names("pypi") == {"django"}
    assert db.user_watch_names("openvsx") == {"ms-python.python"}
    assert report.components == 3
    assert sum(item.skipped for item in report.files) == 1
    assert ("npm", "typescript") in report.new_names
    rows = db.user_watch_entries("npm", "typescript")
    assert rows[0]["direct"] == 1 and rows[0]["format"] == "host-scan"
    db.close()


def test_rescan_drops_locations_that_are_gone_but_never_touches_other_assets(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    store_host_scan(db, _scan("web-01", Found("pypi", "flask", "3.0.3", VENV), Found("npm", "left-pad", "1.3.0", GLOBAL)))
    store_host_scan(db, _scan("web-02", Found("npm", "left-pad", "1.3.0", GLOBAL)))
    report = store_host_scan(db, _scan("web-01", Found("pypi", "flask", "3.0.4", VENV)))
    assert report.removed_sources == [host_label("web-01", "npm", GLOBAL)]
    assert {row["source"] for row in db.user_watch_entries("npm", "left-pad")} == {host_label("web-02", "npm", GLOBAL)}
    assert {row["version"] for row in db.user_watch_entries("pypi", "flask")} == {"3.0.4"}
    db.close()


def test_a_partial_or_dry_run_scan_removes_nothing(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    store_host_scan(db, _scan("web-01", Found("pypi", "flask", "3.0.3", VENV), Found("npm", "left-pad", "1.3.0", GLOBAL)))
    partial = store_host_scan(db, _scan("web-01", Found("pypi", "flask", "3.0.3", VENV), partial=True))
    assert partial.partial and partial.removed_sources == []
    assert db.user_watch_names("npm") == {"left-pad"}
    dry = store_host_scan(db, _scan("web-01"), dry_run=True)
    assert dry.removed_sources == []
    assert db.user_watch_names("pypi") == {"flask"}
    db.close()


def test_a_scan_of_an_unrelated_prefix_cannot_remove_lookalike_assets(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    store_host_scan(db, _scan("web-010", Found("npm", "left-pad", "1.3.0", GLOBAL)))
    store_host_scan(db, _scan("web-01", Found("pypi", "flask", "3.0.3", VENV)))
    assert db.user_watch_names("npm") == {"left-pad"}
    db.close()


def test_watch_context_names_the_assets_that_list_a_package(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    store_host_scan(db, _scan("web-01", Found("npm", "left-pad", "1.3.0", GLOBAL)))
    db.replace_user_watch_source("github:acme/api/package-lock.json", "npm-lock", [("npm", "left-pad", "1.3.0", 1)])
    db.replace_user_watch_source("github:acme/api/web/package-lock.json", "npm-lock", [("npm", "left-pad", "1.2.0", 0)])
    context = watch_context(db, "npm", "left-pad", "1.3.0")
    assert context["assets"] == ["github:acme/api", "host:web-01"]
    assert context["exact_match"]
    db.close()


def test_where_used_answers_do_we_use_this(tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    store_host_scan(db, _scan("web-01", Found("npm", "left-pad", "1.3.0", GLOBAL, 1)))
    db.replace_user_watch_source("github:acme/api/package-lock.json", "npm-lock", [("npm", "left-pad", "1.2.0", 0)])
    found = where_used(db, "npm", "left-pad", "1.3.0")
    assert found["listed"] and found["exact_match"]
    assert [item["asset"] for item in found["assets"]] == ["github:acme/api", "host:web-01"]
    exact = {item["asset"]: item["exact_match"] for item in found["assets"]}
    assert exact == {"github:acme/api": False, "host:web-01": True}
    by_asset = {item["asset"]: item["sources"] for item in found["assets"]}
    assert by_asset["github:acme/api"][0]["version"] == "1.2.0"
    assert not where_used(db, "npm", "is-odd")["listed"]
    assert where_used(db, "npm", "left-pad")["exact_match"] is None
    db.close()
