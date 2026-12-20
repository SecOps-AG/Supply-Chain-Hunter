"""The machine scanner reads installed-package records as text. Every tree here is built in tmp_path;
nothing in it is a real package, and nothing is imported, installed or run."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from hunter.actions import ECOSYSTEM as ACTIONS_ECOSYSTEM
from hunter.crates import ECOSYSTEM as CRATES_ECOSYSTEM
from hunter.inventory import hostscan
from hunter.inventory.parsers import parse
from hunter.openvsx import ECOSYSTEM as OPENVSX_ECOSYSTEM
from hunter.rubygems import ECOSYSTEM as RUBYGEMS_ECOSYSTEM


def _write(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _dist(site, name: str, version: str, kind: str = "dist-info"):
    folder = site / f"{name.replace('-', '_')}-{version}.{kind}"
    meta = "METADATA" if kind == "dist-info" else "PKG-INFO"
    _write(folder / meta, f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nName: not-a-header\n")


def _npm(node_modules, name: str, version: str):
    _write(node_modules / name / "package.json", json.dumps({"name": name, "version": version}))


def _found(scan) -> set[tuple[str, str, str]]:
    return {(item.ecosystem, item.name, item.version) for item in scan.packages}


@pytest.fixture
def machine(tmp_path):
    home = tmp_path / "home" / "andrew"
    site = home / ".venv" / "lib" / "python3.12" / "site-packages"
    _dist(site, "requests", "2.31.0")
    _dist(site, "old-style", "0.9", kind="egg-info")
    _write(site / "requests" / "__init__.py", "raise SystemExit('never imported')\n")

    global_npm = tmp_path / "usr" / "lib" / "node_modules"
    _npm(global_npm, "typescript", "5.4.5")
    _npm(global_npm, "@angular/cli", "17.3.0")
    _npm(global_npm / "@angular" / "cli" / "node_modules", "chalk", "4.1.2")

    ext = home / ".vscode" / "extensions"
    _write(
        ext / "ms-python.python-2024.4.1" / "package.json",
        json.dumps({"publisher": "ms-python", "name": "python", "version": "2024.4.1"}),
    )
    _write(ext / "extensions.json", "[]")

    specs = home / ".gem" / "ruby" / "3.2.0" / "specifications"
    _write(specs / "rack-3.0.8.gemspec", "raise 'never read'\n")
    _write(specs / "nokogiri-1.16.0-x86_64-linux.gemspec", "raise 'never read'\n")
    _write(specs / "net-http-2fa-0.1.0.gemspec", "")

    cargo = home / ".cargo"
    _write(
        cargo / ".crates2.json",
        json.dumps(
            {
                "installs": {
                    "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)": {},
                    "mytool 0.1.0 (git+https://example.invalid/mytool#abc)": {},
                }
            }
        ),
    )
    _write(cargo / "registry" / "cache" / "index.crates.io-6f17d22bba15001f" / "serde-1.0.200.crate", "")
    _write(cargo / "registry" / "cache" / "index.crates.io-6f17d22bba15001f" / "tokio-util-0.7.10.crate", "")
    _write(cargo / "registry" / "cache" / "other-registry-1234" / "private-1.0.0.crate", "")

    project = tmp_path / "srv" / "app"
    _write(
        project / "node_modules" / ".package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {"version": "4.19.2"},
                    "node_modules/express/node_modules/debug": {"version": "2.6.9"},
                },
            }
        ),
    )
    _npm(project / "node_modules", "ignored-when-hidden-lockfile-present", "1.0.0")
    _dist(project / "venv" / "lib" / "python3.11" / "site-packages", "flask", "3.0.3")
    return {"home": home, "site": site, "global_npm": global_npm, "project": tmp_path / "srv"}


def _scan(machine, **extra):
    locations = hostscan.default_locations(
        home=str(machine["home"]),
        python_paths=[str(machine["site"])],
        npm_globals=[str(machine["global_npm"])],
        env={},
        system=False,
    )
    return hostscan.scan_host(locations=locations, roots=[str(machine["project"])], home=str(machine["home"]), **extra)


def test_ecosystem_names_match_hunter():
    # The scanner is a standalone file and cannot import Hunter, so its names are checked here.
    assert hostscan.PYPI == "pypi"
    assert hostscan.NPM == "npm"
    assert hostscan.OPENVSX == OPENVSX_ECOSYSTEM
    assert hostscan.RUBYGEMS == RUBYGEMS_ECOSYSTEM
    assert hostscan.CRATES == CRATES_ECOSYSTEM
    assert ACTIONS_ECOSYSTEM not in hostscan.ECOSYSTEMS


def test_scan_finds_every_ecosystem_from_metadata_only(machine):
    scan = _scan(machine, asset="dev-laptop")
    assert scan.asset == "dev-laptop"
    assert not scan.partial
    assert _found(scan) == {
        ("pypi", "requests", "2.31.0"),
        ("pypi", "old-style", "0.9"),
        ("pypi", "flask", "3.0.3"),
        ("npm", "typescript", "5.4.5"),
        ("npm", "@angular/cli", "17.3.0"),
        ("npm", "chalk", "4.1.2"),
        ("npm", "express", "4.19.2"),
        ("npm", "debug", "2.6.9"),
        ("openvsx", "ms-python.python", "2024.4.1"),
        ("rubygems", "rack", "3.0.8"),
        ("rubygems", "nokogiri", "1.16.0-x86_64-linux"),
        ("rubygems", "net-http-2fa", "0.1.0"),
        ("crates", "ripgrep", "14.1.0"),
        ("crates", "serde", "1.0.200"),
        ("crates", "tokio-util", "0.7.10"),
    }


def test_locations_hide_the_home_folder(machine):
    scan = _scan(machine)
    where = {item.location for item in scan.packages if item.name == "requests"}
    assert where == {"~/.venv/lib/python3.12/site-packages"}
    assert all(str(machine["home"]) not in item.location for item in scan.packages)


def test_global_npm_top_level_is_direct_and_nested_is_not(machine):
    scan = _scan(machine)
    flags = {item.name: item.direct for item in scan.packages if item.ecosystem == "npm"}
    assert flags["typescript"] == 1
    assert flags["chalk"] == 0
    assert flags["express"] is None


def test_symlinks_are_not_followed(machine, tmp_path):
    outside = tmp_path / "outside" / "site-packages"
    _dist(outside, "planted", "6.6.6")
    link = machine["project"] / "linked"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available")
    assert ("pypi", "planted", "6.6.6") not in _found(_scan(machine))


def test_package_cap_marks_the_scan_partial(machine):
    scan = _scan(machine, max_packages=3)
    assert scan.partial
    assert len(scan.packages) == 3


def test_oversized_metadata_is_skipped(machine):
    big = machine["site"] / "huge-1.0.dist-info" / "METADATA"
    _write(big, "Name: huge\nVersion: 1.0\n" + "x" * (hostscan.MAX_META_BYTES + 10))
    assert ("pypi", "huge", "1.0") not in _found(_scan(machine))


def test_cyclonedx_output_round_trips_through_hunter_import(machine):
    scan = _scan(machine, asset="web-01")
    bom = hostscan.to_cyclonedx(scan)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["metadata"]["component"]["name"] == "web-01"
    text = json.dumps(bom)
    assert str(machine["home"]) not in text
    result = parse(text)
    assert result.format == "cyclonedx"
    imported = {(item.ecosystem, item.name, item.version) for item in result.components}
    assert ("npm", "@angular/cli", "17.3.0") in imported
    assert ("openvsx", "ms-python.python", "2024.4.1") in imported
    assert ("rubygems", "nokogiri", "1.16.0-x86_64-linux") in imported
    assert len(imported) == len(_found(scan))


def test_standalone_script_runs_with_no_hunter_on_the_path(machine, tmp_path):
    # Copied alone to another machine, the file must work with the standard library only.
    copy = tmp_path / "elsewhere" / "hostscan.py"
    copy.parent.mkdir()
    copy.write_text(open(hostscan.__file__, encoding="utf-8").read(), encoding="utf-8")
    out = tmp_path / "elsewhere" / "web-01.cdx.json"
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            str(copy),
            "--no-defaults",
            "--root",
            str(machine["project"]),
            "--asset",
            "web-01",
            "--output",
            str(out),
        ],
        cwd=str(copy.parent),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    bom = json.loads(out.read_text(encoding="utf-8"))
    purls = {item["purl"] for item in bom["components"]}
    assert "pkg:npm/express@4.19.2" in purls
    assert "pkg:pypi/flask@3.0.3" in purls
    assert "web-01" in completed.stdout
