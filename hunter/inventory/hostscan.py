#!/usr/bin/env python3
"""List the packages installed on this machine, for a Supply Chain Hunter watchlist.

This file stands alone: it needs only Python 3.8 or later and its standard
library, so it can be copied to a laptop or server that does not run Hunter.

    python3 hostscan.py --output web-01.cdx.json

writes a CycloneDX SBOM that ``hunter watchlist import`` reads. Inside Hunter,
``hunter watchlist scan-host`` runs the same scan and stores it directly.

What it reads, as text only:

- PyPI: ``*.dist-info/METADATA`` and ``*.egg-info/PKG-INFO`` (the Name and Version lines)
- npm: ``node_modules/.package-lock.json`` when present, else each ``package.json``
- VS Code extensions (Open VSX names): each extension's ``package.json``
- RubyGems: the file names in ``specifications/`` (a gemspec is Ruby code; it is never opened)
- crates.io: ``~/.cargo/.crates2.json`` and the file names in the crate download cache

It never imports, installs or runs a package, never calls a package manager,
never follows a symbolic link it finds while scanning, and writes ``~`` in
place of the home folder in every location it reports.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import site
import socket
import stat
import sys
import sysconfig
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

PYPI = "pypi"
NPM = "npm"
OPENVSX = "openvsx"
RUBYGEMS = "rubygems"
CRATES = "crates"
ECOSYSTEMS = (PYPI, NPM, OPENVSX, RUBYGEMS, CRATES)

PYTHON, NODE, VSCODE, GEMS, CARGO = "python", "npm", "vscode", "gems", "cargo"

MAX_META_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_PACKAGES = 200_000
MAX_WALK_DIRS = 500_000
MAX_NPM_DEPTH = 64
TOOL_NAME = "hunter-hostscan"
TOOL_VERSION = "1"

_WALK_SKIP = {".git", ".hg", ".svn", "__pycache__"}
_SYSTEM_SKIP = {"/proc", "/sys", "/dev", "/run"}
_VSCODE_DIRS = (".vscode", ".vscode-insiders", ".vscode-server", ".vscode-oss", ".cursor", ".windsurf")
_GEM_SPEC = re.compile(r"^(.+?)-(\d+(?:\.[0-9A-Za-z]+)*)(-[A-Za-z0-9_][A-Za-z0-9_.-]*)?\.gemspec$")
_CRATE_FILE = re.compile(r"^(.+?)-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?)\.crate$")
_CRATES_INDEX_DIRS = ("index.crates.io-", "github.com-1ecc6299db9ec823")
_CRATES_SOURCES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io")
_ASSET_BAD = re.compile(r"[\s/\\]+")


@dataclass(frozen=True)
class Found:
    ecosystem: str
    name: str
    version: str
    location: str
    direct: Optional[int] = None


@dataclass
class HostScan:
    asset: str
    packages: List[Found] = field(default_factory=list)
    locations: List[str] = field(default_factory=list)
    partial: bool = False
    warnings: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        found = {eco: 0 for eco in ECOSYSTEMS}
        for item in self.packages:
            found[item.ecosystem] = found.get(item.ecosystem, 0) + 1
        return found


class _Collector:
    def __init__(self, scan: HostScan, max_packages: int, home: str):
        self.scan = scan
        self.max = max(1, int(max_packages))
        self.home = home
        self.seen = set()
        self.walked = 0

    @property
    def full(self) -> bool:
        return self.scan.partial

    def where(self, path: str) -> str:
        return display_path(path, self.home)

    def add(self, ecosystem: str, name: str, version: str, path: str, direct: Optional[int] = None) -> None:
        name = (name or "").strip()
        version = (version or "").strip()
        if self.full or not name or len(name) > 214 or len(version) > 128 or any(c.isspace() for c in name + version):
            return
        item = Found(ecosystem, name, version, self.where(path), direct)
        key = (item.ecosystem, item.name, item.version, item.location)
        if key in self.seen:
            return
        if len(self.scan.packages) >= self.max:
            self.scan.partial = True
            self.scan.warnings.append(f"stopped at {self.max} packages; the scan is partial")
            return
        self.seen.add(key)
        self.scan.packages.append(item)

    def visit(self) -> bool:
        """Count one folder read. False once the walk cap is reached."""
        self.walked += 1
        if self.walked > MAX_WALK_DIRS:
            if not self.scan.partial:
                self.scan.partial = True
                self.scan.warnings.append(f"stopped after {MAX_WALK_DIRS} folders; the scan is partial")
            return False
        return True


def display_path(path: str, home: str) -> str:
    """The path with the home folder written as ``~``."""
    full = os.path.abspath(path)
    base = os.path.abspath(home) if home else ""
    if base and (full == base or full.startswith(base.rstrip(os.sep) + os.sep)):
        return "~" + full[len(base.rstrip(os.sep)) :]
    return full


def clean_asset(text: str) -> str:
    """An asset name safe to use inside a watchlist label (no slashes or spaces)."""
    value = _ASSET_BAD.sub("-", (text or "").strip()).strip("-")
    return value[:128] or "localhost"


def read_capped(path: str, max_bytes: int = MAX_META_BYTES) -> Optional[str]:
    """File text, or None for a symlink, a non-regular file, or a file over ``max_bytes``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        handle = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            return None
        chunks = []
        total = 0
        while True:
            chunk = os.read(handle, min(1024 * 1024, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None
    except OSError:
        return None
    finally:
        os.close(handle)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _read_json(path: str, max_bytes: int = MAX_META_BYTES) -> Optional[dict]:
    text = read_capped(path, max_bytes)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _is_dir(path: str) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _children(path: str) -> List[os.DirEntry]:
    try:
        with os.scandir(path) as entries:
            return sorted(entries, key=lambda entry: entry.name)
    except OSError:
        return []


def _real_dir(entry: os.DirEntry) -> bool:
    try:
        return entry.is_dir(follow_symlinks=False)
    except OSError:
        return False


# --- default locations ------------------------------------------------------------


def _python_site_dirs() -> List[str]:
    found = []
    try:
        found.extend(site.getsitepackages())
    except AttributeError:
        pass
    try:
        found.append(site.getusersitepackages())
    except AttributeError:
        pass
    paths = sysconfig.get_paths()
    found.extend(paths.get(key, "") for key in ("purelib", "platlib"))
    return [path for path in found if path]


def _npm_global_dirs(home: str, env: Dict[str, str], system: bool) -> List[str]:
    found = []
    if system:
        found += ["/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules"]
    prefix = env.get("NPM_CONFIG_PREFIX") or env.get("npm_config_prefix")
    if prefix:
        found.append(os.path.join(prefix, "lib", "node_modules"))
        found.append(os.path.join(prefix, "node_modules"))
    if env.get("APPDATA"):
        found.append(os.path.join(env["APPDATA"], "npm", "node_modules"))
    found.append(os.path.join(home, ".npm-global", "lib", "node_modules"))
    found += sorted(glob.glob(os.path.join(glob.escape(home), ".nvm", "versions", "node", "*", "lib", "node_modules")))
    return found


def _gem_spec_dirs(home: str, system: bool) -> List[str]:
    patterns = []
    if system:
        patterns += [
            "/var/lib/gems/*/specifications",
            "/usr/lib/ruby/gems/*/specifications",
            "/usr/local/lib/ruby/gems/*/specifications",
            "/usr/share/rubygems-integration/*/specifications",
            "/Library/Ruby/Gems/*/specifications",
            "/opt/homebrew/lib/ruby/gems/*/specifications",
        ]
    base = glob.escape(home)
    patterns += [
        os.path.join(base, ".gem", "ruby", "*", "specifications"),
        os.path.join(base, ".local", "share", "gem", "ruby", "*", "specifications"),
        os.path.join(base, ".rbenv", "versions", "*", "lib", "ruby", "gems", "*", "specifications"),
        os.path.join(base, ".rvm", "gems", "*", "specifications"),
    ]
    found = []
    for pattern in patterns:
        found += sorted(glob.glob(pattern))
    return found


def default_locations(
    home: Optional[str] = None,
    *,
    python_paths: Optional[Iterable[str]] = None,
    npm_globals: Optional[Iterable[str]] = None,
    env: Optional[Dict[str, str]] = None,
    system: bool = True,
) -> List[Tuple[str, str]]:
    """(kind, folder) pairs that hold installed packages on a typical machine.

    ``python_paths`` and ``npm_globals`` replace the discovered lists. ``system``
    False leaves out folders outside the home folder (for tests).
    """
    home = home or os.path.expanduser("~")
    env = dict(os.environ) if env is None else env
    found: List[Tuple[str, str]] = []
    pythons = list(python_paths) if python_paths is not None else _python_site_dirs()
    found += [(PYTHON, path) for path in pythons]
    globals_ = list(npm_globals) if npm_globals is not None else _npm_global_dirs(home, env, system)
    found += [(NODE + "-global", path) for path in globals_]
    found += [(VSCODE, os.path.join(home, name, "extensions")) for name in _VSCODE_DIRS]
    found += [(GEMS, path) for path in _gem_spec_dirs(home, system)]
    found.append((CARGO, env.get("CARGO_HOME") or os.path.join(home, ".cargo")))
    return found


# --- readers -------------------------------------------------------------------


def _metadata_headers(text: str) -> Tuple[str, str]:
    name = version = ""
    for line in text.splitlines():
        if not line.strip():
            break
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key == "name" and not name:
            name = value.strip()
        elif key == "version" and not version:
            version = value.strip()
    return name, version


def scan_python(folder: str, out: _Collector) -> None:
    for entry in _children(folder):
        if out.full:
            return
        lowered = entry.name.lower()
        if entry.is_symlink():
            continue
        if lowered.endswith(".dist-info") and _real_dir(entry):
            text = read_capped(os.path.join(entry.path, "METADATA"))
        elif lowered.endswith(".egg-info"):
            text = read_capped(os.path.join(entry.path, "PKG-INFO")) if _real_dir(entry) else read_capped(entry.path)
        else:
            continue
        if text is None:
            continue
        name, version = _metadata_headers(text)
        out.add(PYPI, name, version, folder)


def _npm_version(raw: object) -> str:
    text = str(raw or "").strip()
    if not text or ":" in text or "/" in text:
        return ""
    return text


def _scan_hidden_lockfile(folder: str, out: _Collector) -> bool:
    data = _read_json(os.path.join(folder, ".package-lock.json"), MAX_LOCK_BYTES)
    packages = data.get("packages") if data else None
    if not isinstance(packages, dict):
        return False
    for key, entry in sorted(packages.items()):
        if out.full:
            break
        if not isinstance(entry, dict) or entry.get("link") or "node_modules/" not in key:
            continue
        resolved = str(entry.get("resolved") or "")
        if resolved.startswith(("file:", "git+", "git:", "github:")):
            continue
        name = entry.get("name") if isinstance(entry.get("name"), str) else key.rsplit("node_modules/", 1)[1]
        out.add(NPM, name, _npm_version(entry.get("version")), folder)
    return True


def _scan_npm_tree(folder: str, location: str, out: _Collector, top_direct: bool, depth: int) -> None:
    if depth > MAX_NPM_DEPTH or out.full or not out.visit():
        return
    for entry in _children(folder):
        if out.full:
            return
        if entry.name.startswith(".") or not _real_dir(entry):
            continue
        if entry.name.startswith("@"):
            packages = [child for child in _children(entry.path) if _real_dir(child)]
        else:
            packages = [entry]
        for package in packages:
            data = _read_json(os.path.join(package.path, "package.json"))
            if data and isinstance(data.get("name"), str):
                direct = (1 if depth == 0 else 0) if top_direct else None
                out.add(NPM, data["name"], _npm_version(data.get("version")), location, direct)
            nested = os.path.join(package.path, "node_modules")
            if _is_dir(nested):
                _scan_npm_tree(nested, location, out, top_direct, depth + 1)


def scan_npm(folder: str, out: _Collector, top_direct: bool = False) -> None:
    if _scan_hidden_lockfile(folder, out):
        return
    _scan_npm_tree(folder, folder, out, top_direct, 0)


def scan_vscode(folder: str, out: _Collector) -> None:
    for entry in _children(folder):
        if out.full:
            return
        if entry.name.startswith(".") or not _real_dir(entry):
            continue
        data = _read_json(os.path.join(entry.path, "package.json"))
        if not data:
            continue
        publisher, name = str(data.get("publisher") or ""), str(data.get("name") or "")
        if publisher and name and "." not in publisher:
            out.add(OPENVSX, f"{publisher}.{name}", str(data.get("version") or ""), folder)


def scan_gems(folder: str, out: _Collector) -> None:
    for entry in _children(folder):
        if out.full:
            return
        if entry.is_symlink():
            continue
        match = _GEM_SPEC.match(entry.name)
        if match:
            out.add(RUBYGEMS, match.group(1), match.group(2) + (match.group(3) or ""), folder)


def scan_cargo(folder: str, out: _Collector) -> None:
    data = _read_json(os.path.join(folder, ".crates2.json"))
    installs = data.get("installs") if data else None
    if isinstance(installs, dict):
        for key in sorted(installs):
            parts = str(key).split(" ", 2)
            if len(parts) == 3 and parts[2].strip("()").startswith(_CRATES_SOURCES):
                out.add(CRATES, parts[0], parts[1], folder)
    cache = os.path.join(folder, "registry", "cache")
    if not _is_dir(cache):
        return
    for index in _children(cache):
        if not _real_dir(index) or not index.name.startswith(_CRATES_INDEX_DIRS):
            continue
        for entry in _children(index.path):
            if out.full:
                return
            match = _CRATE_FILE.match(entry.name)
            if match and not entry.is_symlink():
                out.add(CRATES, match.group(1), match.group(2), cache)


def scan_root(root: str, out: _Collector, done: set) -> None:
    """Walk a folder for Python site folders and ``node_modules``. Symlinks are not followed."""
    python_dirs = set()
    for current, dirnames, _files in os.walk(root, followlinks=False):
        if out.full or not out.visit():
            return
        keep = []
        for name in sorted(dirnames):
            path = os.path.join(current, name)
            lowered = name.lower()
            if lowered in _WALK_SKIP or os.path.islink(path) or path in _SYSTEM_SKIP:
                continue
            if lowered == "node_modules":
                _run(NODE, path, out, done)
            elif lowered in ("site-packages", "dist-packages"):
                _run(PYTHON, path, out, done)
            elif lowered.endswith((".dist-info", ".egg-info")):
                python_dirs.add(current)
            else:
                keep.append(name)
        dirnames[:] = keep
        if current in python_dirs:
            _run(PYTHON, current, out, done)


def _run(kind: str, path: str, out: _Collector, done: set) -> None:
    try:
        key = (kind.split("-")[0], os.path.realpath(path))
    except OSError:
        return
    if key in done or not _is_location(path):
        return
    done.add(key)
    before = len(out.scan.packages)
    if kind == PYTHON:
        scan_python(path, out)
    elif kind == NODE:
        scan_npm(path, out)
    elif kind == NODE + "-global":
        scan_npm(path, out, top_direct=True)
    elif kind == VSCODE:
        scan_vscode(path, out)
    elif kind == GEMS:
        scan_gems(path, out)
    elif kind == CARGO:
        scan_cargo(path, out)
    if len(out.scan.packages) > before:
        out.scan.locations.append(out.where(path))


def _is_location(path: str) -> bool:
    # A well-known default folder may itself be a symlink (some distributions link site-packages);
    # nothing found inside it is followed.
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except OSError:
        return False


def scan_host(
    locations: Optional[List[Tuple[str, str]]] = None,
    roots: Iterable[str] = (),
    *,
    home: Optional[str] = None,
    asset: Optional[str] = None,
    defaults: bool = True,
    max_packages: int = DEFAULT_MAX_PACKAGES,
) -> HostScan:
    """Scan the default folders (unless ``defaults`` is False or ``locations`` is given) and each root."""
    home = home or os.path.expanduser("~")
    scan = HostScan(asset=clean_asset(asset or socket.gethostname()))
    out = _Collector(scan, max_packages, home)
    if locations is None:
        locations = default_locations(home) if defaults else []
    done: set = set()
    for kind, path in locations:
        if out.full:
            break
        _run(kind, path, out, done)
    for root in roots:
        if out.full:
            break
        if not _is_dir(root):
            scan.warnings.append(f"{display_path(root, home)}: not a folder (or a symlink); skipped")
            continue
        scan_root(os.path.abspath(root), out, done)
    return scan


# --- CycloneDX output ------------------------------------------------------------


def _segment(text: str) -> str:
    return quote(text, safe="")


def purl(item: Found) -> str:
    version = f"@{_segment(item.version)}" if item.version else ""
    if item.ecosystem == NPM:
        if item.name.startswith("@") and "/" in item.name:
            scope, _sep, name = item.name.partition("/")
            return f"pkg:npm/{_segment(scope)}/{_segment(name)}{version}"
        return f"pkg:npm/{_segment(item.name)}{version}"
    if item.ecosystem == OPENVSX:
        publisher, _sep, name = item.name.partition(".")
        return f"pkg:openvsx/{_segment(publisher)}/{_segment(name)}{version}"
    kind = {PYPI: "pypi", RUBYGEMS: "gem", CRATES: "cargo"}[item.ecosystem]
    return f"pkg:{kind}/{_segment(item.name)}{version}"


def to_cyclonedx(scan: HostScan, now: Optional[datetime] = None) -> dict:
    moment = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    components = []
    for index, item in enumerate(scan.packages):
        entry = {
            "type": "library",
            "bom-ref": f"c{index}",
            "name": item.name,
            "purl": purl(item),
            "properties": [{"name": "hunter:location", "value": item.location}],
        }
        if item.version:
            entry["version"] = item.version
        components.append(entry)
    metadata = {
        "timestamp": moment,
        "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
        "component": {"type": "device", "bom-ref": "asset", "name": scan.asset},
    }
    if scan.partial:
        metadata["properties"] = [{"name": "hunter:partial", "value": "true"}]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def summary(scan: HostScan) -> str:
    counts = ", ".join(f"{eco} {count}" for eco, count in scan.counts().items() if count)
    tail = " (partial)" if scan.partial else ""
    return f"{scan.asset}: {len(scan.packages)} packages{tail}" + (f" ({counts})" if counts else "")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hostscan.py",
        description="List installed packages as a CycloneDX SBOM for a Supply Chain Hunter watchlist. Read-only.",
    )
    parser.add_argument("--asset", help="name for this machine in alerts (default: the hostname)")
    parser.add_argument("--root", action="append", default=[], help="also scan this folder; repeatable")
    parser.add_argument("--no-defaults", action="store_true", help="scan only the --root folders")
    parser.add_argument("--output", help="where to write the SBOM (default: ASSET.cdx.json; '-' for stdout)")
    parser.add_argument("--max-packages", type=int, default=DEFAULT_MAX_PACKAGES)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    scan = scan_host(roots=args.root, asset=args.asset, defaults=not args.no_defaults, max_packages=args.max_packages)
    bom = json.dumps(to_cyclonedx(scan), indent=2, sort_keys=True)
    target = args.output or f"{scan.asset}.cdx.json"
    if target == "-":
        sys.stdout.write(bom + "\n")
        report = sys.stderr
    else:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(bom + "\n")
        report = sys.stdout
    print(summary(scan) + ("" if target == "-" else f" -> {target}"), file=report)
    for warning in scan.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
