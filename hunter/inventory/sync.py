"""Store whole-asset scans (a machine, a GitHub repo) in the watchlist.

A scan owns every source under its asset's prefix: ``host:<asset>/`` for a
machine, ``github:<owner>/<repo>/`` for a repo. A complete rescan replaces the
sources it found and removes the ones it no longer finds. A partial scan or a
dry run removes nothing, so a scan that stopped early never shrinks the list.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from hunter.db import Database
from hunter.inventory import component
from hunter.inventory.hostscan import HostScan, clean_asset
from hunter.inventory.load import FileReport, ImportReport, prime_new_names
from hunter.inventory.scope import GITHUB_PREFIX, HOST_PREFIX

log = logging.getLogger("hunter.inventory")

HOST_FORMAT = "host-scan"


def host_prefix(asset: str) -> str:
    return f"{HOST_PREFIX}{clean_asset(asset)}/"


def host_label(asset: str, ecosystem: str, location: str) -> str:
    return f"{host_prefix(asset)}{ecosystem}:{location}"


def repo_prefix(repo: str) -> str:
    return f"{GITHUB_PREFIX}{repo}/"


def prune_prefix(db: Database, prefix: str, seen: set[str]) -> list[str]:
    """Remove every source under ``prefix`` that is not in ``seen``. Returns the labels removed."""
    removed = []
    for row in db.user_watch_sources():
        label = str(row["source"])
        if label.startswith(prefix) and label not in seen:
            db.remove_user_watch_source(label)
            removed.append(label)
            log.info("watchlist source no longer found by its scan; removed: %s", label)
    return removed


def store_host_scan(db: Database, scan: HostScan, *, dry_run: bool = False) -> ImportReport:
    """One source per (ecosystem, folder). Names are normalized as for any import."""
    report = ImportReport(dry_run=dry_run, partial=scan.partial, warnings=list(scan.warnings))
    groups: dict[tuple[str, str], list] = defaultdict(list)
    for item in scan.packages:
        groups[(item.ecosystem, item.location)].append(item)
    seen: set[str] = set()
    for (ecosystem, location), items in sorted(groups.items()):
        label = host_label(scan.asset, ecosystem, location)
        seen.add(label)
        rows = []
        skipped = 0
        for item in items:
            found = component(ecosystem, item.name, item.version, item.direct)
            if found is None:
                skipped += 1
                continue
            rows.append((found.ecosystem, found.name, found.version, found.direct))
        unique = len({(eco, name, version) for eco, name, version, _direct in rows})
        report.files.append(
            FileReport(path=location, source=label, format=HOST_FORMAT, components=unique, skipped=skipped)
        )
        if not dry_run:
            report.new_names.extend(db.replace_user_watch_source(label, HOST_FORMAT, rows, skipped))
    if not dry_run and not scan.partial:
        report.removed_sources = prune_prefix(db, host_prefix(scan.asset), seen)
    if not dry_run and report.new_names:
        prime_new_names(db, report.new_names)
    log.info("host scan %s: %d sources, %d components", scan.asset, len(report.files), report.components)
    return report
