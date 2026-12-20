"""Read the package files of GitHub repos into the watchlist, without cloning them.

Two methods:

- ``files`` (default): list the repo's file tree in one call, then download
  only the lockfiles, manifests, SBOMs and workflow files that ``watchlist
  import`` understands, and parse them with the same readers.
- ``sbom``: one call to GitHub's dependency-graph export, which returns SPDX.

Read-only. The token (``HUNTER_GITHUB_TOKEN``) travels only in the request
header; reports and logs name the repo and the HTTP status, never the token or
a response body. Sources are labeled ``github:<owner>/<repo>/<path>``.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import PurePosixPath
from urllib.parse import quote

from hunter.actions.github import MAX_REF_BYTES, GitHubClient, RateLimited
from hunter.db import Database
from hunter.inventory.load import (
    DEFAULT_MAX_BYTES,
    SKIP_DIRS,
    FileReport,
    ImportReport,
    _import_text,
    prime_new_names,
    wanted,
)
from hunter.inventory.sync import prune_prefix, repo_prefix
from hunter.registry import FeedError

log = logging.getLogger("hunter.inventory")

METHODS = ("files", "sbom")
DEFAULT_MAX_REPO_FILES = 300
MAX_PAGES = 50
SBOM_FILE = "dependency-graph.spdx.json"
_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def valid_repo(name: str) -> bool:
    """True for ``owner/repo``; anything else (paths, URLs, '..') is refused before any request."""
    parts = str(name or "").split("/")
    return len(parts) == 2 and all(_SEGMENT.match(part) and part not in (".", "..") for part in parts)


def _get_json(client: GitHubClient, path: str, what: str):
    status, body = client.fetch("GET", f"{client.api}{path}", None, client._api_headers(), client.timeout)
    return client._json(status, body, what)


def list_owner_repos(
    client: GitHubClient,
    *,
    org: str | None = None,
    user: str | None = None,
    include_forks: bool = False,
    include_archived: bool = False,
    max_pages: int = MAX_PAGES,
) -> list[str]:
    """``owner/repo`` names an org or user owns. Forks and archived repos are left out unless asked for."""
    if bool(org) == bool(user):
        raise ValueError("give an org or a user, not both")
    owner = str(org or user)
    if not _OWNER.match(owner):
        raise ValueError(f"{owner!r} is not a GitHub account name")
    base = f"/orgs/{owner}/repos?per_page=100&type=all" if org else f"/users/{owner}/repos?per_page=100&type=owner"
    found: list[str] = []
    for page in range(1, max(1, int(max_pages)) + 1):
        data = _get_json(client, f"{base}&page={page}", owner)
        if data is None:
            if page == 1:
                raise ValueError(f"{owner}: not found, or the token cannot read it")
            break
        if not isinstance(data, list):
            raise FeedError(f"{owner}: unexpected repo list")
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("full_name") or "")
            if not valid_repo(name):
                continue
            if item.get("fork") and not include_forks:
                continue
            if item.get("archived") and not include_archived:
                continue
            found.append(name)
        if len(data) < 100:
            break
    return found


def _wanted_path(path: str) -> bool:
    parts = PurePosixPath(path).parts
    if not parts or any(part in (".", "..") for part in parts):
        return False
    if any(part.lower() in SKIP_DIRS for part in parts[:-1]):
        return False
    return wanted(PurePosixPath(path))


def _raw_headers(client: GitHubClient) -> dict[str, str]:
    headers = client._api_headers()
    headers["Accept"] = "application/vnd.github.raw+json"
    return headers


def _scan_files(
    db: Database,
    client: GitHubClient,
    repo: str,
    ref: str | None,
    report: ImportReport,
    *,
    dry_run: bool,
    max_files: int,
    limit: int,
) -> None:
    if not ref:
        meta = _get_json(client, f"/repos/{repo}", repo)
        if meta is None:
            report.warnings.append(f"{repo}: not found, or the token cannot read it")
            return
        ref = str(meta.get("default_branch") or "") if isinstance(meta, dict) else ""
        if not ref:
            report.warnings.append(f"{repo}: no default branch (empty repo?)")
            return
    tree = _get_json(client, f"/repos/{repo}/git/trees/{quote(ref, safe='')}?recursive=1", repo)
    if tree is None:
        report.warnings.append(f"{repo}: branch or ref {ref!r} not found")
        return
    entries = tree.get("tree") if isinstance(tree, dict) and isinstance(tree.get("tree"), list) else []
    partial = bool(tree.get("truncated")) if isinstance(tree, dict) else True
    if partial:
        report.warnings.append(f"{repo}: GitHub returned only part of the file tree; nothing was removed")
    files = sorted(
        (
            entry
            for entry in entries
            if isinstance(entry, dict)
            and entry.get("type") == "blob"
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha"), str)
            and _wanted_path(entry["path"])
        ),
        key=lambda entry: entry["path"],
    )
    if len(files) > max_files:
        partial = True
        report.warnings.append(f"{repo}: stopped at {max_files} files; the scan is partial")
        files = files[:max_files]
    seen: set[str] = set()
    headers = _raw_headers(client)
    for entry in files:
        path = entry["path"]
        label = f"{repo_prefix(repo)}{path}"
        where = f"{repo}:{path}"
        seen.add(label)
        size = entry.get("size")
        if isinstance(size, int) and size > limit:
            report.files.append(
                FileReport(path=where, source=label, error=f"skipped: over the {limit // (1024 * 1024) or 1} MB cap")
            )
            continue
        url = f"{client.api}/repos/{repo}/git/blobs/{quote(entry['sha'], safe='')}"
        status, body = client.fetch("GET", url, None, headers, client.timeout)
        if status == 429 or (status == 403 and b"rate limit" in body.lower()):
            raise RateLimited(f"{repo}: GitHub rate limit")
        if status != 200:
            partial = True
            report.files.append(FileReport(path=where, source=label, error=f"download failed (HTTP {status})"))
            continue
        if (isinstance(size, int) and len(body) != size) or len(body) > limit:
            partial = True
            report.files.append(FileReport(path=where, source=label, error="incomplete or oversized download"))
            continue
        _import_text(
            db,
            report,
            body.decode("utf-8", errors="replace"),
            path=where,
            label=label,
            filename=path,
            fmt=None,
            dry_run=dry_run,
            max_bytes=limit,
        )
    if partial:
        report.partial = True
    elif not dry_run:
        report.removed_sources.extend(prune_prefix(db, repo_prefix(repo), seen))


def _scan_sbom(db: Database, client: GitHubClient, repo: str, report: ImportReport, *, dry_run: bool, limit: int) -> None:
    data = _get_json(client, f"/repos/{repo}/dependency-graph/sbom", repo)
    if data is None:
        report.warnings.append(f"{repo}: no dependency graph export (turned off, or the token cannot read it)")
        return
    label = f"{repo_prefix(repo)}{SBOM_FILE}"
    _import_text(
        db,
        report,
        json.dumps(data),
        path=f"{repo}:dependency-graph",
        label=label,
        filename=SBOM_FILE,
        fmt="spdx",
        dry_run=dry_run,
        max_bytes=limit,
    )
    if report.files and report.files[-1].error:
        report.partial = True
    elif not dry_run:
        report.removed_sources.extend(prune_prefix(db, repo_prefix(repo), {label}))


def scan_repos(
    db: Database,
    client: GitHubClient,
    repos: list[str],
    *,
    method: str = "files",
    ref: str | None = None,
    dry_run: bool = False,
    max_files: int = DEFAULT_MAX_REPO_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> ImportReport:
    """Scan each repo and store what it lists. A rate limit stops the run; the rest are reported as not scanned."""
    if method not in METHODS:
        raise ValueError(f"unknown method {method!r}; use one of {', '.join(METHODS)}")
    report = ImportReport(dry_run=dry_run)
    limit = max(1, min(int(max_bytes), MAX_REF_BYTES))
    for index, repo in enumerate(repos):
        if not valid_repo(repo):
            report.warnings.append(f"{str(repo)[:100]!r}: not an owner/repo name; skipped")
            continue
        try:
            if method == "sbom":
                _scan_sbom(db, client, repo, report, dry_run=dry_run, limit=limit)
            else:
                _scan_files(
                    db, client, repo, ref, report, dry_run=dry_run, max_files=max(1, int(max_files)), limit=limit
                )
        except RateLimited:
            report.partial = True
            report.warnings.append(
                f"GitHub rate limit reached at {repo}; {len(repos) - index} repos were not scanned"
            )
            log.warning("github repo scan stopped at %s: rate limit", repo)
            break
        except FeedError as exc:
            report.partial = True
            message = str(exc)
            report.warnings.append(message if message.startswith(f"{repo}:") else f"{repo}: {message}")
            log.warning("github repo scan failed for %s: %s", repo, exc)
    if not dry_run and report.new_names:
        prime_new_names(db, report.new_names)
    return report
