"""GitHub repo scanner. Every response is a canned answer from a fake fetch; nothing touches the network."""

from __future__ import annotations

import json
import logging

import pytest

from hunter.actions.github import GitHubClient
from hunter.db import Database
from hunter.inventory.github import list_owner_repos, scan_repos
from hunter.inventory.scope import watch_context

API = "https://api.github.test"
TOKEN = "test-token-never-shown"
LOCK = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"left-pad": "1.3.0"}},
            "node_modules/left-pad": {"version": "1.3.0"},
            "node_modules/is-odd": {"version": "3.0.1"},
        },
    }
).encode()
REQS = b"requests==2.31.0\n"
WORKFLOW = b"jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n"


class FakeGitHub:
    def __init__(self):
        self.routes: dict[tuple[str, str], tuple[int, bytes]] = {}
        self.calls: list[tuple[str, str, dict]] = []

    def route(self, path: str, status: int, body, method: str = "GET"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.routes[(method, f"{API}{path}")] = (status, data)

    def __call__(self, method, url, body, headers, timeout):
        self.calls.append((method, url, dict(headers)))
        return self.routes.get((method, url), (404, b'{"message": "Not Found"}'))


def _tree(entries, truncated=False):
    return {"sha": "t", "truncated": truncated, "tree": entries}


def _blob(path, sha, data, kind="blob"):
    return {"path": path, "type": kind, "sha": sha, "size": len(data)}


@pytest.fixture
def github():
    fake = FakeGitHub()
    fake.route("/repos/acme/api", 200, {"full_name": "acme/api", "default_branch": "main"})
    fake.route(
        "/repos/acme/api/git/trees/main?recursive=1",
        200,
        _tree(
            [
                _blob("package-lock.json", "s1", LOCK),
                _blob("worker/requirements.txt", "s2", REQS),
                _blob(".github/workflows/ci.yml", "s3", WORKFLOW),
                _blob("node_modules/x/package.json", "s4", b"{}"),
                _blob("README.md", "s5", b"# hi"),
                {"path": "worker", "type": "tree", "sha": "d1"},
            ]
        ),
    )
    fake.route("/repos/acme/api/git/blobs/s1", 200, LOCK)
    fake.route("/repos/acme/api/git/blobs/s2", 200, REQS)
    fake.route("/repos/acme/api/git/blobs/s3", 200, WORKFLOW)
    client = GitHubClient(TOKEN, fetch=fake, api=API)
    return fake, client


def test_files_method_reads_only_watchlist_files_and_labels_them_by_repo(tmp_path, github):
    fake, client = github
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/api"])
    assert {item.source: item.format for item in report.files} == {
        "github:acme/api/package-lock.json": "npm-lock",
        "github:acme/api/worker/requirements.txt": "requirements",
        "github:acme/api/.github/workflows/ci.yml": "workflow",
    }
    assert db.user_watch_names("npm") == {"left-pad", "is-odd"}
    assert db.user_watch_names("pypi") == {"requests"}
    fetched = {url for _method, url, _headers in fake.calls}
    assert f"{API}/repos/acme/api/git/blobs/s4" not in fetched
    assert f"{API}/repos/acme/api/git/blobs/s5" not in fetched
    assert watch_context(db, "npm", "left-pad", "1.3.0")["assets"] == ["github:acme/api"]
    db.close()


def test_the_token_is_sent_only_as_a_header_and_never_reported_or_logged(tmp_path, github, caplog):
    fake, client = github
    fake.route("/repos/acme/gone", 404, {"message": "Not Found"})
    db = Database(tmp_path / "hunter.sqlite3")
    with caplog.at_level(logging.DEBUG):
        report = scan_repos(db, client, ["acme/api", "acme/gone"])
    assert all(headers.get("Authorization") == f"Bearer {TOKEN}" for _m, _u, headers in fake.calls)
    assert all(TOKEN not in url for _m, url, _h in fake.calls)
    text = json.dumps(report.to_dict()) + caplog.text
    assert TOKEN not in text
    assert any("acme/gone" in warning for warning in report.warnings)
    db.close()


def test_rescan_removes_files_deleted_from_the_repo(tmp_path, github):
    fake, client = github
    db = Database(tmp_path / "hunter.sqlite3")
    scan_repos(db, client, ["acme/api"])
    fake.route("/repos/acme/api/git/trees/main?recursive=1", 200, _tree([_blob("package-lock.json", "s1", LOCK)]))
    report = scan_repos(db, client, ["acme/api"])
    assert set(report.removed_sources) == {
        "github:acme/api/worker/requirements.txt",
        "github:acme/api/.github/workflows/ci.yml",
    }
    assert db.user_watch_names("pypi") == set()
    assert db.user_watch_names("npm") == {"left-pad", "is-odd"}
    db.close()


def test_a_truncated_tree_or_a_failed_download_removes_nothing(tmp_path, github):
    fake, client = github
    db = Database(tmp_path / "hunter.sqlite3")
    scan_repos(db, client, ["acme/api"])
    fake.route(
        "/repos/acme/api/git/trees/main?recursive=1", 200, _tree([_blob("package-lock.json", "s1", LOCK)], truncated=True)
    )
    report = scan_repos(db, client, ["acme/api"])
    assert report.partial and report.removed_sources == []
    fake.route(
        "/repos/acme/api/git/trees/main?recursive=1",
        200,
        _tree([_blob("package-lock.json", "s1", LOCK), _blob("worker/requirements.txt", "s9", REQS)]),
    )
    fake.route("/repos/acme/api/git/blobs/s9", 500, b"oops")
    report = scan_repos(db, client, ["acme/api"])
    assert report.partial and report.removed_sources == []
    assert db.user_watch_names("github-actions") == {"actions/checkout"}
    db.close()


def test_a_download_shorter_than_the_tree_size_is_not_imported(tmp_path, github):
    fake, client = github
    fake.route("/repos/acme/api/git/blobs/s1", 200, LOCK[:20])
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/api"])
    lock = next(item for item in report.files if item.source.endswith("package-lock.json"))
    assert lock.error and lock.components == 0
    assert report.partial
    db.close()


def test_files_over_the_cap_are_skipped_before_download(tmp_path, github):
    fake, client = github
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/api"], max_bytes=len(REQS) + 1)
    lock = next(item for item in report.files if item.source.endswith("package-lock.json"))
    assert lock.error
    assert f"{API}/repos/acme/api/git/blobs/s1" not in {url for _m, url, _h in fake.calls}
    db.close()


def test_sbom_method_reads_the_dependency_graph_export(tmp_path, github):
    fake, client = github
    sbom = {
        "sbom": {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {"versionInfo": "18.3.1", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/react@18.3.1"}]}
            ],
        }
    }
    fake.route("/repos/acme/api/dependency-graph/sbom", 200, sbom)
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/api"], method="sbom")
    assert [item.source for item in report.files] == ["github:acme/api/dependency-graph.spdx.json"]
    assert db.user_watch_names("npm") == {"react"}
    db.close()


def test_rate_limit_stops_the_run_and_marks_it_partial(tmp_path, github):
    fake, client = github
    fake.route("/repos/acme/web", 403, b'{"message": "API rate limit exceeded"}')
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/web", "acme/api"])
    assert report.partial
    assert any("rate limit" in warning for warning in report.warnings)
    assert report.files == []
    db.close()


def test_bad_repo_names_are_rejected_without_a_request(tmp_path, github):
    fake, client = github
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["../etc", "acme/api/extra", "https://evil.test/x"])
    assert fake.calls == []
    assert len(report.warnings) == 3
    db.close()


def test_list_owner_repos_pages_and_skips_forks_and_archived(github):
    fake, client = github
    page1 = [{"full_name": f"acme/r{i}", "fork": False, "archived": False} for i in range(100)]
    page2 = [
        {"full_name": "acme/forked", "fork": True, "archived": False},
        {"full_name": "acme/old", "fork": False, "archived": True},
        {"full_name": "acme/last", "fork": False, "archived": False},
    ]
    fake.route("/orgs/acme/repos?per_page=100&type=all&page=1", 200, page1)
    fake.route("/orgs/acme/repos?per_page=100&type=all&page=2", 200, page2)
    repos = list_owner_repos(client, org="acme")
    assert len(repos) == 101 and repos[-1] == "acme/last"
    everything = list_owner_repos(client, org="acme", include_forks=True, include_archived=True)
    assert {"acme/forked", "acme/old"} <= set(everything)
    fake.route("/users/someone/repos?per_page=100&type=owner&page=1", 200, [{"full_name": "someone/x"}])
    assert list_owner_repos(client, user="someone") == ["someone/x"]
    with pytest.raises(ValueError):
        list_owner_repos(client, org="nobody")


def test_an_http_error_is_reported_once_with_the_repo_name(tmp_path, github):
    fake, client = github
    fake.route("/repos/acme/web", 500, b"oops")
    db = Database(tmp_path / "hunter.sqlite3")
    report = scan_repos(db, client, ["acme/web"])
    assert report.partial
    assert report.warnings == ["acme/web: HTTP 500"]
    db.close()
