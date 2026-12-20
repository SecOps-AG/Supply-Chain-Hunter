"""Reports that dev and security scanners already write: OSV-Scanner, Trivy, Syft, GitHub's SBOM export.

Every input is a small hand-written string; nothing is run or installed.
"""

from __future__ import annotations

import json

from hunter.inventory.parsers import FORMATS, FORMAT_HELP, detect_format, parse


def _found(result) -> set[tuple]:
    return {(item.ecosystem, item.name, item.version, item.direct) for item in result.components}


OSV = json.dumps(
    {
        "results": [
            {
                "source": {"path": "/src/api/package-lock.json", "type": "lockfile"},
                "packages": [
                    {"package": {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}, "vulnerabilities": []},
                    {"package": {"name": "@scope/tool", "version": "2.0.0", "ecosystem": "npm"}},
                ],
            },
            {
                "source": {"path": "/src/worker/poetry.lock", "type": "lockfile"},
                "packages": [
                    {"package": {"name": "Requests", "version": "2.31.0", "ecosystem": "PyPI"}},
                    {"package": {"name": "rack", "version": "3.0.8", "ecosystem": "RubyGems"}},
                    {"package": {"name": "serde", "version": "1.0.200", "ecosystem": "crates.io"}},
                    {"package": {"name": "golang.org/x/net", "version": "0.20.0", "ecosystem": "Go"}},
                    {"package": {"name": "", "version": "1.0", "ecosystem": "npm"}},
                ],
            },
        ]
    }
)


def test_osv_scanner_json_maps_ecosystems_and_skips_unwatched_ones():
    assert detect_format(OSV) == "osv-scanner"
    result = parse(OSV)
    assert result.format == "osv-scanner"
    assert _found(result) == {
        ("npm", "lodash", "4.17.21", None),
        ("npm", "@scope/tool", "2.0.0", None),
        ("pypi", "requests", "2.31.0", None),
        ("rubygems", "rack", "3.0.8", None),
        ("crates", "serde", "1.0.200", None),
    }
    # Go has no watcher in Hunter, and an empty name is not a package.
    assert result.skipped == 2


TRIVY = json.dumps(
    {
        "SchemaVersion": 2,
        "ArtifactName": "app",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": [
                    {
                        "Name": "express",
                        "Version": "4.19.2",
                        "Identifier": {"PURL": "pkg:npm/express@4.19.2"},
                        "Relationship": "direct",
                    },
                    {"Name": "debug", "Version": "2.6.9", "Relationship": "indirect"},
                ],
            },
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Type": "pip",
                "Packages": [{"Name": "Flask", "Version": "3.0.3"}],
            },
            {
                "Target": "Gemfile.lock",
                "Class": "lang-pkgs",
                "Type": "bundler",
                "Packages": [{"Name": "rails", "Version": "7.1.3"}],
            },
            {
                "Target": "debian 12",
                "Class": "os-pkgs",
                "Type": "debian",
                "Packages": [{"Name": "openssl", "Version": "3.0.11"}],
            },
        ],
    }
)


def test_trivy_json_uses_the_purl_then_the_result_type_and_keeps_relationship():
    assert detect_format(TRIVY) == "trivy"
    result = parse(TRIVY)
    assert _found(result) == {
        ("npm", "express", "4.19.2", 1),
        ("npm", "debug", "2.6.9", 0),
        ("pypi", "flask", "3.0.3", None),
        ("rubygems", "rails", "7.1.3", None),
    }
    # OS packages are not watched by Hunter.
    assert result.skipped == 1
    assert result.warnings == []


def test_trivy_without_list_all_pkgs_warns_instead_of_reporting_an_empty_inventory():
    text = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {"Target": "package-lock.json", "Type": "npm", "Vulnerabilities": [{"PkgName": "lodash"}]},
            ],
        }
    )
    result = parse(text)
    assert result.format == "trivy"
    assert result.components == []
    assert any("--list-all-pkgs" in warning for warning in result.warnings)


SYFT = json.dumps(
    {
        "artifacts": [
            {"name": "left-pad", "version": "1.3.0", "type": "npm", "purl": "pkg:npm/left-pad@1.3.0"},
            {"name": "urllib3", "version": "2.2.1", "type": "python", "purl": "pkg:pypi/urllib3@2.2.1"},
            {"name": "libc6", "version": "2.36", "type": "deb", "purl": "pkg:deb/debian/libc6@2.36"},
            {"name": "nopurl", "version": "1.0", "type": "npm"},
        ],
        "artifactRelationships": [],
        "source": {"type": "directory"},
        "descriptor": {"name": "syft", "version": "1.0.0"},
    }
)


def test_syft_json_reads_artifact_purls():
    assert detect_format(SYFT) == "syft-json"
    result = parse(SYFT)
    assert _found(result) == {("npm", "left-pad", "1.3.0", None), ("pypi", "urllib3", "2.2.1", None)}
    assert result.skipped == 2


def test_github_dependency_graph_export_is_unwrapped_as_spdx():
    text = json.dumps(
        {
            "sbom": {
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {
                        "name": "npm:react",
                        "versionInfo": "18.3.1",
                        "externalRefs": [
                            {"referenceType": "purl", "referenceLocator": "pkg:npm/react@18.3.1"}
                        ],
                    },
                    {
                        "name": "actions:actions/checkout",
                        "versionInfo": "4.*.*",
                        "externalRefs": [
                            {"referenceType": "purl", "referenceLocator": "pkg:githubactions/actions/checkout@4.%2A.%2A"}
                        ],
                    },
                ],
            }
        }
    )
    assert detect_format(text) == "spdx"
    result = parse(text)
    assert ("npm", "react", "18.3.1", None) in _found(result)
    assert any(item.ecosystem == "github-actions" and item.name == "actions/checkout" for item in result.components)


def test_new_formats_are_listed_with_help():
    for fmt in ("osv-scanner", "trivy", "syft-json"):
        assert fmt in FORMATS
        assert FORMAT_HELP[fmt]


def test_a_plain_json_object_is_not_mistaken_for_a_scanner_report():
    assert detect_format(json.dumps({"results": "nope"})) is None
    assert detect_format(json.dumps({"artifacts": []})) is None
