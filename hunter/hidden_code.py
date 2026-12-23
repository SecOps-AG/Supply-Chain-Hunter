"""Code hidden where the reader would skip it, found from static text only.

The archive reader keeps the text of a file that only looks binary and marks it
(see `hunter.archives`). This module turns those marks into signals, and flags
code that loads or runs a file named like an image or a binary. Nothing in a
package is imported or run.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import PurePosixPath

from hunter.archives import (
    APPENDED_TEXT_MARKER,
    BINARY_SUFFIXES,
    DISGUISED_TEXT_MARKER,
    NUL_PLACEHOLDER,
    SOURCE_SUFFIXES,
)

NUL_IN_SOURCE = "nul_in_source"
DISGUISED_TEXT = "disguised_text"
TEXT_AFTER_BINARY = "text_after_binary_data"
BINARY_LOADER = "binary_file_loader"
HIDDEN_CODE_PREFIXES = tuple(f"{kind}:" for kind in (NUL_IN_SOURCE, DISGUISED_TEXT, TEXT_AFTER_BINARY, BINARY_LOADER))

_EXT = "|".join(sorted(re.escape(suffix[1:]) for suffix in BINARY_SUFFIXES))
# A file name, not a directory such as node_modules/.bin/.
_BINARY_NAME = rf"""[^'"`\s]*\.(?:{_EXT})(?![\w/\\.-])"""
# Node told to load a binary-named file as JavaScript.
_EXTENSION_HOOK = re.compile(rf"""_extensions\s*\[\s*['"`]\.(?:{_EXT})['"`]\s*\]\s*=""", re.IGNORECASE)
# An interpreter run on a binary-named file, in a shell command or a spawn string.
_INTERPRETER_RUN = re.compile(
    rf"""(?:^|[\s'"`;&|(])(?:node|nodejs|deno|bun|python[0-9.]*|py|sh|bash|zsh|perl|ruby)(?:\s+-\S+)*\s+['"]?{_BINARY_NAME}""",
    re.IGNORECASE,
)
# A binary-named path literal on the same line as code that runs text.
_BINARY_LITERAL = re.compile(rf"""['"`]{_BINARY_NAME}['"`]""", re.IGNORECASE)
_RUN_SINK = re.compile(
    r"""runInThisContext|runInNewContext|runInContext|vm\.Script|compileFunction"""
    r"""|\bnew\s+Function\s*\(|(?<![.\w])Function\s*\(|(?<![.\w])eval\s*\(|(?<![.\w])exec\s*\("""
    r"""|(?<![.\w])compile\s*\(|\bexecfile\b|\brunpy\b|\bimportlib\b|__import__|\bspec_from_file_location\b""",
)


def scans_for_loaders(path: str, text: str = "") -> bool:
    """Code files whose added lines are checked for loaders. package.json is checked by its install hooks only."""
    return PurePosixPath(path).name.lower() != "package.json" and is_code_path(path, text)


def is_code_path(path: str, text: str = "") -> bool:
    """A source file, a package manifest, or a script with a shebang."""
    name = PurePosixPath(path).name.lower()
    if PurePosixPath(name).suffix in SOURCE_SUFFIXES or name == "package.json":
        return True
    return (text or "").lstrip("\ufeff").startswith("#!")


def hidden_text_kind(path: str, text: str) -> str:
    """Which hidden-code mark the archive reader put on this text, or ""."""
    if not text:
        return ""
    if text.startswith(DISGUISED_TEXT_MARKER):
        return DISGUISED_TEXT
    if text.startswith(APPENDED_TEXT_MARKER):
        return TEXT_AFTER_BINARY
    if NUL_PLACEHOLDER in text and is_code_path(path, text):
        return NUL_IN_SOURCE
    return ""


def loads_binary_file(text: str) -> bool:
    """A line that loads or runs a file named like an image or binary as code."""
    for line in (text or "").splitlines():
        if _EXTENSION_HOOK.search(line) or _INTERPRETER_RUN.search(line):
            return True
        if _BINARY_LITERAL.search(line) and _RUN_SINK.search(line):
            return True
    return False


def hidden_code_findings(
    old_files: Mapping[str, str],
    new_files: Mapping[str, str],
    kept: list,
    install_commands: list[tuple[str, str]] | None = None,
) -> list[str]:
    """Signals like ``disguised_text:assets/logo.png``, new in this release.

    A mark counts when the file is new or its previous version did not have the
    same mark. `kept` are the release's FileDiff items; `install_commands` are
    added or changed lifecycle commands as (hook, command).
    """
    found: list[str] = []
    for item in kept:
        kind = hidden_text_kind(item.path, item.new_text)
        if kind and hidden_text_kind(item.path, item.old_text) != kind:
            found.append(f"{kind}:{item.path}")
        if scans_for_loaders(item.path, item.new_text) and loads_binary_file(item.added_text):
            found.append(f"{BINARY_LOADER}:{item.path}")
    for hook, command in install_commands or []:
        if _INTERPRETER_RUN.search(command):
            found.append(f"{BINARY_LOADER}:package.json#{hook}")
    seen: set[str] = set()
    return [item for item in found if not (item in seen or seen.add(item))]
