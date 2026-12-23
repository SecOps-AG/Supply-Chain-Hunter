"""Environment for model CLI child processes, built from an allowlist.

A model CLI reads package text an attacker wrote. If a prompt injection ever
made it act, it should not find the webhook secret, storage keys, a GitHub
token or another provider's key in its environment. So the child gets only
what a CLI needs to start (paths, home, locale, temp, proxy and certificate
settings) plus the one credential for its own provider.

``HUNTER_CHILD_ENV_PASSTHROUGH`` names extra variables to pass, comma
separated, for a setup that needs one.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping

PASSTHROUGH_ENV = "HUNTER_CHILD_ENV_PASSTHROUGH"
BASE_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TZ",
        "LANG",
        "LANGUAGE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "all_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        # Windows needs these to start most programs.
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
    }
)
BASE_PREFIXES = ("LC_",)


def passthrough_names(base: Mapping[str, str] | None = None) -> set[str]:
    source = os.environ if base is None else base
    raw = source.get(PASSTHROUGH_ENV, "")
    return {name.strip() for name in raw.split(",") if name.strip()}


def child_env(
    credentials: Iterable[str] = (),
    *,
    base: Mapping[str, str] | None = None,
    prefixes: Iterable[str] = (),
) -> dict[str, str]:
    """Allowlisted variables from ``base`` (default ``os.environ``) plus ``credentials``.

    ``prefixes`` adds every variable whose name starts with one of them, for a
    CLI's own settings such as ``CLAUDE_CODE_``.
    """
    source = os.environ if base is None else base
    allowed = set(BASE_NAMES) | set(credentials) | passthrough_names(source)
    starts = BASE_PREFIXES + tuple(prefixes)
    return {name: value for name, value in source.items() if name in allowed or name.startswith(starts)}
