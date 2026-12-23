"""Triage and Analyst through the Claude Code CLI, signed in with a Claude subscription.

``HUNTER_SMART_BACKEND=claude-cli`` (and optionally ``HUNTER_ANALYST_BACKEND=claude-cli``)
runs ``claude -p`` once per review. The prompt and the filtered diff go in on stdin; the
reply comes back as JSON. The CLI runs in an empty temporary folder with every tool turned
off, so it only reads the text it is given.

Sign-in comes from the subscription: ``CLAUDE_CODE_OAUTH_TOKEN`` (made with
``claude setup-token``) or the CLI's own saved login. The child's environment is built
from an allowlist (see ``hunter.child_env``), and API key variables are removed from it,
so a call can never be billed to an API key by accident.

When the subscription's usage limit is reached, the CLI says so and the call raises
``SubscriptionLimit``. Reviews then wait until the limit resets; nothing falls back to
another provider and the wait does not count as a failed attempt.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta, timezone

from hunter.child_env import child_env as build_child_env
from hunter.llm import CLAUDE_CLI_BACKEND, SYSTEM_PROMPT, ModelCallError

__all__ = ["CLAUDE_CLI_BACKEND", "SubscriptionLimit", "call_claude_cli", "held_until"]
CLAUDE_BIN_ENV = "HUNTER_CLAUDE_BIN"
DEFAULT_LIMIT_HOLD = timedelta(minutes=30)
MAX_LIMIT_HOLD = timedelta(hours=8)
# Variables that would send the call to API billing or another endpoint instead of the subscription.
BILLING_ENV = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
)
_LIMIT_TEXT = re.compile(r"usage limit|limit reached|hit your limit|out of extra usage|rate limit", re.IGNORECASE)
_RESET_EPOCH = re.compile(r"\|(\d{10})\b")

_lock = threading.Lock()
_held_until: datetime | None = None


class SubscriptionLimit(ModelCallError):
    """The subscription's usage limit is reached. Retry after ``until``; this is not a failure."""

    def __init__(self, message: str, until: datetime):
        super().__init__(message)
        self.until = until


def _now() -> datetime:
    return datetime.now(timezone.utc)


def held_until(now: datetime | None = None) -> datetime | None:
    """When calls may start again after a usage limit, or None when they may run now."""
    global _held_until
    moment = now or _now()
    with _lock:
        if _held_until is not None and moment >= _held_until:
            _held_until = None
        return _held_until


def _hold(until: datetime) -> None:
    global _held_until
    with _lock:
        if _held_until is None or until > _held_until:
            _held_until = until


def reset_hold() -> None:
    global _held_until
    with _lock:
        _held_until = None


def limit_reset_time(text: str, now: datetime | None = None) -> datetime:
    """The reset time a limit message gives, or a 30-minute wait when it gives none."""
    moment = now or _now()
    match = _RESET_EPOCH.search(text or "")
    if match:
        until = datetime.fromtimestamp(int(match.group(1)), tz=timezone.utc)
        if moment < until <= moment + MAX_LIMIT_HOLD:
            return until
    return moment + DEFAULT_LIMIT_HOLD


# The subscription sign-in and the CLI's own settings; nothing else from Hunter's environment.
CLAUDE_CREDENTIAL_ENV = ("CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR")
CLAUDE_SETTING_PREFIXES = ("CLAUDE_CODE_",)


def child_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for ``claude``: an allowlist plus the subscription sign-in. API billing variables go.

    Other secrets in Hunter's environment (webhook, storage, GitHub, other providers) are not passed.
    """
    env = build_child_env(CLAUDE_CREDENTIAL_ENV, base=base, prefixes=CLAUDE_SETTING_PREFIXES)
    for name in BILLING_ENV:
        env.pop(name, None)
    return env


def build_argv(model: str, binary: str | None = None, system: str = SYSTEM_PROMPT) -> list[str]:
    if not (model or "").strip():
        raise ModelCallError("no model name set for the claude-cli backend")
    return [
        binary or os.environ.get(CLAUDE_BIN_ENV, "").strip() or "claude",
        "-p",
        "--model",
        model,
        "--output-format",
        "json",
        "--tools",
        "",
        "--strict-mcp-config",
        "--append-system-prompt",
        system,
    ]


def _is_limit(text: str) -> bool:
    return bool(_LIMIT_TEXT.search(text or ""))


def parse_result(stdout: str, stderr: str = "", returncode: int = 0, now: datetime | None = None) -> dict:
    """The JSON object from ``claude -p --output-format json``. Raises on an error or a usage limit."""
    data = None
    try:
        data = json.loads(stdout) if stdout.strip() else None
    except ValueError:
        data = None
    result = data.get("result") if isinstance(data, dict) else None
    is_error = bool(data.get("is_error")) if isinstance(data, dict) else returncode != 0
    message = str(result or stderr or stdout or "").strip()
    if is_error or returncode != 0:
        if _is_limit(message):
            until = limit_reset_time(message, now)
            _hold(until)
            raise SubscriptionLimit("Claude subscription usage limit reached", until)
        raise ModelCallError(f"claude-cli failed: {message[:300] or f'exit {returncode}'}")
    if not str(result or "").strip():
        raise ModelCallError("claude-cli returned an empty reply")
    return data


def parse_reply(stdout: str, stderr: str = "", returncode: int = 0, now: datetime | None = None) -> str:
    """The review text from ``claude -p --output-format json``."""
    return str(parse_result(stdout, stderr, returncode, now)["result"]).strip()[:20_000]


def run_claude(prompt: str, *, model: str, timeout: float, system: str = SYSTEM_PROMPT, runner=subprocess.run) -> dict:
    """Run ``claude -p`` once and return its JSON result. Raises ``SubscriptionLimit`` while a limit holds."""
    until = held_until()
    if until is not None:
        raise SubscriptionLimit("Claude subscription usage limit reached", until)
    argv = build_argv(model, system=system)
    with tempfile.TemporaryDirectory(prefix="hunter-claude-") as folder:
        try:
            completed = runner(
                argv,
                input=prompt.encode("utf-8", errors="replace"),
                cwd=folder,
                capture_output=True,
                timeout=timeout,
                check=False,
                env=child_env(),
            )
        except FileNotFoundError as exc:
            raise ModelCallError("Claude Code CLI (claude) not found on PATH") from exc
    return parse_result(
        completed.stdout.decode("utf-8", errors="replace"),
        completed.stderr.decode("utf-8", errors="replace"),
        completed.returncode,
    )


def call_claude_cli(prompt: str, *, model: str, timeout: float, runner=subprocess.run) -> str:
    """Send one Triage or Analyst prompt through ``claude -p`` and return the reply text."""
    data = run_claude(prompt, model=model, timeout=timeout, runner=runner)
    return str(data["result"]).strip()[:20_000]
