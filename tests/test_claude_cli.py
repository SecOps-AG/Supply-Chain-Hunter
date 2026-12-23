import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from hunter import claude_cli
from hunter.claude_cli import SubscriptionLimit, build_argv, child_env, limit_reset_time, parse_reply
from hunter.config import Config
from hunter.db import Database, utcnow
from hunter.investigate import build_evidence, drain_investigations
from hunter.llm import BACKENDS, ModelCallError, normalize_backend
from hunter.models import Classification

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _clear_hold():
    claude_cli.reset_hold()
    yield
    claude_cli.reset_hold()


def _ok(text: str) -> str:
    return json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": text})


def test_backend_name_is_accepted():
    assert "claude-cli" in BACKENDS
    assert normalize_backend("Claude-CLI") == "claude-cli"


def test_argv_turns_tools_off_and_takes_the_prompt_on_stdin():
    argv = build_argv("claude-sonnet-5-5", binary="claude")
    assert argv[:2] == ["claude", "-p"]
    assert argv[argv.index("--model") + 1] == "claude-sonnet-5-5"
    assert argv[argv.index("--tools") + 1] == ""
    assert "--strict-mcp-config" in argv
    assert argv[argv.index("--output-format") + 1] == "json"


def test_argv_needs_a_model():
    with pytest.raises(ModelCallError):
        build_argv("")


def test_api_billing_variables_are_removed_and_the_subscription_token_stays():
    env = child_env(
        {
            "ANTHROPIC_API_KEY": "api",
            "ANTHROPIC_BASE_URL": "https://gateway.example",
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "CLAUDE_CODE_OAUTH_TOKEN": "subscription",
            "PATH": "/usr/bin",
        }
    )
    assert "ANTHROPIC_API_KEY" not in env
    assert "ANTHROPIC_BASE_URL" not in env
    assert "CLAUDE_CODE_USE_BEDROCK" not in env
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "subscription"
    assert env["PATH"] == "/usr/bin"


def test_unrelated_secrets_do_not_reach_the_claude_cli():
    env = child_env(
        {
            "CLAUDE_CODE_OAUTH_TOKEN": "subscription",
            "PATH": "/usr/bin",
            "HOME": "/home/hunter",
            "HTTPS_PROXY": "http://proxy.local:3128",
            "LC_ALL": "C.UTF-8",
            "HUNTER_WEBHOOK_SECRET": "fake-webhook-secret",
            "HUNTER_R2_SECRET_ACCESS_KEY": "fake-r2-secret",
            "GITHUB_TOKEN": "fake-github-token",
            "CURSOR_API_KEY": "fake-cursor-key",
            "OPENROUTER_API_KEY": "fake-openrouter-key",
        }
    )
    assert env == {
        "CLAUDE_CODE_OAUTH_TOKEN": "subscription",
        "PATH": "/usr/bin",
        "HOME": "/home/hunter",
        "HTTPS_PROXY": "http://proxy.local:3128",
        "LC_ALL": "C.UTF-8",
    }


def test_passthrough_list_adds_named_variables_only():
    env = child_env(
        {
            "HUNTER_CHILD_ENV_PASSTHROUGH": "NODE_OPTIONS, EXTRA_SETTING",
            "NODE_OPTIONS": "--max-old-space-size=4096",
            "EXTRA_SETTING": "1",
            "GITHUB_TOKEN": "fake-github-token",
        }
    )
    assert env["NODE_OPTIONS"] == "--max-old-space-size=4096"
    assert env["EXTRA_SETTING"] == "1"
    assert "GITHUB_TOKEN" not in env


def test_reply_text_is_read_from_json():
    assert parse_reply(_ok("Verdict: benign\nnothing new")) == "Verdict: benign\nnothing new"


def test_an_error_reply_raises():
    body = json.dumps({"is_error": True, "result": "something broke"})
    with pytest.raises(ModelCallError) as caught:
        parse_reply(body, returncode=1)
    assert not isinstance(caught.value, SubscriptionLimit)


def test_usage_limit_raises_and_holds_until_the_reset_time():
    reset = int((NOW + timedelta(hours=2)).timestamp())
    body = json.dumps({"is_error": True, "result": f"Claude AI usage limit reached|{reset}"})
    with pytest.raises(SubscriptionLimit) as caught:
        parse_reply(body, returncode=1, now=NOW)
    assert caught.value.until == datetime.fromtimestamp(reset, tz=timezone.utc)
    assert claude_cli.held_until(NOW) == caught.value.until
    assert claude_cli.held_until(caught.value.until + timedelta(seconds=1)) is None


def test_limit_without_a_reset_time_waits_thirty_minutes():
    assert limit_reset_time("You've hit your limit", NOW) == NOW + timedelta(minutes=30)
    far = int((NOW + timedelta(days=3)).timestamp())
    assert limit_reset_time(f"usage limit reached|{far}", NOW) == NOW + timedelta(minutes=30)


def test_call_runs_in_an_empty_folder_with_a_clean_environment(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "api")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["input"] = kwargs["input"]
        seen["env"] = kwargs["env"]
        seen["cwd"] = kwargs["cwd"]
        return subprocess.CompletedProcess(argv, 0, _ok("Verdict: benign").encode(), b"")

    text = claude_cli.call_claude_cli("prompt and diff", model="claude-opus-5-5", timeout=5, runner=fake_run)
    assert text == "Verdict: benign"
    assert seen["input"] == b"prompt and diff"
    assert "ANTHROPIC_API_KEY" not in seen["env"]
    assert "prompt and diff" not in " ".join(seen["argv"])
    assert seen["cwd"].startswith("/") and "hunter-claude-" in seen["cwd"]


def test_no_call_is_made_while_a_limit_holds():
    claude_cli._hold(datetime.now(timezone.utc) + timedelta(hours=1))

    def fake_run(argv, **kwargs):
        raise AssertionError("claude must not run while the limit holds")

    with pytest.raises(SubscriptionLimit):
        claude_cli.call_claude_cli("p", model="claude-sonnet-5-5", timeout=5, runner=fake_run)


def _queued(db: Database, when) -> dict:
    evidence = build_evidence(
        Classification(
            ecosystem="npm",
            name="widget",
            old_version="1",
            new_version="2",
            rank=1,
            registry_url="",
            band="review",
            malice_probability=0.5,
            jev_model_id="jev-1.13.0",
        )
    )
    assert db.enqueue_investigation(evidence["idempotency_key"], json.dumps(evidence), when=when)
    return evidence


def test_triage_uses_claude_cli_and_a_limit_is_not_a_failed_attempt(monkeypatch, tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    when = utcnow().replace(microsecond=0)
    _queued(db, when)
    calls = []

    def limited(prompt, *, model, timeout):
        calls.append(model)
        claude_cli._hold(datetime.now(timezone.utc) + timedelta(hours=1))
        raise SubscriptionLimit("limit", datetime.now(timezone.utc) + timedelta(hours=1))

    monkeypatch.setattr("hunter.investigate.call_claude_cli", limited)
    config = Config(smart_backend="claude-cli", smart_model="claude-sonnet-5-5", triage_budget=5)
    assert drain_investigations(db, config=config, when=when) == 0
    assert calls == ["claude-sonnet-5-5"]
    assert db.budget_used("triage") == 0
    row = db.due_investigations(when, limit=5)[0]
    assert int(row["attempts"]) == 0
    # While the limit holds, the next pass makes no call at all.
    assert drain_investigations(db, config=config, when=when) == 0
    assert calls == ["claude-sonnet-5-5"]


def test_triage_reply_from_claude_cli_is_stored(monkeypatch, tmp_path):
    db = Database(tmp_path / "hunter.sqlite3")
    when = utcnow().replace(microsecond=0)
    _queued(db, when)
    seen = {}

    def answer(prompt, *, model, timeout):
        seen["prompt"] = prompt
        return "Verdict: benign\nRoutine release."

    monkeypatch.setattr("hunter.investigate.call_claude_cli", answer)
    config = Config(smart_backend="claude-cli", smart_model="claude-sonnet-5-5")
    assert drain_investigations(db, config=config, when=when) == 1
    assert "You are Triage" in seen["prompt"]
