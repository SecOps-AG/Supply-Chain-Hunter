"""Runtime settings: validation, how serve applies them, storage, the CLI, and public dashboard sections."""

from __future__ import annotations

import json
import time
from unittest.mock import MagicMock

import pytest

from hunter import runtime_settings as rs
from hunter.cli import main
from hunter.config import Config
from hunter.db import Database, utcnow
from hunter.public_dash import BENCHMARK_KEY, build_live_document, publish_public_dash
from hunter.runtime_settings import RuntimeSettings
from tests.test_dashboard import _seed


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "hunter.sqlite3")
    yield database
    database.close()


def _base(**overrides) -> Config:
    values = dict(smart_backend="openrouter", smart_model="some/model", analyst_model="other/model")
    values.update(overrides)
    return Config(**values)


def test_unknown_keys_and_bad_values_are_refused():
    with pytest.raises(rs.SettingError, match="not a runtime setting"):
        rs.validate("OPENROUTER_API_KEY", "x")
    with pytest.raises(rs.SettingError):
        rs.validate("scanning", "maybe")
    with pytest.raises(rs.SettingError):
        rs.validate("triage.model", "bad model name")
    with pytest.raises(rs.SettingError):
        rs.validate("alerts.min_probability", 2)
    with pytest.raises(rs.SettingError):
        rs.validate("public.hidden", ["everything"])
    assert rs.validate("limits.triage_calls", 10) == 10


def test_no_setting_can_hold_a_secret():
    for key, setting in rs.SETTINGS.items():
        if key.endswith(".key_env"):
            assert setting.kind == "envname"  # holds a variable name, never the key
            continue
        assert not any(word in key.lower() for word in ("key", "token", "secret", "webhook_url", "password"))


def test_scout_choices_follow_the_code(monkeypatch):
    monkeypatch.setattr(rs, "SCOUT_MODELS", ("jev", "clef", "luna", "claude"))
    assert "claude" in rs.SETTINGS["scout.provider"].options()
    assert rs.validate("scout.provider", "claude") == "claude"


def test_overrides_apply_and_clearing_one_restores_the_environment_value():
    base = _base(scanning="on", watch_mode="all")
    config, report = rs.apply_overrides(base, {"scanning": "paused", "scope": "mine", "triage.model": "claude-sonnet-5-5"})
    assert (config.scanning, config.watch_mode, config.smart_model) == ("paused", "watched", "claude-sonnet-5-5")
    assert config.alert_scope == "watched"  # a narrowed scope narrows alerts unless alert_scope is stored
    assert report.sources["scanning"] == "stored" and report.sources["alert_scope"] == "env"
    again, _ = rs.apply_overrides(base, {})
    assert (again.scanning, again.watch_mode, again.smart_model, again.alert_scope) == ("on", "all", "some/model", "all")
    assert base.scanning == "on"  # the base is never changed


def test_api_address_and_key_variable_switch_provider_without_storing_the_key():
    config, _ = rs.apply_overrides(
        _base(),
        {
            "triage.backend": "openai",
            "triage.base_url": "https://api.example.com/v1/",
            "triage.key_env": "EXAMPLE_API_KEY",
            "triage.model": "example-model",
        },
        environ={"EXAMPLE_API_KEY": "k-123"},
    )
    assert (config.smart_backend, config.smart_base_url, config.smart_api_key) == (
        "openai",
        "https://api.example.com/v1",
        "k-123",
    )
    for bad in ("http://api.example.com", "https://user@api.example.com", "https://api.example.com/?x=1"):
        with pytest.raises(rs.SettingError):
            rs.validate("analyst.base_url", bad)
    for bad in ("lowercase_key", "OPENAI_API", "A;B_KEY"):
        with pytest.raises(rs.SettingError):
            rs.validate("analyst.key_env", bad)
    assert rs.validate("analyst.base_url", "") == ""


def test_decision_model_ids_can_be_set():
    config, _ = rs.apply_overrides(_base(), {"scout.jev_model": "jev-2.0.0", "scout.luna_model": "openai/luna-x"})
    assert config.jev_model == "jev-2.0.0" and config.luna_model == "openai/luna-x"


def test_a_bad_stored_value_is_ignored_not_used():
    config, report = rs.apply_overrides(_base(), {"triage.backend": "nope", "made.up": 1})
    assert config.smart_backend == "openrouter"
    assert set(report.ignored) == {"triage.backend", "made.up"}


def test_subscription_lock_holds_every_stage_that_is_not_on_the_subscription():
    config, _report = rs.apply_overrides(_base(scout_model="jev"), {"policy.subscription_only": True})
    assert config.hold_scout and config.hold_triage and config.hold_analyst
    assert config.scout_fallback == ""
    ok, report = rs.apply_overrides(
        _base(),
        {"policy.subscription_only": True, "triage.backend": "claude-cli", "analyst.backend": "claude-cli"},
    )
    assert not ok.hold_triage and not ok.hold_analyst and ok.hold_scout
    assert set(report.held) == {"scout"}


def test_subscription_lock_holds_triage_that_runs_an_external_command():
    config, _ = rs.apply_overrides(
        _base(investigate_command="/bin/true"),
        {"policy.subscription_only": True, "triage.backend": "claude-cli", "analyst.backend": "claude-cli"},
    )
    assert config.hold_triage


def test_turning_on_an_ecosystem_that_was_off_at_start_is_reported_as_needing_a_restart():
    base = _base(skip_npm=True)
    started, _ = rs.apply_overrides(base, {})
    _config, report = rs.apply_overrides(base, {"eco.npm": True, "eco.pypi": False}, started=started)
    assert report.restart == ["eco.npm"]


def test_enterprise_sources_are_off_only_when_scope_is_mine():
    values = {"scope": "mine", "watch.source_groups": {"e.txt": "enterprise", "m.txt": "mine"}, "watch.sources_off": ["x.txt"]}
    assert rs.source_off_set(values, ["e.txt", "m.txt", "x.txt"]) == {"e.txt", "x.txt"}
    values["scope"] = "mine_plus_enterprise"
    assert rs.source_off_set(values, ["e.txt", "m.txt", "x.txt"]) == {"x.txt"}


# --- storage ---------------------------------------------------------------------------------


def test_writes_record_old_and_new_values_and_clear(db):
    db.write_runtime_settings({"scanning": "paused"}, note="pause")
    db.write_runtime_settings({"scanning": "paused"})  # unchanged: no new log row
    db.write_runtime_settings({"scanning": None})
    assert db.runtime_settings() == {}
    rows = db.runtime_settings_log()
    assert [(r["key"], r["old_json"], r["new_json"]) for r in rows] == [
        ("scanning", '"paused"', None),
        ("scanning", None, '"paused"'),
    ]
    assert db.runtime_settings_log_row(rows[0]["id"])["key"] == "scanning"


def test_switched_off_sources_drop_out_of_polls_alerts_and_watched_views(db):
    db.add_user_watch("npm", "mine-pkg", source="mine.txt")
    db.add_user_watch("npm", "big-pkg", source="enterprise.txt")
    db.add_user_watch("npm", "both", source="mine.txt")
    db.add_user_watch("npm", "both", source="enterprise.txt")
    db.set_user_watch_off({"enterprise.txt"})
    assert db.user_watch_names("npm") == {"mine-pkg", "both"}
    assert db.user_watch_active_counts()["npm"] == 2
    assert db.user_watch_counts()["npm"] == 3  # rows are kept
    assert db.user_watch_source_counts()["enterprise.txt"] == {"npm": 2}
    assert db.has_user_watch()  # public publishing stays blocked
    assert {r["name"] for r in db.user_watch_rows("npm", active_only=True)} == {"mine-pkg", "both"}
    db.set_user_watch_off(set())
    assert db.user_watch_names("npm") == {"mine-pkg", "big-pkg", "both"}


def test_heartbeat_round_trip(db):
    db.write_serve_heartbeat({"scanning": "paused"}, pid=42)
    beat = db.serve_heartbeat()
    assert beat["pid"] == 42 and beat["state"] == {"scanning": "paused"}


# --- serve hookup ----------------------------------------------------------------------------


def test_runtime_applies_overrides_in_place_and_reports_scout_switches(db):
    live = _base(scout_model="jev")
    runtime = RuntimeSettings(live, db)
    assert runtime.refresh() is False
    db.write_runtime_settings({"scanning": "paused", "scout.provider": "clef"})
    assert runtime.refresh() is True
    assert live.scanning == "paused" and live.scout_model == "clef"
    db.write_runtime_settings({"scanning": None})
    runtime.refresh()
    assert live.scanning == "on"
    runtime.heartbeat(force=True)
    assert db.serve_heartbeat()["state"]["applied"]["scout.provider"] == "clef"


def test_paused_scanning_runs_no_stage_but_still_sends_queued_alerts(monkeypatch, db):
    from hunter import service

    calls = []
    monkeypatch.setattr(service, "drain_jobs", lambda *a, **k: calls.append("scout") or 0)
    monkeypatch.setattr(service, "drain_investigations", lambda *a, **k: calls.append("triage") or 0)
    monkeypatch.setattr(service, "drain_analyst", lambda *a, **k: calls.append("analyst") or 0)
    monkeypatch.setattr(service, "drain_outbox", lambda *a, **k: calls.append("outbox") or 0)
    monkeypatch.setattr(service, "publish_public_feed", lambda *a, **k: None)
    monkeypatch.setattr(service, "smart_analysis_enabled", lambda config: True)
    service.drain_until_idle(db, Config(scanning="paused", analyst=True), jev=None, loader=None)
    assert calls == ["outbox"]
    calls.clear()
    service.drain_until_idle(db, Config(scanning="on", analyst=True, hold_triage=True), jev=None, loader=None)
    assert calls == ["scout", "analyst", "outbox"]


def test_poll_calls_do_nothing_while_scanning_is_paused():
    from hunter.service import _while_scanning

    state = {"on": False}
    calls = []
    run = _while_scanning(lambda: state["on"], lambda: calls.append(1))
    run()
    assert calls == []
    state["on"] = True
    run()
    assert calls == [1]


def test_scout_backup_comes_from_config_when_it_is_set(monkeypatch):
    from hunter import scout_model

    monkeypatch.setenv("HUNTER_SCOUT_FALLBACK", "clef")
    assert scout_model.scout_backup_from_env("jev", "") == ""
    assert scout_model.scout_backup_from_env("jev", None) == "clef"


def test_scanning_start_paused_comes_from_the_environment(monkeypatch):
    monkeypatch.setenv("HUNTER_SCANNING_START", "paused")
    monkeypatch.setenv("HUNTER_SUBSCRIPTION_ONLY", "on")
    monkeypatch.setenv("HUNTER_DASH_HIDE", "stream, models")
    monkeypatch.setenv("HUNTER_DASH_BENCHMARK", "frozen")
    config = Config.from_env()
    assert config.scanning == "paused" and config.subscription_only
    assert config.public_hidden == ("stream", "models") and config.dash_benchmark == "frozen"
    monkeypatch.setenv("HUNTER_DASH_HIDE", "everything")
    with pytest.raises(ValueError):
        Config.from_env()


# --- CLI -------------------------------------------------------------------------------------


def test_settings_cli_sets_shows_logs_and_resets(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HUNTER_DB", str(tmp_path / "cli.sqlite3"))
    assert main(["settings", "set", "scanning", "paused", "--note", "maintenance"]) == 0
    assert main(["settings", "set", "public.hidden", '["stream"]']) == 0
    assert main(["settings", "set", "scanning", "sideways"]) == 2
    capsys.readouterr()
    assert main(["settings", "show"]) == 0
    shown = dict(line.split("\t", 1) for line in capsys.readouterr().out.splitlines())
    assert shown["scanning"] == '"paused"\tstored' and shown["public.hidden"] == '["stream"]\tstored'
    assert main(["settings", "log"]) == 0
    assert "maintenance" in capsys.readouterr().out
    assert main(["settings", "reset", "scanning"]) == 0
    database = Database(tmp_path / "cli.sqlite3")
    assert "scanning" not in database.runtime_settings()
    database.close()


# --- public dashboard ------------------------------------------------------------------------


def _dash_config(**overrides):
    values = dict(
        feed_public_base_url="https://alerts.example.com",
        feed_r2_account_id="abc123def456",
        feed_r2_bucket="hunter-public",
        feed_r2_access_key_id="access-key-9f3a",
        feed_r2_secret_access_key="secret-key-9f3a",
        dash_publish=True,
        dash_public_base_url="https://dash-data.example.com",
    )
    values.update(overrides)
    return Config(**values)


def test_hidden_sections_are_published_empty_with_their_keys_kept(tmp_path):
    database = Database(tmp_path / "seeded.sqlite3")
    _seed(database, utcnow())
    shown = build_live_document(database, _dash_config(), started=time.monotonic(), meter=None)
    hidden = build_live_document(
        database,
        _dash_config(public_hidden=("detections", "findings", "stream", "models", "activity")),
        started=time.monotonic(),
        meter=None,
    )
    assert any(snap["detections"] for snap in shown["snapshots"].values())
    for snap in hidden["snapshots"].values():
        assert snap["detections"] == [] and snap["activity"] == [] and snap["models"] == {}
    assert set(hidden["findings"]) == set(shown["findings"])
    assert all(block["rows"] == [] for scopes in hidden["findings"].values() for block in scopes.values())
    assert hidden["stream"]["events"] == []
    database.close()


def test_frozen_benchmark_is_never_uploaded(tmp_path):
    database = Database(tmp_path / "seeded.sqlite3")
    _seed(database, utcnow())
    client = MagicMock()
    assert publish_public_dash(
        database, _dash_config(dash_benchmark="frozen"), started=time.monotonic(), meter=None, client=client
    )
    keys = {call.kwargs["Key"] for call in client.put_object.call_args_list}
    assert "live/live.json" in keys and BENCHMARK_KEY not in keys
    database.close()
