"""Runtime settings: a fixed list of settings that can change while serve runs.

The process environment (for example ``/etc/hunter.env``) is the base. Overrides live in the
``runtime_settings`` table, written with ``hunter settings`` or any tool that uses this module.
Only keys in ``SETTINGS`` can be stored, and none of them holds a secret. Serve applies them at
start and before every cycle, on a copy of the configuration from the environment, so clearing
an override brings the environment's value back. Serve records what it applied in a heartbeat.
"""

from __future__ import annotations

import copy
import dataclasses
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from hunter.clef import CLEF_MODELS
from hunter.config import ALERT_SCOPES, DASH_BENCHMARK_MODES, PUBLIC_SECTIONS, SCANNING_STATES, Config
from hunter.llm import BACKENDS, CLAUDE_CLI_BACKEND, normalize_backend
from hunter.scout_model import SCOUT_MODELS

SCOPES = ("all", "mine", "mine_plus_enterprise")
SOURCE_GROUPS = ("mine", "enterprise")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,62}_(KEY|TOKEN)$")
MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$")


class SettingError(ValueError):
    """A value a setting does not accept. The message says why."""


def scout_choices() -> tuple[str, ...]:
    """Decision models this build can run, read at call time."""
    return tuple(SCOUT_MODELS)


def model_backends() -> tuple[str, ...]:
    return tuple(BACKENDS)


def is_subscription_scout(name: str) -> bool:
    return str(name or "").lower().startswith("claude")


@dataclass(frozen=True)
class Setting:
    key: str
    kind: str  # choice | bool | int | float | model | groups | sources | sections
    group: str
    label: str
    help: str
    applies: str = "cycle"  # cycle | restart
    choices: Callable[[], tuple[str, ...]] | tuple[str, ...] | None = None
    public: bool = False  # changes what the public dashboard publishes
    minimum: float | None = None
    maximum: float | None = None

    def options(self) -> tuple[str, ...]:
        if self.choices is None:
            return ()
        return tuple(self.choices()) if callable(self.choices) else tuple(self.choices)


SETTINGS: dict[str, Setting] = {
    s.key: s
    for s in (
        Setting("scanning", "choice", "overview", "Scanning",
                "Paused: no registry polls and no Scout, Triage or Analyst calls. Queued alerts still send.",
                choices=SCANNING_STATES),
        Setting("scope", "choice", "scope", "Scan scope",
                "All popular packages plus your list, your packages only, or yours plus the enterprise list.",
                choices=SCOPES),
        Setting("alert_scope", "choice", "scope", "Alert scope",
                "Send alerts only for listed packages, or for everything scanned.", choices=ALERT_SCOPES),
        Setting("watch.source_groups", "groups", "sources", "Source groups",
                "Which imported sources are yours and which are the enterprise list."),
        Setting("watch.sources_off", "sources", "sources", "Sources switched off",
                "Sources kept in the database but skipped by polls and alerts."),
        Setting("eco.pypi", "bool", "sources", "PyPI", "Poll PyPI. Turning it on when it was off at start needs a restart."),
        Setting("eco.npm", "bool", "sources", "npm", "Poll npm. Turning it on when it was off at start needs a restart."),
        Setting("eco.actions", "bool", "sources", "GitHub Actions", "Poll GitHub Actions tags.", applies="restart"),
        Setting("eco.openvsx", "bool", "sources", "Open VSX", "Poll Open VSX extensions.", applies="restart"),
        Setting("eco.rubygems", "bool", "sources", "RubyGems", "Poll RubyGems.", applies="restart"),
        Setting("eco.crates", "bool", "sources", "crates.io", "Poll crates.io.", applies="restart"),
        Setting("policy.subscription_only", "bool", "models", "Claude subscription only",
                "Hold any stage whose model is not on your Claude subscription. Nothing falls back to a paid API."),
        Setting("scout.provider", "choice", "models", "Scout model", "Decision model that reads every release.",
                choices=scout_choices),
        Setting("scout.clef_model", "choice", "models", "Clef variant", "Used when Scout is Clef.", choices=CLEF_MODELS),
        Setting("scout.fallback", "choice", "models", "Scout backup",
                "Model that re-reads a release Scout could not answer. Off under the subscription lock.",
                choices=lambda: ("off", *scout_choices())),
        Setting("triage.enabled", "bool", "models", "Triage on", "Mid-tier review of releases Scout flags."),
        Setting("triage.backend", "choice", "models", "Triage backend", "How Triage calls its model.",
                choices=model_backends),
        Setting("triage.model", "model", "models", "Triage model", "Model name for the Triage backend."),
        Setting("triage.base_url", "url", "models", "Triage API address",
                "HTTPS base URL for an API backend. Empty uses the backend's default."),
        Setting("triage.key_env", "envname", "models", "Triage key variable",
                "Name of the environment variable that holds the Triage API key. The key stays in the environment."),
        Setting("analyst.enabled", "bool", "models", "Analyst on", "Frontier review when Triage says malicious."),
        Setting("analyst.backend", "choice", "models", "Analyst backend", "How Analyst calls its model.",
                choices=model_backends),
        Setting("analyst.model", "model", "models", "Analyst model", "Model name for the Analyst backend."),
        Setting("analyst.base_url", "url", "models", "Analyst API address",
                "HTTPS base URL for an API backend. Empty uses the backend's default."),
        Setting("analyst.key_env", "envname", "models", "Analyst key variable",
                "Name of the environment variable that holds the Analyst API key. The key stays in the environment."),
        Setting("scout.claude_model", "model", "models", "Claude Scout model", "Used when Scout is claude."),
        Setting("scout.jev_model", "model", "models", "Jev model", "Used when Scout is jev."),
        Setting("scout.luna_model", "model", "models", "Luna model", "Used when Scout is luna."),
        Setting("limits.triage_calls", "int", "limits", "Triage call limit",
                "Lifetime Triage calls allowed. 0 means no limit.", minimum=0, maximum=1_000_000),
        Setting("limits.analyst_calls", "int", "limits", "Analyst call limit",
                "Lifetime Analyst calls allowed. 0 means no limit.", minimum=0, maximum=1_000_000),
        Setting("limits.scout_daily_usd", "float", "limits", "Scout daily cap (USD)",
                "Daily spend cap for paid Scout models. 0 means no cap.", minimum=0, maximum=1000),
        Setting("alerts.min_probability", "float", "limits", "Alert threshold",
                "An immediate alert needs at least this probability.", minimum=0, maximum=1),
        Setting("public.publish", "bool", "public", "Publish the public site", "Upload live.json to the public bucket.",
                public=True),
        Setting("public.hidden", "sections", "public", "Hidden public sections",
                "Sections left empty in what the public site gets.", public=True),
        Setting("public.benchmark", "choice", "public", "Benchmark tab",
                "Frozen keeps the published benchmark.json as it is.", choices=DASH_BENCHMARK_MODES, public=True),
    )
}


# --- Base values ---------------------------------------------------------------------------


def base_values(config: Config, *, groups: dict | None = None, off: list | None = None) -> dict[str, Any]:
    """The value of every setting as the configuration (without overrides) has it."""
    analyst_backend = normalize_backend(config.analyst_backend) if config.analyst_backend else normalize_backend(
        config.smart_backend
    )
    fallback = config.scout_fallback
    if fallback is None:
        from hunter.scout_model import scout_backup_from_env

        try:
            fallback = scout_backup_from_env(config.scout_model) or "off"
        except ValueError:
            fallback = "off"
    return {
        "scanning": config.scanning,
        "scope": "all" if config.watch_mode != "watched" else "mine_plus_enterprise",
        "alert_scope": config.alert_scope,
        "watch.source_groups": dict(groups or {}),
        "watch.sources_off": list(off or []),
        "eco.pypi": not config.skip_pypi,
        "eco.npm": not config.skip_npm,
        "eco.actions": bool(config.actions),
        "eco.openvsx": bool(config.openvsx),
        "eco.rubygems": bool(config.rubygems),
        "eco.crates": bool(config.crates),
        "policy.subscription_only": bool(config.subscription_only),
        "scout.provider": config.scout_model,
        "scout.clef_model": config.clef_model,
        "scout.claude_model": getattr(config, "claude_scout_model", ""),
        "scout.jev_model": config.jev_model,
        "scout.luna_model": config.luna_model,
        "triage.base_url": config.smart_base_url,
        "triage.key_env": "",
        "analyst.base_url": config.analyst_base_url,
        "analyst.key_env": "",
        "scout.fallback": fallback or "off",
        "triage.enabled": bool(config.smart_analysis),
        "triage.backend": normalize_backend(config.smart_backend),
        "triage.model": config.smart_model,
        "analyst.enabled": bool(config.analyst),
        "analyst.backend": analyst_backend,
        "analyst.model": config.analyst_model,
        "limits.triage_calls": config.triage_budget or 0,
        "limits.analyst_calls": config.analyst_budget or 0,
        "limits.scout_daily_usd": config.scout_daily_usd_cap or 0.0,
        "alerts.min_probability": config.webhook_min_probability,
        "public.publish": bool(config.dash_publish),
        "public.hidden": list(config.public_hidden),
        "public.benchmark": config.dash_benchmark,
    }


# --- Validation ---------------------------------------------------------------------------


def validate(key: str, value: Any) -> Any:
    """The cleaned value, or SettingError for an unknown key or a value the setting does not take."""
    setting = SETTINGS.get(key)
    if setting is None:
        raise SettingError(f"{key[:60]} is not a runtime setting")
    if setting.kind == "bool":
        if not isinstance(value, bool):
            raise SettingError(f"{setting.label} must be on or off")
        return value
    if setting.kind == "choice":
        text = str(value or "").strip().lower()
        if text not in setting.options():
            raise SettingError(f"{setting.label}: {text[:40]!r} is not one of {', '.join(setting.options())}")
        return text
    if setting.kind == "url":
        text = str(value or "").strip().rstrip("/")
        if not text:
            return ""
        parts = urlsplit(text)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise SettingError(f"{setting.label} must be an https address with no user name, query or fragment")
        if len(text) > 300:
            raise SettingError(f"{setting.label} is too long")
        return text
    if setting.kind == "envname":
        text = str(value or "").strip()
        if not text:
            return ""
        if not ENV_NAME.match(text):
            raise SettingError(f"{setting.label} must be an environment variable name ending in _KEY or _TOKEN")
        return text
    if setting.kind == "model":
        text = str(value or "").strip()
        if not MODEL_NAME.match(text):
            raise SettingError(f"{setting.label}: use letters, digits and . _ : / @ - only")
        return text
    if setting.kind in ("int", "float"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SettingError(f"{setting.label} must be a number")
        number = int(value) if setting.kind == "int" else float(value)
        if setting.kind == "int" and number != value:
            raise SettingError(f"{setting.label} must be a whole number")
        if setting.minimum is not None and number < setting.minimum:
            raise SettingError(f"{setting.label} must be at least {setting.minimum:g}")
        if setting.maximum is not None and number > setting.maximum:
            raise SettingError(f"{setting.label} must be at most {setting.maximum:g}")
        return number
    if setting.kind == "groups":
        if not isinstance(value, dict):
            raise SettingError("Source groups must map each source to mine or enterprise")
        cleaned = {}
        for source, group in value.items():
            if not isinstance(source, str) or not source or len(source) > 500:
                raise SettingError("A source name is missing or too long")
            if group not in SOURCE_GROUPS:
                raise SettingError(f"Group must be mine or enterprise, not {str(group)[:20]!r}")
            cleaned[source] = group
        return cleaned
    if setting.kind == "sources":
        if not isinstance(value, list) or not all(isinstance(item, str) and 0 < len(item) <= 500 for item in value):
            raise SettingError("Sources switched off must be a list of source names")
        return sorted(set(value))
    if setting.kind == "sections":
        if not isinstance(value, list) or not all(item in PUBLIC_SECTIONS for item in value):
            raise SettingError(f"Hidden sections must be from: {', '.join(PUBLIC_SECTIONS)}")
        return sorted(set(value))
    raise SettingError(f"{key} has no validator")


# --- Applying overrides --------------------------------------------------------------------


@dataclass
class Applied:
    values: dict[str, Any] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)  # key -> "env" | "stored"
    held: dict[str, str] = field(default_factory=dict)  # stage -> reason
    ignored: dict[str, str] = field(default_factory=dict)  # key -> why the stored value was not used
    restart: list[str] = field(default_factory=list)  # keys that differ from what serve started with

    def as_dict(self) -> dict:
        return dataclasses.asdict(self)


def effective(config: Config, overrides: dict[str, Any], **base_kw) -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    """Merged values, where each came from, and stored values that were refused."""
    values = base_values(config, **base_kw)
    sources = {key: "env" for key in values}
    ignored: dict[str, str] = {}
    for key, raw in overrides.items():
        if key not in SETTINGS:
            ignored[key] = "unknown setting"
            continue
        try:
            values[key] = validate(key, raw)
        except SettingError as exc:
            ignored[key] = str(exc)
            continue
        sources[key] = "stored"
    return values, sources, ignored


def apply_overrides(
    base: Config, overrides: dict[str, Any], *, started: Config | None = None, environ=None
) -> tuple[Config, Applied]:
    """A copy of ``base`` with the overrides applied, and a report of what was used and held.

    ``started`` is the configuration serve booted with (after overrides); settings that only
    take effect at start are reported in ``restart`` when they differ from it.
    """
    environ = os.environ if environ is None else environ
    config = copy.copy(base)
    config.hold_reasons = {}
    values, sources, ignored = effective(base, overrides)
    report = Applied(values=values, sources=sources, ignored=ignored)

    config.scanning = values["scanning"]
    config.watch_mode = "all" if values["scope"] == "all" else "watched"
    config.alert_scope = values["alert_scope"]
    if sources.get("alert_scope") == "env" and sources.get("scope") == "stored" and values["scope"] != "all":
        # Like HUNTER_WATCH_MODE=watched without HUNTER_ALERT_SCOPE: alerts follow the list.
        config.alert_scope = "watched"
        values["alert_scope"] = "watched"
    config.skip_pypi = not values["eco.pypi"]
    config.skip_npm = not values["eco.npm"]
    config.actions = values["eco.actions"]
    config.openvsx = values["eco.openvsx"]
    config.rubygems = values["eco.rubygems"]
    config.crates = values["eco.crates"]
    config.subscription_only = values["policy.subscription_only"]
    config.scout_model = values["scout.provider"]
    config.clef_model = values["scout.clef_model"]
    if hasattr(config, "claude_scout_model"):
        config.claude_scout_model = values["scout.claude_model"]
    config.jev_model = values["scout.jev_model"]
    config.luna_model = values["scout.luna_model"]
    config.scout_fallback = "" if values["scout.fallback"] == "off" else values["scout.fallback"]
    config.smart_analysis = values["triage.enabled"]
    config.smart_backend = values["triage.backend"]
    config.smart_model = values["triage.model"]
    config.smart_base_url = values["triage.base_url"]
    if values["triage.key_env"]:
        config.smart_api_key = str(environ.get(values["triage.key_env"], "")).strip()
    config.analyst = values["analyst.enabled"]
    config.analyst_backend = values["analyst.backend"]
    config.analyst_model = values["analyst.model"]
    config.analyst_base_url = values["analyst.base_url"]
    if values["analyst.key_env"]:
        config.analyst_api_key = str(environ.get(values["analyst.key_env"], "")).strip()
    config.triage_budget = values["limits.triage_calls"] or None
    config.analyst_budget = values["limits.analyst_calls"] or None
    config.scout_daily_usd_cap = values["limits.scout_daily_usd"] or None
    config.webhook_min_probability = values["alerts.min_probability"]
    config.dash_publish = values["public.publish"]
    config.public_hidden = tuple(values["public.hidden"])
    config.dash_benchmark = values["public.benchmark"]

    _apply_policy(config, report)
    config.hold_scout = "scout" in report.held
    config.hold_triage = "triage" in report.held
    config.hold_analyst = "analyst" in report.held
    config.hold_reasons = dict(report.held)

    if started is not None:
        for key, attr, turned_on_only in (
            ("eco.pypi", "skip_pypi", True),
            ("eco.npm", "skip_npm", True),
            ("eco.actions", "actions", False),
            ("eco.openvsx", "openvsx", False),
            ("eco.rubygems", "rubygems", False),
            ("eco.crates", "crates", False),
            ("public.publish", "dash_publish", True),
        ):
            now_on = values[key]
            was_on = (not getattr(started, attr)) if attr.startswith("skip_") else bool(getattr(started, attr))
            if now_on != was_on and (now_on or not turned_on_only):
                report.restart.append(key)
    return config, report


def _apply_policy(config: Config, report: Applied) -> None:
    """Holds that keep a stage from calling a model the subscription lock does not allow."""
    triage_backend = normalize_backend(config.smart_backend)
    analyst_backend = normalize_backend(config.analyst_backend) if config.analyst_backend else triage_backend
    if not config.subscription_only:
        return
    config.scout_fallback = ""
    if not is_subscription_scout(config.scout_model):
        report.held["scout"] = f"Scout is {config.scout_model}, which is not on the Claude subscription"
    if config.smart_analysis:
        if config.investigate_command or config.investigate_url:
            report.held["triage"] = "Triage uses an external command or URL, not the Claude subscription"
        elif triage_backend != CLAUDE_CLI_BACKEND:
            report.held["triage"] = f"Triage backend is {triage_backend}, not claude-cli"
    if config.analyst:
        if config.analyst_command:
            report.held["analyst"] = "Analyst uses an external command, not the Claude subscription"
        elif analyst_backend != CLAUDE_CLI_BACKEND:
            report.held["analyst"] = f"Analyst backend is {analyst_backend}, not claude-cli"


def source_off_set(values: dict[str, Any], sources: list[str]) -> set[str]:
    """Sources polls and alerts skip: switched off by hand, plus enterprise ones when the scope is mine."""
    off = set(values.get("watch.sources_off") or [])
    groups = values.get("watch.source_groups") or {}
    if values.get("scope") == "mine":
        off |= {source for source in sources if groups.get(source) == "enterprise"}
    return off


# --- Serve hookup --------------------------------------------------------------------------

log = logging.getLogger("hunter.runtime_settings")

HEARTBEAT_EVERY_S = 10.0


def deployed_revision() -> str | None:
    """Short commit from the REVISION file next to the venv (/opt/hunter/REVISION), if any."""
    for candidate in (os.environ.get("HUNTER_REVISION_FILE", ""), str(Path(sys.prefix).parent / "REVISION")):
        if not candidate:
            continue
        try:
            text = Path(candidate).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text and len(text) <= 64 and all(char.isalnum() or char in "-._" for char in text):
            return text
    return None


def _scout_key(config: Config) -> tuple:
    return (config.scout_model, config.clef_model, config.scout_fallback, config.subscription_only)


class RuntimeSettings:
    """Applies stored overrides to serve's live Config object in place, and reports back.

    ``base`` is a copy of the configuration from the environment; every refresh starts from it,
    so clearing an override restores the environment's value.
    """

    def __init__(self, live: Config, db, *, meter=None) -> None:
        self.live = live
        self.base = copy.copy(live)
        self.db = db
        self.meter = meter
        self.started: Config | None = None
        self.report = Applied()
        self._last_heartbeat = 0.0
        self._last_state: tuple | None = None

    def refresh(self) -> bool:
        """Apply the stored overrides. True when the Scout client must be rebuilt."""
        try:
            overrides = self.db.runtime_settings()
        except Exception as exc:  # a locked or damaged table must not stop serve
            log.warning("runtime settings could not be read: %s", exc.__class__.__name__)
            return False
        new, report = apply_overrides(self.base, overrides, started=self.started)
        before = _scout_key(self.live)
        for item in dataclasses.fields(Config):
            setattr(self.live, item.name, getattr(new, item.name))
        if self.meter is not None and hasattr(self.meter, "cap_usd"):
            self.meter.cap_usd = self.live.scout_daily_usd_cap
        first = self.started is None
        if first:
            self.started = copy.copy(self.live)
        self.report = report
        state = (self.live.scanning, tuple(sorted(report.held.items())))
        if state != self._last_state:
            log.info(
                "runtime settings: scanning %s%s",
                self.live.scanning,
                "".join(f"; {stage} held ({reason})" for stage, reason in sorted(report.held.items())),
            )
            self._last_state = state
        for key, why in report.ignored.items():
            log.warning("runtime setting %s not used: %s", key, why)
        return not first and _scout_key(self.live) != before

    def heartbeat(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_heartbeat < HEARTBEAT_EVERY_S:
            return
        self._last_heartbeat = now
        state = {
            "scanning": self.live.scanning,
            "applied": self.report.values,
            "held": self.report.held,
            "ignored": self.report.ignored,
            "restart": self.report.restart,
            "revision": deployed_revision(),
            "bind": f"{self.live.bind}:{self.live.port}",
        }
        try:
            self.db.write_serve_heartbeat(state, pid=os.getpid())
        except Exception as exc:
            log.warning("serve heartbeat not written: %s", exc.__class__.__name__)
