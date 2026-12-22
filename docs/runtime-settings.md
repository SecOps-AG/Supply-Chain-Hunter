# Runtime settings

A fixed list of settings can change while `hunter serve` runs. The environment (for example `/etc/hunter.env`) stays the base; a stored value overrides it until it is reset. Serve applies stored values when it starts and again before each cycle, and writes a heartbeat with what it applied.

Change them with the CLI:

```
hunter settings show                 # every setting, its value, and whether it comes from the environment or is stored
hunter settings set scanning paused
hunter settings set public.hidden '["stream"]'
hunter settings reset scanning       # back to the environment's value
hunter settings log                  # recent changes, newest first
hunter settings status               # what serve last applied, and when
```

Other local tools can use the same storage through `hunter.runtime_settings` and the `runtime_settings`, `runtime_settings_log` and `serve_heartbeat` tables. Only keys in `hunter.runtime_settings.SETTINGS` can be stored; none of them holds a key, token or URL.

| Setting | Values | Applies |
| --- | --- | --- |
| `scanning` | `on`, `paused` | next cycle |
| `scope` | `all` (popular lists plus your watchlist), `mine` (watchlist sources not grouped as enterprise), `mine_plus_enterprise` (every watchlist source) | next cycle |
| `alert_scope` | `all`, `watched` | next cycle |
| `watch.source_groups` | map of watchlist source to `mine` or `enterprise` | next cycle |
| `watch.sources_off` | list of watchlist sources that polls and alerts skip; their rows are kept | next cycle |
| `eco.pypi`, `eco.npm` | on or off | next cycle; turning one on that was off at start needs a restart |
| `eco.actions`, `eco.openvsx`, `eco.rubygems`, `eco.crates` | on or off | restart |
| `policy.subscription_only` | on or off | next cycle |
| `scout.provider`, `scout.clef_model`, `scout.fallback` | decision models this build has | next cycle (the Scout client is rebuilt) |
| `scout.claude_model`, `scout.jev_model`, `scout.luna_model` | model ids for those decision models | next cycle |
| `triage.enabled`, `triage.backend`, `triage.model` | | next cycle |
| `triage.base_url`, `analyst.base_url` | https address of an API backend; empty uses the backend's default | next cycle |
| `triage.key_env`, `analyst.key_env` | name of the environment variable holding that API key (ends in `_KEY` or `_TOKEN`); the key itself stays in the environment | next cycle |
| `analyst.enabled`, `analyst.backend`, `analyst.model` | | next cycle |
| `limits.triage_calls`, `limits.analyst_calls` | whole number, 0 means no limit | next cycle |
| `limits.scout_daily_usd` | number, 0 means no cap | next cycle |
| `alerts.min_probability` | 0 to 1 | next cycle |
| `public.publish` | on or off | next cycle; turning it on when it was off at start needs a restart |
| `public.hidden` | list of `detections`, `activity`, `findings`, `stream`, `models` | next cycle |
| `public.benchmark` | `publish`, `frozen` | next cycle |

A held stage keeps its work queued. While scanning is paused, queued alerts still send and the public dashboard still publishes.
