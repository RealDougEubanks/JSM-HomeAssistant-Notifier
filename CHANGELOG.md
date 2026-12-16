# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security

- Removed pip from the runtime image. It bundled copies of urllib3, msgpack and
  setuptools with four open high-severity advisories, and the service never
  installs packages at runtime.
- Pinned the actions in the CodeQL workflow to commit SHAs.

## [3.2.1] — 2026-09-09

### Fixed

- **Escalation webhooks never fired.** JSM's integration configuration names the
  escalation action `EscalateToNext`, while the OpsGenie webhook format this
  payload descends from calls it `EscalateNext`. Only the latter was matched, so
  an escalation arriving under the other spelling fell through every lookup:

  | Consequence | Effect |
  |---|---|
  | Not in `_NOTIFY_ACTIONS` | treated as an ignored action — **no TTS announcement** |
  | Not in `_EVENT_WEBHOOK_MAP` | `HA_WEBHOOK_ON_ESCALATE` was dead config |
  | Not in `_STATE_ACTIONS` | status light never reflected the escalation |
  | Unrecognised by the store | stored as plain `open` rather than `escalated` |

  Rather than swap one spelling for the other — the payload's spelling could not
  be confirmed from any observed traffic — both are now accepted and normalised
  to a single canonical value in `JSMWebhookPayload`. The inbound log line shows
  the raw value when it differed, so a future rename upstream is visible instead
  of silent.

- **An unrecognised action could resurrect a closed incident.** The store
  defaulted any unknown action to status `open` and wrote it unconditionally, so
  enabling an innocuous JSM webhook action — `Alert description is updated`, say
  — reopened closed incidents and flipped acknowledged ones back to unacked,
  driving a status light red for already-resolved work.

  Only genuine lifecycle transitions (`Create`, `Acknowledge`, `UnAcknowledge`,
  `Close`, `EscalateNext`) may now set status. Everything else preserves the
  stored value while still updating the other fields. An incident first seen via
  a non-lifecycle action is still recorded as `open`.

## [3.2.0] — 2026-08-26

### Fixed

- **State webhooks now reconcile at startup and after every sync.** They are
  edge-triggered: they fire only when an alert event arrives. If the service was
  offline while an alert was created, acknowledged or closed, that edge was
  missed permanently — the store and any downstream indicator (a status light,
  say) stayed wrong until an unrelated alert happened to arrive.

  Three call sites now re-derive the state from the incident store and fire the
  matching webhook without needing an incoming event:

  | Trigger | Reason string |
  |---|---|
  | Service startup | `startup` |
  | Scheduled sync (`INCIDENT_SYNC_INTERVAL_MINUTES`) | `scheduled-sync` |
  | `POST /incidents/sync` | `manual-sync` |

  Startup reconciliation runs **regardless of `INCIDENT_SYNC_INTERVAL_MINUTES`**,
  which defaults to `0` (disabled) and, when enabled, waits a minute before its
  first run. JSM is treated as authoritative: the store is refreshed from the
  API first, then the webhook is fired from the resulting counts.

- `POST /incidents/sync` now returns `state_webhook_fired` so a caller can tell
  which state was published.

### Changed

- The count-to-state mapping is now shared between the event path and
  reconciliation (`_state_field_for_counts`). The two were duplicated logic that
  could drift; a test pins that they agree.

## [3.1.0] — 2026-08-26

### Added

- **After-hours suppression** — stops low-priority alerts speaking aloud outside
  office hours.

  Alerting platforms let you defer low-priority notifications overnight, but
  those rules apply only to the platform's own channels (mobile, email, SMS).
  Outgoing webhooks are not one of them: they fire the instant the alert is
  created, before any notification policy runs. So an entire team can be
  protected by a platform rule while the person wired to the webhook is woken at
  02:00 by a P3 everyone else's phone held until 09:00.

  Three new settings, all optional; the feature is **off unless
  `BUSINESS_HOURS_WINDOW` is set**, so existing deployments are unaffected:

  | Setting | Default | Purpose |
  |---|---|---|
  | `BUSINESS_HOURS_WINDOW` | *(empty — feature off)* | Master switch. Weekday-aware office hours, e.g. `Mon-Fri 09:00-17:00` |
  | `AFTER_HOURS_AUDIBLE_PRIORITIES` | `P1,P2` | Outside those hours, only these are spoken aloud |
  | `AFTER_HOURS_SILENT_TAGS` | *(empty)* | Optional. Tags forcing silence even for an audible priority |

  Suppressed alerts still post the persistent HA notification and still update
  the status light — only TTS is withheld, so nothing is lost overnight.

  `AFTER_HOURS_SILENT_TAGS` is for honouring an upstream platform's own
  decision: JSM alert policies can tag deferrable alerts, and naming that tag
  here keeps the platform as the single source of truth. Most users need only
  the priority setting.

- **Weekday-aware time windows** (`parse_day_windows`, `in_any_day_window` in
  `src/time_windows.py`). Existing windows are time-of-day only, which cannot
  express "outside office hours" — a plain silent window mutes 02:00 Tuesday but
  leaves 14:00 Saturday audible. Day ranges wrap the week, so `Fri-Mon` covers
  Fri, Sat, Sun and Mon.

### Documentation

- New README section, **Quiet Hours & After-Hours Suppression**, explaining why a
  platform's quiet hours do not cover webhooks, and comparing
  `BUSINESS_HOURS_WINDOW` against `SILENT_WINDOW` and `TERSE_WINDOW` — the latter
  shortens speech but does **not** silence it, a common source of 3am surprises.

### Notes

- After-hours suppression is applied *after* `SILENT_WINDOW_OVERRIDE_PRIORITIES`
  so that override cannot resurrect an alert suppression has muted.
- `make_alert()` in `tests/conftest.py` gained a `tags` parameter.

## [3.0.0] — 2026-07-31

### ⚠️ Breaking changes

**The firing semantics of three existing webhook settings changed.** If you have HA automations bound to `HA_WEBHOOK_ON_CREATE`, `HA_WEBHOOK_ON_ACKNOWLEDGE`, or `HA_WEBHOOK_ON_CLOSE`, they will behave differently after upgrading even though your configuration is unchanged.

| Setting | 2.x behaviour | 3.0 behaviour |
|---|---|---|
| `HA_WEBHOOK_ON_CREATE` | fired on each `Create` action | fires whenever **any** open alert is unacknowledged — including on `UnAcknowledge` |
| `HA_WEBHOOK_ON_ACKNOWLEDGE` | fired on each `Acknowledge` action | fires only when **every** open alert is acknowledged |
| `HA_WEBHOOK_ON_CLOSE` | fired on each `Close` action | fires only when **no** open alerts remain |

**New prerequisite:** these three webhooks now require `INCIDENT_DASHBOARD_ENABLED=true`, because aggregate state is computed by counting rows in the incident store. Without it they fall back to per-event firing and will show the wrong state whenever more than one alert is open. A warning is logged at startup if you configure them without the dashboard.

#### Migration

1. Set `INCIDENT_DASHBOARD_ENABLED=true` in `.env`.
2. Persist the incident database. The default `INCIDENT_DB_PATH=/tmp/incidents.db` is on the container's tmpfs and is wiped on restart — if the service restarts while an alert is open, the store returns empty and the next event computes "no open alerts", turning a status light green during a live incident. Mount a volume and set `INCIDENT_DB_PATH=/data/incidents.db`; `docker-compose.yml` ships a commented-out example.
3. Review any automation that assumed one webhook call per alert event. If you relied on `ON_CLOSE` firing per closed alert, switch that automation to `HA_WEBHOOK_ON_UPDATE`, or drive it from the `total_open` field now included in the payload.
4. Restart, then confirm with `curl -H "X-API-Key: $KEY" localhost:8080/status`.

To keep 2.x behaviour, pin `image: ghcr.io/realdougeubanks/jsm-ha-notifier:2.3.0` in `docker-compose.yml`.

### Changed

- **State webhooks now reflect aggregate incident state** — `ON_CREATE` / `ON_ACKNOWLEDGE` / `ON_CLOSE` fire based on the counts of open and acknowledged incidents rather than on individual events, and fire *after* the incident store is updated so the counts are accurate. This makes a status light correct when several alerts are open at once, and makes `UnAcknowledge` drive the light back to the unacked state with no extra configuration.
- **`EscalateNext` and `UnAcknowledge` fire both webhook kinds** — their per-event webhook (`ON_ESCALATE` / `ON_UPDATE`) *and* a state webhook, so an escalation can flash a light while the state webhook controls the colour it holds.
- **Bumped dependency minimum versions** to current releases (FastAPI 0.141, uvicorn 0.52, httpx 0.28, pydantic 2.13, pydantic-settings 2.14; dev: pytest 9.1, pytest-asyncio 1.4, mypy 2.3, ruff 0.16, black 26).
- **Corrected stale documentation** — `CONTRIBUTING.md` claimed Python 3.12+ (CI tests 3.11) and a black line length of 88 (`pyproject.toml` sets 90), and omitted the CI steps that gate a PR. The README project-structure tree listed 9 of 15 test files and omitted `CONTRIBUTING.md`, `SECURITY.md`, and `LICENSE`.

### Added

- **`unacked_count` / `acked_count` / `total_open` / `state` fields** in state webhook payloads, for automations that display counts or need per-alert-event behaviour.
- **`IncidentStore.get_open_counts()`** — aggregate open/acked counts used by the state-webhook logic.
- **Startup warning** when state webhooks are configured but `INCIDENT_DASHBOARD_ENABLED=false`.
- **README status-light guide** — full HA YAML for a red/yellow/green bias light, including an `input_select` helper pattern that restores the correct colour when a light is switched on after being manually turned off during an incident.
- **`docs/RUNBOOK.md`** — operational guide for a 2am page: liveness checks, 14 known failure modes with fixes, diagnostics, end-to-end verification, and rollback.
- **`docs/ENV_VARS.md`** — reference for all 47 environment variables, which 6 are required, where to obtain each credential, and rotation procedures.
- **`SECURITY.md`** — vulnerability reporting process, sensitive-data inventory, deployment requirements, and the 16 implemented security controls with source locations.

## [2.3.0] — 2026-06-12

### Fixed

- **`POST /reload` now genuinely re-applies settings** — previously it only swapped the API key / secret. It now updates the JSM and HA clients (credentials, URLs, announcement formats, volumes, emoji settings) in place via `update_config()`, recomputes derived config (media player routing, silent-override and TTS-repeat priorities) via `AlertProcessor.reapply_settings()`, and background loops (token check, incident sync, retention) read settings live so new intervals take effect on the next iteration. The docstring now states exactly what still requires a restart.
- **Rate limiting moved to pre-auth middleware on every endpoint** — was previously applied only inside `/alert` and ran *after* API-key verification, leaving key brute-forcing and probing of `/healthz`, `/status`, etc. unthrottled. Now a `RateLimitMiddleware` throttles all requests before auth (`/health` exempt for the Docker healthcheck), configurable via `RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW_SECONDS` (0 disables).
- **Batch queue stranding race** — an alert enqueued while a flush was awaiting HA calls could be left in the queue with no timer and never announced. The timer now re-arms after flush if the queue is non-empty, and each flush snapshots its own notification coroutines.
- **Batched TTS correctness** — batched announcements now honor terse mode (decided at flush time), use the terse volume, and apply the same shell-metacharacter/emoji sanitization as the single-alert path (previously used raw `alert.message`).
- **Code hygiene** — removed a duplicate inner `datetime` import, replaced O(n log n) rate-bucket eviction on the hot path, fixed a false-positive pagination-cap warning in `JSMClient`, and removed a dead `isinstance` exception check.

### Added

- **`RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW_SECONDS`** settings (default 60 req / 60 s).
- **Startup security log line** — reports whether API key, HMAC signature, and rate limiting are enabled.
- **Graceful incident-DB error** — a clear log message (instead of a stack trace) when the SQLite path is unwritable under the read-only rootfs.
- **Regression tests** — reload re-application, pre-auth rate limiting, batch stranding, and batched-TTS sanitization.

### Changed

- **Refactored `src/main.py`** (≈970 → ≈310 lines) — routes split into `src/routes/{ops,incidents,webhook}.py`, middleware and auth helpers extracted to `src/security.py`, metrics to `src/metrics.py`. Shared state moved onto `app.state` instead of module globals, eliminating the class of reload bug above. No endpoint or behavior changes.
- **Pinned the Docker image tag** in `docker-compose.yml` to a specific release (with floating-tag and digest-pin guidance) for supply-chain safety.
- **Documentation** — corrected the HMAC/`WEBHOOK_SECRET` guidance (JSM cannot sign per-request; use `WEBHOOK_API_KEY` for direct JSM webhooks), added an API-key-in-URL leakage warning with reverse-proxy log-scrub examples, documented that the default incident DB is wiped on restart with a persistence-volume example, and added README badges + a table of contents.

## [2.2.0] — 2026-03-25

### Added

#### Health Check & Observability
- **Enriched `/healthz` endpoint** — now returns schedule validation (verifies `.env` schedule names exist in JSM), on-call status, uptime, version, cache sizes, background task state, and non-sensitive configuration summary.
- **Prometheus `/metrics` endpoint** — counters for alerts received/notified/deduplicated/dismissed, credential checks, rate limiting, and uptime gauge. Compatible with Prometheus scraping and Grafana dashboards.
- **Structured JSON logging** (`LOG_FORMAT=json`) — optional JSON log output for Datadog, Loki, CloudWatch, and ELK. Set `LOG_FORMAT=json` in `.env`; default remains human-readable text.
- **Quiet-hours TTS suppression for credential checks** — the 24-hour token health check suppresses TTS during `SILENT_WINDOW` hours but still creates a persistent dashboard notification.

#### Configuration & Operations
- **Hot config reload** (`POST /reload`) — re-reads `.env` and applies changes without restarting the container. Clears all caches on reload.
- **Timezone support** (`TZ`) — documented in `.env.example`. Time windows are evaluated in the container's local timezone.

#### API Key Authentication
- **Three authentication methods** — API key can now be passed via query parameter (`?key=`), HTTP header (`X-API-Key`), or URL path prefix (`/KEY/endpoint`). All methods work on all authenticated endpoints.
- **Stealth 404 on auth failure** — unauthenticated requests return 404 (not 401) to prevent endpoint discovery.

#### Security Hardening
- **HTTPS enforcement** — `JSM_API_URL` and `HA_URL` must use HTTPS (validated at startup).
- **SQLite thread-safety** — added `threading.Lock` to prevent concurrent write corruption.
- **Pagination SSRF protection** — JSM `paging.next` URL validated against expected API base; capped at 100 pages.
- **Per-IP rate limiting** — 60 requests/minute on `/alert` with bounded IP tracking (10k max IPs).
- **Content-Length pre-check** — rejects oversized requests before reading body into memory.
- **Security headers** — `X-Content-Type-Options`, `X-Frame-Options`, `X-Robots-Tag`, `Content-Security-Policy`, `Referrer-Policy`, `Cache-Control: no-store`, generic `Server` header.
- **Anti-fingerprinting** — `/openapi.json`, `/docs`, `/redoc` disabled; normalized 404/405/422 error responses; `robots.txt` endpoint.
- **Endpoint authentication** — `/status`, `/cache/invalidate`, and all incident dashboard endpoints now require API key when configured.
- **Alert ID validation** — added to `/incidents/{id}` and `/incidents/{id}/close` endpoints.
- **Error detail sanitization** — JSM error messages no longer leaked in 502 responses or credential alert notifications.
- **Schedule name redaction** — log warnings show count of visible schedules instead of names.
- **Docker port binding** — defaults to `127.0.0.1:8080` (localhost only).

#### Documentation
- **Production recommendations** — external uptime monitoring (NodePing example), single-worker resilience notes, persistent storage setup.
- **External access rewrite** — removed direct port-forward option; Cloudflare Tunnel as primary recommendation with TLS warning.
- **Troubleshooting** — added 404 auth behavior section; updated schedule-not-found guidance.
- **Local Docker build testing** — added to README with `--no-cache` cache invalidation tip.
- **Cloud ID discovery** — updated to use simpler `_edge/tenant_info` endpoint.

#### Testing
- **90% code coverage** — 269 tests covering security (HMAC signatures, API key all methods, parametrized 404 checks on all endpoints), batch/repeat logic, HA client, and alert processor.

### Changed
- Removed unused `jira_base_url` configuration field.
- `/status` endpoint no longer exposes `user_id` field.
- `pip-audit` in CI scoped to `requirements.txt` only (prevents false positives from dev dependencies).

---

## [2.1.0] — 2026-03-22

### Added

#### HA Automation Webhooks
- **HA automation webhooks** — fire HA webhook triggers on all alert lifecycle events: Create, Escalate, Acknowledge, Close, Update (AddNote/AssignOwnership/UnAcknowledge/Seen), and SLA Breach. Configure per-event webhook IDs via `HA_WEBHOOK_ON_CREATE`, `HA_WEBHOOK_ON_ESCALATE`, `HA_WEBHOOK_ON_ACKNOWLEDGE`, `HA_WEBHOOK_ON_CLOSE`, `HA_WEBHOOK_ON_UPDATE`, `HA_WEBHOOK_ON_SLA_BREACH`. Passes alert data (event, alert_id, message, priority, entity, description, source, tags) as trigger variables.
- **Multiple webhooks per event** — comma-separated webhook IDs fire multiple automations for a single event.

#### Incident State Dashboard
- **Incident dashboard** (`INCIDENT_DASHBOARD_ENABLED`) — SQLite-backed incident tracker exposing `GET /incidents`, `GET /incidents/summary`, `GET /incidents/{id}`, `POST /incidents/{id}/close`, and `POST /incidents/sync` endpoints. Tracks all alert lifecycle events automatically from webhooks. Filterable by status and priority.
- **Force-close endpoint** (`POST /incidents/{id}/close`) — close stale incidents directly from the dashboard without waiting for JSM. Dismisses HA notification and cancels TTS repeats.
- **Retention policy** (`INCIDENT_RETENTION_OPEN_DAYS`, `INCIDENT_RETENTION_CLOSED_DAYS`) — automatically delete stale open and resolved incidents after configurable number of days. Runs during each sync cycle.
- **Alert enrichment** — on `Create` events, fetches full alert details from JSM API (tags, teams, responders, custom details) and stores them in the incident database.
- **Pre-built Grafana dashboard** — `grafana/incident-dashboard.json` ready to import, with stat panels, incident table, and pie charts.
- **JSM background sync** (`INCIDENT_SYNC_INTERVAL_MINUTES`) — optional periodic sync of open alerts from JSM Ops API to keep the dashboard current even for alerts not delivered via webhook.
- **Grafana compatibility** — JSON output from `/incidents` is compatible with Grafana's Infinity datasource plugin for building incident dashboards.

#### CI/CD Improvements
- **Python matrix testing** — CI now tests against Python 3.11, 3.12, and 3.13.
- **pip-audit** — scans Python dependencies for known CVEs on every CI run.
- **bandit** — runs Python code security analysis (advisory, non-blocking).
- **Trivy container scanning** — scans Docker images for vulnerabilities before push, uploads SARIF results to GitHub Security.
- **Coverage threshold** — CI fails if test coverage drops below 70%.
- **Explicit permissions** — both workflows now use minimal `permissions:` blocks.
- **OCI labels** — Docker images include `org.opencontainers.image.*` metadata labels.

#### Emoji Control & Generic Webhook Support
- **Emoji toggle** (`ENABLE_EMOJIS`) — when `false`, all emojis are stripped from notification titles, media metadata, and incoming alert text. Default is `true`. Useful for HA setups that don't render emojis well.
- **Generic webhook support** — documented payload format and examples for Uptime Kuma, Grafana, Prometheus Alertmanager, Home Assistant automations, and shell scripts. Any system that can send HTTP POST can trigger HA alerts.

#### Configurable Announcements
- **Configurable TTS format templates** (`ANNOUNCEMENT_FORMAT`, `TERSE_ANNOUNCEMENT_FORMAT`) — customise spoken announcements using `{action_prefix}`, `{priority}`, `{message}`, `{entity}`, `{description}`, `{entity_part}`, `{description_part}` placeholders.
- **Silent time windows** (`SILENT_WINDOW`) — suppress TTS during configurable hours (persistent notifications still created). Cross-midnight windows supported (e.g. `22:30-07:00`). Multiple comma-separated windows allowed.
- **Terse time windows** (`TERSE_WINDOW`) — use a shorter announcement format during configurable hours.
- **Priority override for silent windows** (`SILENT_WINDOW_OVERRIDE_PRIORITIES`) — P1/P2 alerts can bypass silent mode so critical incidents always produce audio.

#### Media Player & Volume
- **Per-media-player time-based routing** (`HA_MEDIA_PLAYER_ROUTING`) — route TTS to different speakers by time of day (e.g. `media_player.bedroom@22:00-08:00`).
- **Volume control** (`HA_VOLUME_DEFAULT`, `HA_VOLUME_TERSE`) — set media player volume before TTS playback, with separate levels for full and terse modes.

#### Alert Handling
- **Alert batching** (`ALERT_BATCH_WINDOW_SECONDS`) — combine multiple alerts arriving within N seconds into a single TTS announcement.
- **TTS repeat / pager mode** (`TTS_REPEAT_INTERVAL_SECONDS`, `TTS_REPEAT_MAX`, `TTS_REPEAT_PRIORITIES`) — repeat TTS at intervals for critical alerts until acknowledged/closed.
- **Acknowledge from HA** (`POST /alert/{id}/acknowledge`) — acknowledge JSM alerts directly from Home Assistant automations; dismisses HA notification and cancels TTS repeats.

#### Security
- **API key authentication** (`WEBHOOK_API_KEY`) — optional `?key=` query parameter on webhook URLs. Simpler alternative to HMAC signatures; both can be used together for defense in depth.
- **Safe format templates** — announcement format strings use a restricted formatter (`_SafeFormatter`) that blocks attribute/index access, preventing format string injection attacks.
- **Request body size limit** — rejects payloads over 1 MB (413 Payload Too Large) to prevent memory exhaustion.
- **Input validation on acknowledge endpoint** — alert IDs validated against `[a-zA-Z0-9\-_]{1,200}` regex.
- **Audit logging on acknowledge endpoint** — logs source IP for every acknowledge request.
- **Webhook signature exception safety** — wrapped in try/except to prevent secrets leaking in tracebacks.
- **Sanitized error responses** — Pydantic validation errors no longer returned verbatim to clients.

#### Observability
- **Deep health check** (`GET /healthz`) — verifies JSM credential validity and HA API reachability; returns 503 if either fails.
- **Startup connectivity checks** — non-blocking verification of JSM and HA APIs at boot with warnings if unreachable.
- **Dismiss result tracking** — logs whether HA `persistent_notification.dismiss` succeeded or failed.

#### Robustness
- **Persistent HTTP clients** — `JSMClient` and `HAClient` reuse a single `httpx.AsyncClient` instead of creating one per request, preventing socket exhaustion under load.
- **Graceful HTTP client shutdown** — `aclose()` called on both clients during application shutdown.
- **Dedup cache max size** — hard cap of 10,000 entries with oldest-half eviction to prevent DoS via random alert IDs.
- **TTS repeat task race fix** — cancel-before-create pattern with `try/finally` cleanup prevents orphaned background tasks.

### Fixed
- Pre-existing `test_media_metadata_p1` assertion mismatch (expected wrong artist name).

### Changed
- Webhook URL format now supports `?key=YOUR_KEY` parameter (backwards compatible — key is optional unless `WEBHOOK_API_KEY` is set).
- Error responses from `/alert` endpoint no longer include raw Pydantic validation details.

---

## [2.0.0] — Initial release

- On-call aware alert routing via JSM Ops API
- Escalation detection (`EscalateNext`)
- Always-notify mode via `?mode=always` query parameter
- Rich TTS announcements with priority, title, system, description
- Media player metadata (real alert title instead of "Playing Default Media Receiver")
- Persistent HA notifications with auto-dismiss on Acknowledge/Close
- Webhook HMAC-SHA256 signature verification
- Background token health check with HA alerts on expiry
- Deduplication with configurable TTL
- Docker multi-arch build (amd64 + arm64)
- Non-root container, read-only filesystem
