# CLAUDE.md — DefenderSync (GLPI 11)

## Shared conventions

Conventions for all of my GLPI 11 plugins live in [`../GLPI-Shared/`](../GLPI-Shared/CLAUDE.md). **Read those rules first** for any task: versioning, namespacing, hooks, DB API, validation workflow, migrations, AJAX endpoints, build/release. This file only covers what's specific to *this* plugin.

## Project scope

DefenderSync keeps **Microsoft Defender for Endpoint** in sync with the GLPI CMDB in two directions. It is a 1:1 port of the sibling [`../nexposesync`](../nexposesync/CLAUDE.md) plugin (same architecture, gates, cache model); differences from NexposeSync are called out below.

> **⏸️ Offboarding is PARKED** (machine removal not permitted on the Defender tenant yet): `PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED = false` in `setup.php` disables the recycle/purge hooks, the per-model toggle form injection, the dry-run/approval-queue config UI, and hard-blocks `ajax/review.php` + `ajax/savemodel.php`. `saveConfig()` skips the `dry_run`/`review_queue_enabled` columns while parked so stored settings survive. The code below all still exists and is one flag flip away. Only the findings sync (B) is active.

**A. Offboarding (event-driven, no cron).** Offboards a computer's machine from Defender when it is recycled or purged in GLPI:
- **Recycle** (via the `pluginsGLPI/uninstall` plugin) → `plugin_uninstall_before` hook, gated by a **per-uninstall-model opt-in toggle** (destructive action, defaults to disabled).
- **Direct purge** from trash → `PRE_ITEM_PURGE` hook on Computer, gated by global config.
- Resolves GLPI computer → Defender machine **by hostname** (`$filter=startswith(computerDnsName,...)` + client-side short-name match, FQDN domain stripped), then calls `POST /api/machines/{id}/offboard`. **The Defender API has no machine delete — offboard is the destructive analogue.**
- **Best-effort:** API errors are logged, never block the GLPI operation. Gates in order: dry-run → **review/approval queue** (default on) → offboard.

**B. Findings sync (cron-driven).** A daily `CronTask` (`PluginDefendersyncSync::Sync`, registered in `hook.php`, dispatched as `cronSync()`) pulls per-item machine metadata (`GET /api/machines/{id}`: riskScore, exposureLevel, lastSeen — enum strings, not numbers) and findings (`GET /api/machines/{id}/vulnerabilities` — **full CVE detail inline**, no per-vuln enrichment calls), caching them locally so page renders never call the API. Pagination follows `@odata.nextLink`.

**Multi-itemtype (since 1.1.0).** The findings sync (B only — offboarding stays Computer-only) targets every itemtype in `PluginDefendersyncSync::SUPPORTED_ITEMTYPES` (`Computer`, `NetworkEquipment`), configurable via checkboxes on the config form (`sync_itemtypes`, comma list). Network devices (routers/switches) discovered through Defender's **authenticated SNMP network scans** are ordinary Machine entities on the identical `/api/machines` schema, matched by hostname exactly like a computer — `defenderapi.class.php` needed no changes. **Printers are NOT supported**: Defender for Endpoint's own API doesn't track them; they only appear via Microsoft Defender for IoT / Enterprise IoT, a separate product/license/API — out of scope. **OT/IoT device inventories (GLPI 11 custom Asset Definitions) are also NOT supported here**, for a related but distinct reason: those are matched by MAC address (from GLPI's NetworkPort record) rather than hostname, and the Defender Machine resource (`/api/machines`) has no MAC address field at all — confirmed against Microsoft's own schema docs (`Machine resource type` / `List machines API`: `computerDnsName`, `id`, `version`, `deviceValue`, `aadDeviceId`, `machineTags`, `lastSeen`, `exposureLevel`, `onboardingStatus`, `lastIpAddress`, `healthStatus`, `osPlatform`, `riskScore`, `rbacGroupId` is the complete OData-filterable list). NexposeSync supports this via Rapid7's documented `mac-address` search field (`PluginNexposesyncSync::MAC_MATCHED_ITEMTYPES`) — see its CLAUDE.md. When batching (`sync_batch_size` > 0), one itemtype is worked per cron run, round-robining to the next enabled itemtype once a full pass completes (`sync_active_itemtype` tracks which).

**Switch stacks/clusters.** GLPI inventories each physical unit of a stack as its own NetworkEquipment (own serial, own rack position — e.g. `CTN1-SW-01 - Switch 2 - 2`), but the stack has one network identity, so Defender only ever reports the base hostname (`CTN1-SW-01`). `PluginDefendersyncSync::baseHostname()` strips a trailing `- Switch ...` suffix (NetworkEquipment only) before the hostname search, so every stack member resolves to the same machine and shares its exposure/findings — by design, not a bug, since a vuln in the stack's management plane really does expose every member.

## Differences vs NexposeSync (gotchas when porting fixes across)

- **Auth is OAuth2 client credentials** (Entra ID: tenant_id + client_id + client_secret, scope `<api_url>/.default`), not Basic Auth. Token cached per client instance, refreshed when <5 min remain (long cron passes outlive the ~1h token). Requires WindowsDefenderATP app permissions `Machine.Read.All` + `Machine.Offboard`.
- **Machine ids are hex strings**, not ints (`defender_machine_id varchar(64)`); the unmatched placeholder row uses `''`, not `0`.
- **Severities**: Critical/High/Medium/Low (columns `critical_count/high_count/medium_count/low_count`), computed from the findings list (the machine object has no counts). Nexpose's severe/moderate don't exist here.
- **risk_score / exposure_level are enum strings** (None/Informational/Low/Medium/High), aggregated with worst-of ranking, not `max(int)`.
- **No port/protocol** on findings; **no solution text** — the catalog stores the CVE `description` instead (column `description`, not `solution_summary`).
- **Proof comes from a separate endpoint.** Nexpose inlines `results[].proof`; Defender needs `GET /api/vulnerabilities/machinesVulnerabilities?$filter=machineId eq '...'` (installed software per CVE + fixing KB), which requires the EXTRA `Vulnerability.Read.All` permission. `fetchEvidence()` is best-effort: on failure it returns null, the sync continues, and stored proofs are left untouched (an empty map would wipe them).
- **Vuln ids ARE CVEs** (`defender_vuln_id` = "CVE-YYYY-NNNN"); external links go to MSRC + NVD (Nexpose linked Rapid7's DB).

## Architecture

```
defendersync/
├── setup.php                    version (1.3.0), hooks, autoload map, prerequisites (curl)
├── hook.php                     install/uninstall — 7 tables (incl. runs, claim columns) + CronTask register/unregister
├── inc/
│   ├── config.class.php         singleton config + tab on Setup › General (+ pending-review UI)
│   ├── computerlistener.class.php  recycle/purge listeners, offboarding orchestration
│   ├── modelconfig.class.php    per-uninstall-model toggle (storage + form injection)
│   ├── review.class.php         approval queue for offboardings (add/list/approve/reject, claim/settle since 1.3.0)
│   ├── sync.class.php           cron findings sync (machines + findings cache); SUPPORTED_ITEMTYPES registry
│   ├── security.class.php       Defender Security tab (findings view), on Computer + NetworkEquipment
│   ├── vulnerability.class.php  global vulnerability list itemtype + reverse view (affected items, any itemtype)
│   ├── exposure.class.php       pull API for other plugins (impact360 card); forComputer() wraps forItem()
│   ├── profile.class.php        2 plugin rights + Profile-form rights matrix
│   ├── defenderapi.class.php    Defender for Endpoint API client (OAuth2, OData paging) on the resilient HTTP helper
│   ├── runhealth.class.php      sync-resilience helper (template copy, do not edit): runs table, banner
│   ├── resilienthttp.class.php  sync-resilience helper (template copy, do not edit): cURL client + 4 classes
│   └── destructiveguard.class.php sync-resilience helper (template copy, do not edit): guards, claim/settle
├── ajax/
│   ├── save.php                 save global config
│   ├── savemodel.php            save per-model toggle (immediate, not via model Save)
│   ├── validate.php             test connection without saving
│   ├── review.php               approve/reject a pending offboarding; retry/dismiss a needs_attention one (1.3.0)
│   └── syncnow.php              on-demand single-item sync (Security tab button; itemtype + items_id)
├── front/
│   ├── config.form.php          config form redirect
│   ├── vulnerability.php        vulnerability search list (menu: Assets)
│   └── vulnerability.form.php   one vulnerability + affected items
└── locales/
```

Tables (7):
- `glpi_plugin_defendersync_configs` — singleton row: api_url, tenant_id, client_id, client_secret (GLPIKey-encrypted), ssl_verify, dry_run, review_queue_enabled, sync_enabled, sync_batch_size (0 = all), sync_cursor (batching resume point, 0 = pass done), sync_itemtypes (comma list, e.g. `Computer,NetworkEquipment`), sync_active_itemtype (which itemtype sync_cursor currently refers to when batching), sync_stall_item / sync_stall_count (1.3.0, poison-item stall counter next to the cursor).
- `glpi_plugin_defendersync_models` — per-uninstall-model `enabled` flag.
- `glpi_plugin_defendersync_reviews` — pending-approval queue (computer_name, context, status, machine_ids).
- `glpi_plugin_defendersync_assets` — synced machine headline cache, keyed by **(itemtype, items_id)** not just Computer (risk_score/exposure_level strings, critical/high/medium/low/exploits counts, last_seen, match_status `matched`/`unmatched`/`ambiguous`, Device Status fields `sensor_health_status`/`onboarding_status`/`os_platform`/`os_version`/`device_value`; an unmatched check is a placeholder row with defender_machine_id = '').
- `glpi_plugin_defendersync_vulnerabilities` — vulnerability catalog, one row per CVE, **persisted across syncs**: cve, title, severity, cvss, exploitable (publicExploit), published, description.
- `glpi_plugin_defendersync_vulnerabilities_items` — N-N "Vulnerable Item", keyed by **(itemtype, items_id)** (unique vuln×item): status `vulnerable`/`remediated` (flipped, kept as history; cron purges remediated rows after 30 days — `RETENTION_DAYS`), proof (installed software triggering the CVE + fixing KB, capped), first_seen/last_seen.
- `glpi_plugin_defendersync_runs` (1.3.0) — run history: one row per cron pass (job `sync`) and per manual Sync now (job `sync_item`); see the sync-resilience section below.

## Points specific to this project

- **Destructive external side effect.** Every code path that reaches `POST /api/machines/{id}/offboard` must stay behind its gate (per-model toggle or global config) and respect `dry_run`. When touching the listeners, re-verify both gates.
- **Recycle ≠ purge.** The uninstall plugin recycles by `update()`, not `purge()` — that's why the `plugin_uninstall_before` hook exists here; `PRE_ITEM_PURGE` alone misses recycles (lesson inherited from nexposesync 1.1.0).
- **Secrets:** the client secret is stored encrypted at rest via `GLPIKey` in the configs table. Never write it to the log; never echo it back into forms in clear.
- **Logging:** operations go to `GLPI_LOG_DIR/defendersync.log` (item names, match results, offboardings, errors).
- **Soft dependency** on `pluginsGLPI/uninstall` — the plugin must keep working (purge path only) when the uninstall plugin is absent.
- **No local PHP** on the dev machine; `php -l` runs on the GLPI server / CI. Use PowerShell (the Bash tool fails here).

## Sync-resilience helpers (1.3.0)

Single source of truth: `../GLPI-Shared/rules/glpi-sync-resilience.md` and `../GLPI-Shared/templates/sync-resilience/` (README there). The three files `inc/runhealth.class.php`, `inc/resilienthttp.class.php`, `inc/destructiveguard.class.php` are **copies of template version 1.2.0 (legacy class names `PluginDefendersync...`): never edit them here**. Fix the template first, then re-copy with the PowerShell script of the template README. Not run against a live GLPI when written (no local PHP): `php -l` in CI, then one dev run with Defender / Entra unreachable (expect one log line, outcome `aborted`, cursor unchanged) and one healthy run.

| Class (file in `inc/`) | Role |
|---|---|
| `PluginDefendersyncRunhealth` (`runhealth.class.php`) | one row per run in `glpi_plugin_defendersync_runs`; `begin` / `finish` / `outcomeFor` / `staleness` / `banner` / `prune` |
| `PluginDefendersyncResilienthttp` + `...Resilienthttpresponse`, `...Runabortedexception`, `...Permanentauthexception` (all in `resilienthttp.class.php`, one `setup.php` map line each) | plain-cURL client: retry on GET, 429 policy, circuit breaker, 401/403 |
| `PluginDefendersyncDestructiveguard` (`destructiveguard.class.php`) | `assertRunHealthy()` (per-item sweeps of the cron pass), `ratioGuard()` (the not-found write cap, see "Guard placement"), `affectedRows()` (retention purge), `claim` / `settle` / `flagStuck` / `attentionCount` (approval queue). `preview` is NOT used: no population-wide sweep with a candidate list exists |

Plugin-specific wiring (constants on `PluginDefendersyncSync`):
- **Job names:** cron pass = `sync` (`RUN_JOB`); manual "Sync now" = `sync_item` (`RUN_JOB_ITEM`), never under `sync` (one click would hide failed nights from the banner and the guards).
- **`stuckAfter` = `RUN_STUCK_AFTER` = 12 h; freshness window = `Sync::runMaxAge()` = max(`RUN_MAX_AGE` (2 days), 2 x the cron task's `frequency`)** (cached per process, reset at the top of `run()`). Always pass the same values to `begin()`, `banner()` and `assertRunHealthy()`; never the raw constant. Raise `RUN_STUCK_AFTER` if an unbatched pass can legitimately take longer than 12 h (it must stay below the cron frequency).
- **Banner:** one wrapper, `Sync::runHealthBanner()`, used by the Security tab, `front/vulnerability.php`, `Vulnerability::showVulnerability()` and the config card. It passes showDetail = config UPDATE right, enabled = `sync_enabled`.
- **Client options** (`Defenderapi::__construct`, 6th argument): timeouts `CONNECT_TIMEOUT` 10 s (new) / `TIMEOUT` 30 s (unchanged), default `rate_limit_policy` `honour` (the plugin had no 429 handling), `max_attempts` 2 (1 for Sync now, Test connection, review approval, recycle / purge hooks), no GLPI proxy, no `auth_wording` (`fail()` builds the legacy `DefenderSync HTTP <code> on <METHOD> <path>` text itself; every request is sent with `throw_on_auth => false`). `Defenderapi::tripped()` forwards the breaker.
- **401 / 403 rules:** 401 is always permanent (`Permanentauthexception`). 403 is permanent on the list endpoints (hostname search, Test connection, offboard) and an item failure on the per-machine endpoints (`getMachine`, `getMachineVulnerabilities`) and on the evidence call (missing `Vulnerability.Read.All` must stay "no proof", not a dead run). The Entra token endpoint: any 4xx except 429 is permanent and keeps `error_description`. The token POST is marked `idempotent` (retried like a GET).
- **List endpoints:** a non-JSON or shape-wrong 2xx (no `value` list, machine without `id`, no `access_token`) and a truncated list (page cap, `@odata.nextLink` on another host) are failures, never an empty list. `extractList()` was **removed** (replaced by `getListPage()`, which throws instead of falling back to "the whole response is the list"); `getListPage()` also requires `array_is_list()` and, for a non-empty list, that every element is an object. The `@odata.nextLink` is followed only when it starts with the configured API URL **followed by `/` or `?`** (a lookalike host such as `<api url>.evil.net` is "another host", the bearer token never goes there) or with `/`. The optional evidence call goes through the circuit breaker like every other call: repeated 502 / 503 / 504 or cURL errors from it count toward the 5 and can abort a run; 403 / other 4xx do not. With the default `honour` policy and no `Retry-After` header the retry waits 2 s x attempt on a 429 (1 s x attempt on a 502 / 503 / 504). The offboard POST is mutating: never retried, 2xx without body check, 404 = already gone.
- **Every `catch (\Throwable)` around a client call is preceded by `catch (Runabortedexception | Permanentauthexception) { throw $e; }`** (run loop, `fetchEvidence`). Keep that when adding a call site. The listener / review handlers are event-driven outermost handlers and keep their generic catch.
- **Guard placement:** `Sync::runSweepAllowed()` (`assertRunHealthy`, default acceptPartial, verdict cached per run, breaker re-checked per call) in front of the three per-item sweeps of the cron pass: `markUnmatched`, the stale-machine-row delete, `sweepRemediated` (`syncItem(..., $runDriven = true)`). Manual "Sync now" is event-driven and is not gated. The first run after the upgrade sweeps nothing (no recorded success yet); the first run after re-enabling the sync sweeps nothing only after a pause longer than the staleness window (`runMaxAge()`: max(2 days, 2 x cron frequency)) or when the previous run failed / aborted. A refused sweep is counted in `guardSkippedThisRun` and in the run's summary line, not in the run counts. `runSweepAllowed()` is fail-closed: the verdict is cached only once known and any `\Throwable` while computing it is a refusal (`health check unavailable: <class>`).
- **Not-found write cap** (cron pass only, `Sync::notFoundWriteAllowed()`): a wrong-but-valid EMPTY answer to the hostname search (`{"value":[]}`) is indistinguishable from "no such machine" and would flip every matched item to `unmatched` in one night. Before the loop `countKnownMatched()` counts, from the plugin's own assets table, the distinct items of this run with a real machine row (`defender_machine_id <> ''`; chunked IN; error = 0 = refuse everything). In `syncItem()`, an item that currently has a real row and is now "not found" counts as one flip and `ratioGuard(flips, known, 0.25, 5, true)` decides (25 %, from 5 flips up, and never the whole known population). On a reason: the `markUnmatched` write and, for the rest of the run, the stale-machine-row delete are skipped (counted in `guardSkippedThisRun`), ONE `[guard] not-found writes capped: <reason>` line is logged, and the cap stays tripped for the run. Items that never matched need no cap. Flips written before the cap tripped are not rolled back (the next healthy run re-matches). **What is gated and why:** this is the only population-wide risk in the sync (a fleet-wide empty answer); per-item remediation sweeps stay on the run-health gate only (see "Known, not changed"). Manual "Sync now" is not capped.
- **Retention purge** (`purgeRemediated()`) runs after the pass in its own try/catch that only logs: a failing purge can never turn a successful pass into `failed` or hold the cursor. It reads the row count through `Destructiveguard::affectedRows()`.
- **Cursor** (`sync_cursor` / `sync_active_itemtype`, id-based, batched mode only): HELD only for `aborted` (circuit breaker), a permanent-auth failure and an unexpected error outside the per-item loop; every other outcome ADVANCES it: `success`, `partial`, and a `failed` run produced by per-item failures alone (every item of the batch failed, no exception: still recorded as `failed`, but the batch must not stay stuck). The summary line says `cursor advanced (run <outcome>)` or `cursor HELD (run <outcome>)`. Stall counter in `sync_stall_item` ("<itemtype>#<id>") / `sync_stall_count`: moves ONLY for a circuit-breaker abort (an item that repeatedly trips the breaker), NOT for `PermanentAuthException` (systemic: an expired secret would park a healthy first item) and not for per-item failures. After `STALL_LIMIT` (3) aborts in a row on the same item it is parked for one pass; while the park is active its record is never overwritten by a different item. A `success` / `partial` run clears both; an advancing all-items-failed run keeps the record. A batch where every item was parked (processed 0, failed 0, skipped > 0) is recorded as `partial`, not `success`. Note: `staleness()` / the guard count `partial` as a success when `acceptPartial` is true (our default), so a parked batch still renews "last success". Unbatched runs have no cursor and no stall counter.
- **Approval queue** (parked with the offboarding feature, not exercised live): `Review::handleAction('approve')` claims `pending -> processing` (`claim_token`, `claimed_at`), calls Defender, settles `approved` or `needs_attention` (`result` = per-machine outcome, scrubbed, 500 chars). `flagStuck()` runs in the cron and in `Review::getActionable()` (the config page list shows pending, processing and needs_attention rows with Retry / Dismiss; `attentionCount()` feeds the alert). Only a human moves a row back to pending.
- **Cron return** stays `volume > 0 ? 1 : 0`, NOT `RunHealth::cronReturn()` (a negative return may count as a task error on GLPI 12, which disables a task after 5; open, unverified). `cronSync()` catches anything `run()` lets out.
- **Exposure API** (`inc/exposure.class.php`): `forItem()` / `forComputer()` return `Runhealth::decorate(...)`: every array gains `synced_at` (last successful cron sync), `stale`, `state`; existing keys win and `null` stays `null`. `Exposure::sourceHealth()` returns the same three keys at source level (for items whose answer is `null`). Consumers read them behind `isset()`. Cost: a few small runs-table reads per `forItem()` call.
- **Known, not changed:** (a) `Exposure::forItem()` sums every real machine row of an item, so the duplicate stale machine rows left while the gated stale-row delete is refused (first run after the upgrade, after a failed run, or once the not-found cap tripped) are summed until the next healthy run. (b) A fleet-wide valid-empty `/vulnerabilities` answer flips findings to `remediated` for a night: the per-item sweep rule (`max_ratio` 1.0, self-healing, history kept) allows it; a canary on that endpoint is a possible later idea, not done. (c) `ComputerListener::offboardFromDefender()` swallows everything on purpose (it runs inside a GLPI event hook and must never block a recycle / purge); it is parked anyway. (d) The locale files are flat `$lang['defendersync']` arrays that GLPI 11 probably does not load: the banner and new strings are English-only until a gettext migration (separate task).
- **Not done:** `setup.php` still declares `MAX_GLPI_VERSION` 11.99.99 (GLPI 12 not verified); `front/vulnerability.form.php` still calls `Html::displayNotFoundError()` (gone in GLPI 12, pre-existing).
## Global rules (reminder)

The non-negotiables from [`../GLPI-Shared/CLAUDE.md`](../GLPI-Shared/CLAUDE.md) apply: GLPI 11 first, read before modify, minimal/reversible changes, preserve behavior, reuse GLPI mechanisms, never trust raw input. 95% validation workflow: [`../GLPI-Shared/rules/glpi-validation.md`](../GLPI-Shared/rules/glpi-validation.md).
